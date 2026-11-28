
import base64
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

import requests


# ============================================================
# Configuration
# ============================================================

SING_BOX = os.environ.get("SING_BOX", "./sing-box")

MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "8"))
MAX_SPEED_TESTS = int(os.environ.get("MAX_SPEED_TESTS", "50"))

TOP_COUNT = 20
MIN_SUCCESS_RATE = 0.80
MAX_LATENCY_MS = 2000

MIN_US_NODES = 1

CANDIDATES_FILE = "candidates.json"
US_OUTPUT = "vless-ws-tls.txt"
GLOBAL_OUTPUT = "vless-ws-tls-all.txt"
REPORT_FILE = "report.json"

TEST_URLS = [
    "https://www.google.com/generate_204",
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://www.microsoft.com/",
    "https://www.wikipedia.org/",
    "https://example.com/",
]

DOWNLOAD_URL = (
    "https://speed.cloudflare.com/__down?bytes=5000000"
)
UPLOAD_URL = "https://speed.cloudflare.com/__up"

DOWNLOAD_BYTES = 5_000_000
UPLOAD_BYTES = 1_000_000

CONNECT_TIMEOUT = 8
REQUEST_TIMEOUT = 12
SPEED_TIMEOUT = 25

WEIGHTS = {
    "stability": 40,
    "download": 30,
    "latency": 15,
    "jitter": 10,
    "upload": 5,
}

print_lock = Lock()


# ============================================================
# Helpers
# ============================================================

def log(message):
    with print_lock:
        print(message, flush=True)


def load_candidates():
    if not os.path.isfile(CANDIDATES_FILE):
        raise RuntimeError(
            f"{CANDIDATES_FILE} not found"
        )

    with open(CANDIDATES_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Supports either a JSON list or a dictionary containing a list.
    if isinstance(data, dict):
        for key in ("candidates", "nodes", "urls"):
            if isinstance(data.get(key), list):
                data = data[key]
                break

    if not isinstance(data, list):
        raise RuntimeError(
            "candidates.json must contain a list of VLESS URIs"
        )

    result = []
    seen = set()

    for item in data:
        if isinstance(item, dict):
            uri = (
                item.get("uri")
                or item.get("link")
                or item.get("url")
            )
        else:
            uri = item

        if not isinstance(uri, str):
            continue

        uri = uri.strip()

        if not uri.startswith("vless://"):
            continue

        if uri not in seen:
            seen.add(uri)
            result.append(uri)

    if not result:
        raise RuntimeError(
            "No valid VLESS URI found in candidates.json"
        )

    return result


def parse_vless(uri):
    parsed = urlsplit(uri)

    if parsed.scheme.lower() != "vless":
        raise ValueError("NOT_VLESS")

    if not parsed.hostname or not parsed.port:
        raise ValueError("MISSING_SERVER_OR_PORT")

    uuid = unquote(parsed.username or "")

    if not uuid:
        raise ValueError("MISSING_UUID")

    params = parse_qs(
        parsed.query,
        keep_blank_values=True
    )

    def param(*names, default=""):
        for name in names:
            values = params.get(name)
            if values:
                return values[0]
        return default

    network = param("type", default="").lower()
    security = param("security", default="").lower()

    if network != "ws":
        raise ValueError("NOT_WS")

    if security != "tls":
        raise ValueError("NOT_TLS")

    server = parsed.hostname
    port = parsed.port

    sni = param("sni", default=server)
    ws_host = param("host", "wsHost", default="")
    ws_path = param("path", "wsPath", default="/")

    if not ws_path:
        ws_path = "/"

    if not ws_path.startswith("/"):
        ws_path = "/" + ws_path

    # Preserve a query string included in the WebSocket path.
    ws_path = unquote(ws_path)

    headers = {}
    if ws_host:
        headers["Host"] = ws_host

    insecure_value = param(
        "allowInsecure",
        "insecure",
        default="false"
    ).lower()

    insecure = insecure_value in (
        "1", "true", "yes"
    )

    remark = unquote(parsed.fragment or "")

    return {
        "uri": uri,
        "server": server,
        "port": port,
        "uuid": uuid,
        "sni": sni,
        "ws_path": ws_path,
        "ws_headers": headers,
        "insecure": insecure,
        "remark": remark,
    }


def is_us_node(item):
    remark = item.get("remark", "").lower()

    patterns = [
        r"🇺🇸",
        r"united[\s_-]*states",
        r"\busa\b",
        r"\bamerica\b",
        r"\bu\.s\.a\b",
        r"\bus\b",
    ]

    return any(
        re.search(pattern, remark, re.IGNORECASE)
        for pattern in patterns
    )


def free_port():
    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    ) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_proxy(port, process, timeout=12):
    deadline = time.time() + timeout

    while time.time() < deadline:
        if process.poll() is not None:
            return False

        try:
            with socket.create_connection(
                ("127.0.0.1", port),
                timeout=0.5
            ):
                return True
        except OSError:
            time.sleep(0.25)

    return False


# ============================================================
# sing-box configuration
# ============================================================

def make_singbox_config(item, socks_port):
    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": item["server"],
        "server_port": item["port"],
        "uuid": item["uuid"],
        "tls": {
            "enabled": True,
            "server_name": item["sni"],
            "insecure": item["insecure"],
        },
        "transport": {
            "type": "ws",
            "path": item["ws_path"],
        },
    }

    if item["ws_headers"]:
        outbound["transport"]["headers"] = (
            item["ws_headers"]
        )

    return {
        "log": {
            "level": "error",
            "timestamp": False,
        },
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }
        ],
        "outbounds": [
            outbound,
            {
                "type": "direct",
                "tag": "direct",
            },
        ],
        "route": {
            "final": "proxy",
        },
    }


# ============================================================
# Tunnel test
# ============================================================

def test_tunnel(uri):
    item = None
    process = None
    config_path = None
    started = time.time()

    result = {
        "uri": uri,
        "success_rate": 0.0,
        "latency_ms": None,
        "jitter_ms": None,
        "tunnel_ok": False,
        "error": None,
    }

    try:
        item = parse_vless(uri)
        socks_port = free_port()

        config = make_singbox_config(
            item,
            socks_port
        )

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
            encoding="utf-8"
        ) as f:
            json.dump(config, f)
            config_path = f.name

        process = subprocess.Popen(
            [
                SING_BOX,
                "run",
                "-c",
                config_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        if not wait_for_proxy(
            socks_port,
            process
        ):
            raise RuntimeError(
                "PROXY_START_FAILED"
            )

        proxies = {
            "http": f"socks5h://127.0.0.1:{socks_port}",
            "https": f"socks5h://127.0.0.1:{socks_port}",
        }

        latencies = []
        successes = 0

        session = requests.Session()
        session.trust_env = False
        session.proxies.update(proxies)

        try:
            for index in range(5):
                url = TEST_URLS[index]

                try:
                    start = time.perf_counter()

                    response = session.get(
                        url,
                        timeout=(
                            CONNECT_TIMEOUT,
                            REQUEST_TIMEOUT
                        ),
                        allow_redirects=True,
                    )

                    elapsed = (
                        time.perf_counter() - start
                    ) * 1000

                    # HTTP 4xx still proves that the tunnel
                    # reached an HTTP server. HTTP 5xx fails.
                    if response.status_code < 500:
                        successes += 1
                        latencies.append(elapsed)

                    response.close()

                except requests.RequestException:
                    pass

        finally:
            session.close()

        result["success_rate"] = successes / 5

        if latencies:
            result["latency_ms"] = round(
                statistics.median(latencies),
                2
            )

        if len(latencies) >= 2:
            result["jitter_ms"] = round(
                statistics.pstdev(latencies),
                2
            )
        elif len(latencies) == 1:
            result["jitter_ms"] = 0.0

        result["tunnel_ok"] = (
            result["success_rate"] >= MIN_SUCCESS_RATE
            and result["latency_ms"] is not None
            and result["latency_ms"] <= MAX_LATENCY_MS
        )

        result["server"] = item["server"]
        result["port"] = item["port"]
        result["remark"] = item["remark"]

        if not result["tunnel_ok"]:
            result["error"] = "HEALTH_CHECK_FAILED"

    except Exception as exc:
        result["error"] = (
            f"{type(exc).__name__}: {str(exc)[:180]}"
        )

    finally:
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=3)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass

        if config_path and os.path.exists(config_path):
            try:
                os.remove(config_path)
            except OSError:
                pass

    result["duration_seconds"] = round(
        time.time() - started,
        2
    )

    return result


# ============================================================
# Speed tests
# ============================================================

def speed_test(item):
    result = {
        "download_mbps": None,
        "upload_mbps": None,
    }

    process = None
    config_path = None
    socks_port = None

    try:
        socks_port = free_port()

        config = make_singbox_config(
            item,
            socks_port
        )

        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
            encoding="utf-8"
        ) as f:
            json.dump(config, f)
            config_path = f.name

        process = subprocess.Popen(
            [
                SING_BOX,
                "run",
                "-c",
                config_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        if not wait_for_proxy(
            socks_port,
            process
        ):
            return result

        proxies = {
            "http": f"socks5h://127.0.0.1:{socks_port}",
            "https": f"socks5h://127.0.0.1:{socks_port}",
        }

        session = requests.Session()
        session.trust_env = False
        session.proxies.update(proxies)

        try:
            # Download test
            try:
                start = time.perf_counter()

                response = session.get(
                    DOWNLOAD_URL,
                    timeout=SPEED_TIMEOUT,
                    stream=True,
                )

                response.raise_for_status()

                downloaded = 0

                for chunk in response.iter_content(
                    chunk_size=65536
                ):
                    if chunk:
                        downloaded += len(chunk)

                    if downloaded >= DOWNLOAD_BYTES:
                        break

                elapsed = time.perf_counter() - start
                response.close()

                if downloaded > 0 and elapsed > 0:
                    result["download_mbps"] = round(
                        downloaded * 8 / elapsed / 1_000_000,
                        2
                    )

            except requests.RequestException:
                pass

            # Upload test
            try:
                payload = os.urandom(UPLOAD_BYTES)

                start = time.perf_counter()

                response = session.post(
                    UPLOAD_URL,
                    data=payload,
                    headers={
                        "Content-Type": "application/octet-stream"
                    },
                    timeout=SPEED_TIMEOUT,
                )

                response.raise_for_status()

                elapsed = time.perf_counter() - start
                response.close()

                if elapsed > 0:
                    result["upload_mbps"] = round(
                        UPLOAD_BYTES * 8 / elapsed / 1_000_000,
                        2
                    )

            except requests.RequestException:
                pass

        finally:
            session.close()

    except Exception:
        pass

    finally:
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=3)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass

        if config_path and os.path.exists(config_path):
            try:
                os.remove(config_path)
            except OSError:
                pass

    return result


# ============================================================
# Ranking
# ============================================================

def normalize(value, maximum):
    if value is None or maximum is None or maximum <= 0:
        return None

    return max(
        0.0,
        min(100.0, value / maximum * 100.0)
    )


def calculate_scores(nodes):
    downloads = [
        n["download_mbps"]
        for n in nodes
        if n.get("download_mbps") is not None
    ]

    uploads = [
        n["upload_mbps"]
        for n in nodes
        if n.get("upload_mbps") is not None
    ]

    max_download = max(downloads) if downloads else None
    max_upload = max(uploads) if uploads else None

    for node in nodes:
        components = [
            (
                WEIGHTS["stability"],
                node["success_rate"] * 100
            ),
            (
                WEIGHTS["latency"],
                max(
                    0,
                    100 * (
                        1 - node["latency_ms"] / MAX_LATENCY_MS
                    )
                )
            ),
            (
                WEIGHTS["jitter"],
                max(
                    0,
                    100 * (
                        1 - min(
                            node.get("jitter_ms") or 0,
                            1000
                        ) / 1000
                    )
                )
            ),
        ]

        download_score = normalize(
            node.get("download_mbps"),
            max_download
        )

        upload_score = normalize(
            node.get("upload_mbps"),
            max_upload
        )

        if download_score is not None:
            components.append(
                (WEIGHTS["download"], download_score)
            )

        if upload_score is not None:
            components.append(
                (WEIGHTS["upload"], upload_score)
            )

        total_weight = sum(
            weight for weight, _ in components
        )

        if total_weight:
            score = sum(
                weight * value
                for weight, value in components
            ) / total_weight
        else:
            score = 0.0

        node["score"] = round(score, 2)


# ============================================================
# Subscription output
# ============================================================

def encode_subscription(nodes):
    unique = []
    seen = set()

    for node in nodes:
        uri = node["uri"]

        if uri not in seen:
            seen.add(uri)
            unique.append(uri)

    raw = "\n".join(unique).encode("utf-8")

    return base64.b64encode(raw).decode("ascii")


def atomic_write(path, content):
    temp_path = path + ".new"

    with open(
        temp_path,
        "w",
        encoding="utf-8"
    ) as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())

    return temp_path


def publish_pair(us_nodes, global_nodes):
    if len(global_nodes) != TOP_COUNT:
        raise RuntimeError(
            "Global output must contain exactly 20 nodes"
        )

    if len(us_nodes) < MIN_US_NODES:
        raise RuntimeError(
            "No healthy US nodes available"
        )

    outputs = {
        US_OUTPUT: encode_subscription(us_nodes),
        GLOBAL_OUTPUT: encode_subscription(global_nodes),
    }

    temp_files = {}
    backups = {}
    replaced = []

    try:
        for path, content in outputs.items():
            temp_files[path] = atomic_write(
                path,
                content
            )

        for path in outputs:
            if os.path.exists(path):
                backup = path + ".backup"
                shutil.copy2(path, backup)
                backups[path] = backup

        for path in outputs:
            os.replace(temp_files[path], path)
            replaced.append(path)

    except Exception:
        # Restore both previous outputs if publication fails.
        for path in reversed(replaced):
            backup = backups.get(path)

            if backup and os.path.exists(backup):
                try:
                    shutil.copy2(backup, path)
                except OSError:
                    pass
            elif os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

        raise

    finally:
        for path in temp_files.values():
            if os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass

        for backup in backups.values():
            if os.path.exists(backup):
                try:
                    os.remove(backup)
                except OSError:
                    pass


# ============================================================
# Report
# ============================================================

def write_report(report):
    temp_path = REPORT_FILE + ".new"

    with open(
        temp_path,
        "w",
        encoding="utf-8"
    ) as f:
        json.dump(
            report,
            f,
            ensure_ascii=False,
            indent=2
        )

    os.replace(temp_path, REPORT_FILE)


def public_node(node):
    return {
        "server": node.get("server"),
        "port": node.get("port"),
        "remark": node.get("remark"),
        "score": node.get("score"),
        "latency_ms": node.get("latency_ms"),
        "jitter_ms": node.get("jitter_ms"),
        "success_rate": node.get("success_rate"),
        "download_mbps": node.get("download_mbps"),
        "upload_mbps": node.get("upload_mbps"),
    }


# ============================================================
# Main
# ============================================================

def main():
    started = time.time()

    report = {
        "timestamp": time.strftime(
            "%Y-%m-%d %H:%M:%S UTC",
            time.gmtime()
        ),
        "status": "running",
        "source_candidates": 0,
        "tunnel_successful": 0,
        "healthy_nodes": 0,
        "speed_tested": 0,
        "required_top_count": TOP_COUNT,
        "health_thresholds": {
            "minimum_success_rate": MIN_SUCCESS_RATE,
            "maximum_latency_ms": MAX_LATENCY_MS,
        },
        "ranking_weights": WEIGHTS,
        "failures": {},
        "top_results": [],
        "us_results": [],
    }

    try:
        candidates = load_candidates()

        report["source_candidates"] = len(candidates)

        log(f"Loaded candidates: {len(candidates)}")
        log("Starting tunnel tests...")

        tunnel_results = []

        with ThreadPoolExecutor(
            max_workers=MAX_WORKERS
        ) as executor:

            futures = {
                executor.submit(test_tunnel, uri): uri
                for uri in candidates
            }

            for index, future in enumerate(
                as_completed(futures),
                start=1
            ):
                try:
                    result = future.result()
                except Exception as exc:
                    result = {
                        "error": (
                            f"{type(exc).__name__}: "
                            f"{str(exc)[:150]}"
                        )
                    }

                tunnel_results.append(result)

                if result.get("tunnel_ok"):
                    report["tunnel_successful"] += 1
                else:
                    reason = result.get(
                        "error",
                        "TUNNEL_TEST_FAILED"
                    )

                    report["failures"][reason] = (
                        report["failures"].get(reason, 0) + 1
                    )

                if index % 25 == 0 or index == len(candidates):
                    log(
                        f"Progress: {index}/{len(candidates)} "
                        f"| Working: {report['tunnel_successful']}"
                    )

        healthy = [
            node for node in tunnel_results
            if node.get("tunnel_ok")
        ]

        report["healthy_nodes"] = len(healthy)

        log(f"Tunnel successful: {report['tunnel_successful']}")
        log(f"Healthy after filtering: {len(healthy)}")

        # Speed-test up to the configured maximum.
        speed_candidates = healthy[:MAX_SPEED_TESTS]

        log(f"Speed tests: {len(speed_candidates)}")

        for index, node in enumerate(
            speed_candidates,
            start=1
        ):
            speed = speed_test(node)

            node.update(speed)

            report["speed_tested"] += 1

            log(
                f"Speed {index}/{len(speed_candidates)} "
                f"| Download: {node.get('download_mbps')} Mbps "
                f"| Upload: {node.get('upload_mbps')} Mbps"
            )

        if speed_candidates:
            calculate_scores(speed_candidates)

        # Rank only nodes that were actually speed-tested.
        ranked = sorted(
            speed_candidates,
            key=lambda n: n.get("score", 0),
            reverse=True
        )

        # Exact URI deduplication; different URIs sharing an
        # endpoint are not automatically treated as duplicates.
        global_nodes = []
        seen = set()

        for node in ranked:
            uri = node["uri"]

            if uri in seen:
                continue

            seen.add(uri)
            global_nodes.append(node)

            if len(global_nodes) == TOP_COUNT:
                break

        # US list contains every healthy node identified by
        # its remark, whether or not it received a speed test.
        us_nodes = [
            node for node in healthy
            if is_us_node(node)
        ]

        report["top_results"] = [
            public_node(node)
            for node in global_nodes
        ]

        report["us_results"] = [
            public_node(node)
            for node in us_nodes
        ]

        report["global_selected"] = len(global_nodes)
        report["us_healthy_count"] = len(us_nodes)

        if len(global_nodes) < TOP_COUNT:
            report["status"] = "insufficient_healthy_nodes"
            report["error"] = (
                f"Only {len(global_nodes)} healthy, "
                f"speed-tested unique nodes found; "
                f"{TOP_COUNT} required. Previous "
                f"subscriptions preserved."
            )

            report["duration_seconds"] = round(
                time.time() - started,
                2
            )

            write_report(report)
            raise RuntimeError(report["error"])

        if len(us_nodes) < MIN_US_NODES:
            report["status"] = "no_healthy_us_nodes"
            report["error"] = (
                "No healthy US nodes found. "
                "Previous subscriptions preserved."
            )

            report["duration_seconds"] = round(
                time.time() - started,
                2
            )

            write_report(report)
            raise RuntimeError(report["error"])

        publish_pair(
            us_nodes,
            global_nodes
        )

        report["status"] = "success"
        report["duration_seconds"] = round(
            time.time() - started,
            2
        )

        write_report(report)

        log("----------------------------------------")
        log(f"US subscription: {len(us_nodes)} nodes")
        log(f"Global subscription: {len(global_nodes)} nodes")
        log("Subscriptions published successfully.")
        log("----------------------------------------")

    except Exception as exc:
        if report.get("status") == "running":
            report["status"] = "error"
            report["error"] = (
                f"{type(exc).__name__}: {str(exc)[:250]}"
            )
            report["duration_seconds"] = round(
                time.time() - started,
                2
            )

            try:
                write_report(report)
            except Exception:
                pass

        raise


if __name__ == "__main__":
    main()
