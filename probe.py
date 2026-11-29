import os
import json
import time
import socket
import shutil
import tempfile
import subprocess
import statistics
import requests

from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import urlsplit, parse_qs, unquote


# ============================================================
# SETTINGS
# ============================================================

SING_BOX = os.environ.get("SING_BOX", "./sing-box")

MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "8"))

TCP_TIMEOUT = float(os.environ.get("TCP_TIMEOUT", "4"))

CONNECT_TIMEOUT = float(
    os.environ.get("CONNECT_TIMEOUT", "8")
)

READ_TIMEOUT = float(
    os.environ.get("READ_TIMEOUT", "10")
)

STARTUP_TIMEOUT = float(
    os.environ.get("STARTUP_TIMEOUT", "12")
)

MIN_SUCCESS_RATE = float(
    os.environ.get("MIN_SUCCESS_RATE", "0.75")
)

MIN_SUCCESS_REQUESTS = int(
    os.environ.get("MIN_SUCCESS_REQUESTS", "3")
)

TEST_ROUNDS = int(
    os.environ.get("TEST_ROUNDS", "2")
)

SOCKS_PORT_START = int(
    os.environ.get("SOCKS_PORT_START", "20000")
)

SOCKS_PORT_END = int(
    os.environ.get("SOCKS_PORT_END", "45000")
)

CANDIDATES_FILE = "candidates.json"

PRIMARY_OUTPUT = "vless-sub.txt"

FALLBACK_OUTPUT = "vless-fallback.txt"

REPORT_OUTPUT = "report.json"

LOG_LOCK = Lock()

PORT_LOCK = Lock()

USED_PORTS = set()


# ============================================================
# TEST DESTINATIONS
# ============================================================

HEALTH_URLS = [
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://cp.cloudflare.com/generate_204",
    "https://www.microsoft.com/",
    "https://www.wikipedia.org/",
]

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
)


# ============================================================
# LOGGING
# ============================================================

def log(message):
    with LOG_LOCK:
        print(
            f"[{time.strftime('%H:%M:%S')}] {message}",
            flush=True
        )


# ============================================================
# FILE HELPERS
# ============================================================

def atomic_write_text(filename, content):
    temporary = filename + ".new"

    with open(
        temporary,
        "w",
        encoding="utf-8"
    ) as file:
        file.write(content)

    os.replace(temporary, filename)


def atomic_write_json(filename, data):
    temporary = filename + ".new"

    with open(
        temporary,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            data,
            file,
            ensure_ascii=False,
            indent=2
        )

    os.replace(temporary, filename)


# ============================================================
# LOAD CANDIDATES
# ============================================================

def load_candidates():
    if not os.path.isfile(CANDIDATES_FILE):
        raise FileNotFoundError(
            f"{CANDIDATES_FILE} does not exist."
        )

    with open(
        CANDIDATES_FILE,
        "r",
        encoding="utf-8"
    ) as file:
        data = json.load(file)

    if not isinstance(data, list):
        raise ValueError(
            "candidates.json must contain a JSON list."
        )

    candidates = []

    for item in data:
        if not isinstance(item, dict):
            continue

        uri = item.get("uri")

        if not isinstance(uri, str):
            continue

        if not uri.lower().startswith("vless://"):
            continue

        candidates.append(item)

    if not candidates:
        raise RuntimeError(
            "No valid VLESS candidates were loaded."
        )

    return candidates


# ============================================================
# VLESS URI PARSER
# ============================================================

def parse_vless_uri(uri):
    parsed = urlsplit(uri)

    if parsed.scheme.lower() != "vless":
        raise ValueError("Invalid URI scheme.")

    if not parsed.hostname:
        raise ValueError("Missing server hostname.")

    if parsed.port is None:
        raise ValueError("Missing server port.")

    if not parsed.username:
        raise ValueError("Missing UUID.")

    params = parse_qs(
        parsed.query,
        keep_blank_values=True
    )

    params = {
        key.lower(): values[0] if values else ""
        for key, values in params.items()
    }

    def get_param(*names, default=""):
        for name in names:
            value = params.get(name.lower())

            if value is not None and value != "":
                return unquote(value)

        return default

    return {
        "host": parsed.hostname,
        "port": parsed.port,
        "uuid": unquote(parsed.username),
        "remark": unquote(parsed.fragment or ""),
        "params": params,
        "get": get_param,
    }


# ============================================================
# TCP CONNECT TEST
# ============================================================

def tcp_test(node):
    """
    Test TCP reachability from GitHub Actions.
    This is preliminary screening, not a tunnel test.
    """

    try:
        parsed = parse_vless_uri(node["uri"])

        started = time.perf_counter()

        with socket.create_connection(
            (parsed["host"], parsed["port"]),
            timeout=TCP_TIMEOUT
        ):
            elapsed = (
                time.perf_counter() - started
            ) * 1000

        return {
            "success": True,
            "latency_ms": round(elapsed, 2),
            "reason": None,
        }

    except Exception as exc:
        return {
            "success": False,
            "latency_ms": None,
            "reason": str(exc)[:250],
        }


# ============================================================
# SOCKS PORT ALLOCATION
# ============================================================

def allocate_socks_port():
    with PORT_LOCK:
        for _ in range(500):
            port = (
                SOCKS_PORT_START
                + (
                    int(time.time_ns())
                    % (
                        SOCKS_PORT_END
                        - SOCKS_PORT_START
                    )
                )
            )

            if port in USED_PORTS:
                continue

            try:
                with socket.socket(
                    socket.AF_INET,
                    socket.SOCK_STREAM
                ) as sock:
                    sock.bind(
                        ("127.0.0.1", port)
                    )

                USED_PORTS.add(port)
                return port

            except OSError:
                continue

    raise RuntimeError(
        "Could not allocate a free SOCKS port."
    )


def release_socks_port(port):
    with PORT_LOCK:
        USED_PORTS.discard(port)


# ============================================================
# TLS CONFIGURATION
# ============================================================

def build_tls(parsed):
    get = parsed["get"]

    security = get(
        "security",
        default="none"
    ).lower()

    if security not in ("tls", "reality"):
        return None

    tls = {
        "enabled": True,
        "server_name": get(
            "sni",
            "servername",
            default=parsed["host"]
        ),
        "insecure": (
            get("allowinsecure", default="").lower()
            in ("1", "true", "yes")
        ),
    }

    alpn = get("alpn")

    if alpn:
        tls["alpn"] = [
            item.strip()
            for item in alpn.split(",")
            if item.strip()
        ]

    fingerprint = get(
        "fp",
        "fingerprint"
    )

    if fingerprint:
        tls["utls"] = {
            "enabled": True,
            "fingerprint": fingerprint
        }

    if security == "reality":
        public_key = get(
            "pbk",
            "publickey"
        )

        short_id = get(
            "sid",
            "shortid"
        )

        if not public_key:
            raise ValueError(
                "Reality node is missing public key (pbk)."
            )

        reality = {
            "enabled": True,
            "public_key": public_key,
        }

        if short_id:
            reality["short_id"] = short_id

        tls["reality"] = reality

    return tls


# ============================================================
# TRANSPORT CONFIGURATION
# ============================================================

def build_transport(parsed):
    get = parsed["get"]

    transport_type = get(
        "type",
        "network",
        default="tcp"
    ).lower()

    if transport_type in ("", "tcp"):
        return None

    if transport_type == "ws":
        transport = {
            "type": "ws"
        }

        path = get("path")

        if path:
            transport["path"] = path

        host_header = get(
            "host",
            "authority"
        )

        if host_header:
            transport["headers"] = {
                "Host": host_header
            }

        return transport

    if transport_type in (
        "httpupgrade",
        "http-upgrade"
    ):
        transport = {
            "type": "httpupgrade"
        }

        path = get("path")

        if path:
            transport["path"] = path

        host_header = get(
            "host",
            "authority"
        )

        if host_header:
            transport["host"] = host_header

        return transport

    if transport_type in ("http", "h2"):
        transport = {
            "type": "http"
        }

        path = get("path")

        if path:
            transport["path"] = path

        host_header = get(
            "host",
            "authority"
        )

        if host_header:
            transport["host"] = host_header

        return transport

    if transport_type in (
        "grpc",
        "xhttp",
        "splithttp"
    ):
        raise ValueError(
            f"Unsupported transport: {transport_type}"
        )

    raise ValueError(
        f"Unsupported transport type: {transport_type}"
    )


# ============================================================
# BUILD SING-BOX CONFIGURATION
# ============================================================

def build_config(node, socks_port):
    parsed = parse_vless_uri(
        node["uri"]
    )

    get = parsed["get"]

    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": parsed["host"],
        "server_port": parsed["port"],
        "uuid": parsed["uuid"],
    }

    flow = get("flow")

    if flow:
        outbound["flow"] = flow

    tls = build_tls(parsed)

    if tls is not None:
        outbound["tls"] = tls

    transport = build_transport(parsed)

    if transport is not None:
        outbound["transport"] = transport

    return {
        "log": {
            "level": "error",
            "timestamp": True,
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
            }
        ],
        "route": {
            "final": "proxy",
        },
    }


# ============================================================
# SING-BOX PROCESS
# ============================================================

def start_singbox(config, working_directory):
    config_path = os.path.join(
        working_directory,
        "config.json"
    )

    with open(
        config_path,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            config,
            file,
            ensure_ascii=False,
            indent=2
        )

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

    return process


def stop_singbox(process):
    if process is None:
        return

    try:
        if process.poll() is None:
            process.terminate()

            try:
                process.wait(timeout=3)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)

    except Exception:
        pass


# ============================================================
# WAIT FOR SOCKS
# ============================================================

def wait_for_proxy(process, port):
    deadline = (
        time.monotonic()
        + STARTUP_TIMEOUT
    )

    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False

        try:
            with socket.create_connection(
                ("127.0.0.1", port),
                timeout=0.4
            ):
                return True

        except OSError:
            time.sleep(0.2)

    return False


# ============================================================
# HTTP REQUEST THROUGH SOCKS
# ============================================================

def request_through_proxy(proxy_url, url):
    proxies = {
        "http": proxy_url,
        "https": proxy_url,
    }

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }

    started = time.perf_counter()

    response = requests.get(
        url,
        proxies=proxies,
        headers=headers,
        timeout=(
            CONNECT_TIMEOUT,
            READ_TIMEOUT
        ),
        allow_redirects=True,
        stream=True,
    )

    elapsed = (
        time.perf_counter() - started
    ) * 1000

    status = response.status_code

    response.close()

    return {
        "success": 200 <= status < 400,
        "latency_ms": round(elapsed, 2),
        "status": status,
        "url": url,
    }


# ============================================================
# REAL TUNNEL TEST
# ============================================================

def test_real_tunnel(node):
    socks_port = None
    process = None
    working_directory = None

    try:
        socks_port = allocate_socks_port()

        proxy_url = (
            f"socks5h://127.0.0.1:{socks_port}"
        )

        config = build_config(
            node,
            socks_port
        )

        working_directory = tempfile.mkdtemp(
            prefix="vless-probe-"
        )

        process = start_singbox(
            config,
            working_directory
        )

        if not wait_for_proxy(
            process,
            socks_port
        ):
            return {
                "success": False,
                "reason": "sing-box startup failed",
                "success_count": 0,
                "total_requests": 0,
                "success_rate": 0,
                "latency_ms": None,
                "jitter_ms": None,
            }

        latencies = []
        success_count = 0
        total_requests = 0
        errors = []

        for round_index in range(TEST_ROUNDS):
            if process.poll() is not None:
                errors.append(
                    "sing-box process exited unexpectedly"
                )
                break

            for url in HEALTH_URLS:
                total_requests += 1

                try:
                    result = request_through_proxy(
                        proxy_url,
                        url
                    )

                    if result["success"]:
                        success_count += 1

                        latencies.append(
                            result["latency_ms"]
                        )

                    else:
                        errors.append(
                            f"HTTP {result['status']} "
                            f"from {url}"
                        )

                except Exception as exc:
                    errors.append(
                        f"{url}: {str(exc)[:150]}"
                    )

        success_rate = (
            success_count / total_requests
            if total_requests
            else 0
        )

        median_latency = (
            statistics.median(latencies)
            if latencies
            else None
        )

        jitter = None

        if len(latencies) >= 2:
            differences = [
                abs(
                    latencies[index]
                    - latencies[index - 1]
                )
                for index in range(1, len(latencies))
            ]

            jitter = round(
                statistics.mean(differences),
                2
            )

        success = (
            success_count >= MIN_SUCCESS_REQUESTS
            and success_rate >= MIN_SUCCESS_RATE
        )

        return {
            "success": success,
            "reason": (
                None
                if success
                else (
                    errors[0]
                    if errors
                    else "Tunnel success threshold not met"
                )
            ),
            "success_count": success_count,
            "total_requests": total_requests,
            "success_rate": round(
                success_rate,
                3
            ),
            "latency_ms": (
                round(median_latency, 2)
                if median_latency is not None
                else None
            ),
            "jitter_ms": jitter,
        }

    except Exception as exc:
        return {
            "success": False,
            "reason": str(exc)[:300],
            "success_count": 0,
            "total_requests": 0,
            "success_rate": 0,
            "latency_ms": None,
            "jitter_ms": None,
        }

    finally:
        stop_singbox(process)

        if working_directory:
            shutil.rmtree(
                working_directory,
                ignore_errors=True
            )

        if socks_port is not None:
            release_socks_port(socks_port)


# ============================================================
# NODE SCORING
# ============================================================

def node_score(result):
    success_rate = result.get(
        "success_rate",
        0
    )

    latency = result.get(
        "latency_ms"
    )

    jitter = result.get(
        "jitter_ms"
    )

    if latency is None:
        latency = 10000

    if jitter is None:
        jitter = 10000

    score = (
        success_rate * 60
        + max(
            0,
            25 - min(latency / 40, 25)
        )
        + max(
            0,
            15 - min(jitter / 20, 15)
        )
    )

    return round(score, 3)


# ============================================================
# TCP SCREENING
# ============================================================

def run_tcp_screening(candidates):
    log(
        f"Starting TCP screening for "
        f"{len(candidates)} candidates."
    )

    results = [None] * len(candidates)

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        future_map = {
            executor.submit(
                tcp_test,
                node
            ): index

            for index, node in enumerate(candidates)
        }

        completed = 0

        for future in as_completed(future_map):
            index = future_map[future]
            completed += 1

            try:
                results[index] = future.result()

            except Exception as exc:
                results[index] = {
                    "success": False,
                    "latency_ms": None,
                    "reason": str(exc)[:250],
                }

            if completed % 100 == 0:
                log(
                    f"TCP progress: "
                    f"{completed}/{len(candidates)}"
                )

    return results


# ============================================================
# REAL TUNNEL SCREENING
# ============================================================

def run_tunnel_screening(nodes):
    log(
        f"Starting real tunnel tests for "
        f"{len(nodes)} candidates."
    )

    results = [None] * len(nodes)

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        future_map = {
            executor.submit(
                test_real_tunnel,
                node
            ): index

            for index, node in enumerate(nodes)
        }

        completed = 0

        for future in as_completed(future_map):
            index = future_map[future]
            completed += 1

            try:
                results[index] = future.result()

            except Exception as exc:
                results[index] = {
                    "success": False,
                    "reason": str(exc)[:250],
                    "success_count": 0,
                    "total_requests": 0,
                    "success_rate": 0,
                    "latency_ms": None,
                    "jitter_ms": None,
                }

            if completed % 10 == 0:
                log(
                    f"Tunnel progress: "
                    f"{completed}/{len(nodes)}"
                )

    return results


# ============================================================
# OUTPUT GENERATION
# ============================================================

def generate_outputs(
    candidates,
    tcp_results,
    tunnel_results,
    tested_indexes
):
    primary_nodes = []
    fallback_nodes = []
    report_nodes = []

    for index, node in enumerate(candidates):
        tcp = tcp_results[index]

        tunnel = tunnel_results.get(index)

        accepted = (
            tcp is not None
            and tcp.get("success")
            and tunnel is not None
            and tunnel.get("success")
        )

        report_nodes.append({
            "name": node.get("name", ""),
            "country": node.get("country", ""),
            "country_name": node.get("country_name", ""),
            "host": node.get("host", ""),
            "port": node.get("port", ""),
            "transport": node.get("transport", ""),
            "security": node.get("security", ""),
            "tcp": tcp,
            "tunnel": tunnel,
            "accepted": accepted,
        })

        if accepted:
            primary_nodes.append({
                "node": node,
                "result": tunnel,
            })

        else:
            fallback_nodes.append(node)

    primary_nodes.sort(
        key=lambda item: node_score(
            item["result"]
        ),
        reverse=True
    )

    primary_uris = [
        item["node"]["uri"]
        for item in primary_nodes
    ]

    fallback_uris = [
        node["uri"]
        for node in fallback_nodes
    ]

    atomic_write_text(
        PRIMARY_OUTPUT,
        "\n".join(primary_uris)
        + ("\n" if primary_uris else "")
    )

    atomic_write_text(
        FALLBACK_OUTPUT,
        "\n".join(fallback_uris)
        + ("\n" if fallback_uris else "")
    )

    tcp_pass = sum(
        1
        for result in tcp_results
        if result and result.get("success")
    )

    tunnel_pass = len(primary_nodes)

    country_stats = {}

    for country in ("US", "NL", "FR"):
        country_candidates = [
            node
            for node in candidates
            if node.get("country") == country
        ]

        country_primary = [
            item["node"]
            for item in primary_nodes
            if item["node"].get("country") == country
        ]

        country_stats[country] = {
            "candidates": len(country_candidates),
            "accepted": len(country_primary),
        }

    report = {
        "status": "success",
        "source": (
            "https://radarhub.top/protocols/vless.txt"
        ),
        "generated_at": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ",
            time.gmtime()
        ),
        "countries": country_stats,
        "summary": {
            "total_candidates": len(candidates),
            "tcp_passed": tcp_pass,
            "tcp_failed": len(candidates) - tcp_pass,
            "tunnel_tested": len(tested_indexes),
            "tunnel_passed": tunnel_pass,
            "primary_count": len(primary_uris),
            "fallback_count": len(fallback_uris),
            "not_tunnel_tested": 0,
        },
        "settings": {
            "max_workers": MAX_WORKERS,
            "test_rounds": TEST_ROUNDS,
            "minimum_success_rate": MIN_SUCCESS_RATE,
            "minimum_success_requests": MIN_SUCCESS_REQUESTS,
            "grpc_enabled": False,
        },
        "nodes": report_nodes,
    }

    atomic_write_json(
        REPORT_OUTPUT,
        report
    )

    return report


# ============================================================
# SING-BOX VALIDATION
# ============================================================

def validate_singbox():
    if not os.path.isfile(SING_BOX):
        raise FileNotFoundError(
            f"sing-box executable not found: {SING_BOX}"
        )

    if os.name != "nt":
        os.chmod(
            SING_BOX,
            0o755
        )

    result = subprocess.run(
        [
            SING_BOX,
            "version"
        ],
        capture_output=True,
        text=True,
        timeout=10
    )

    if result.returncode != 0:
        raise RuntimeError(
            "sing-box version check failed: "
            + result.stderr[:500]
        )

    version_line = (
        result.stdout.strip().splitlines()[0]
        if result.stdout.strip()
        else "Version unavailable"
    )

    log(
        f"sing-box: {version_line}"
    )


# ============================================================
# MAIN
# ============================================================

def main():
    started = time.time()

    log("=" * 65)
    log("VLESS REAL TUNNEL PROBE")
    log("=" * 65)

    validate_singbox()

    candidates = load_candidates()

    log(
        f"Loaded candidates: {len(candidates)}"
    )

    # --------------------------------------------------------
    # 1. TCP screening of ALL candidates
    # --------------------------------------------------------

    tcp_results = run_tcp_screening(
        candidates
    )

    tcp_pass_indexes = [
        index
        for index, result in enumerate(tcp_results)
        if result and result.get("success")
    ]

    log(
        f"TCP passed: {len(tcp_pass_indexes)}"
    )

    log(
        f"TCP failed: "
        f"{len(candidates) - len(tcp_pass_indexes)}"
    )

    # --------------------------------------------------------
    # 2. Test ALL TCP-positive candidates
    # --------------------------------------------------------

    selected_indexes = tcp_pass_indexes

    log(
        f"All TCP-positive nodes selected for "
        f"real tunnel testing: {len(selected_indexes)}"
    )

    # --------------------------------------------------------
    # 3. Real tunnel testing
    # --------------------------------------------------------

    selected_nodes = [
        candidates[index]
        for index in selected_indexes
    ]

    selected_results = run_tunnel_screening(
        selected_nodes
    )

    tunnel_results = {}

    for position, original_index in enumerate(
        selected_indexes
    ):
        tunnel_results[original_index] = (
            selected_results[position]
        )

    # --------------------------------------------------------
    # 4. Generate subscriptions and report
    # --------------------------------------------------------

    report = generate_outputs(
        candidates,
        tcp_results,
        tunnel_results,
        set(selected_indexes)
    )

    elapsed = round(
        time.time() - started,
        2
    )

    report["elapsed_seconds"] = elapsed

    atomic_write_json(
        REPORT_OUTPUT,
        report
    )

    # --------------------------------------------------------
    # 5. Summary
    # --------------------------------------------------------

    summary = report["summary"]

    log("=" * 65)
    log("PROBE COMPLETED")
    log("=" * 65)

    log(
        f"Total candidates: "
        f"{summary['total_candidates']}"
    )

    log(
        f"TCP passed: "
        f"{summary['tcp_passed']}"
    )

    log(
        f"Tunnel tested: "
        f"{summary['tunnel_tested']}"
    )

    log(
        f"Tunnel passed: "
        f"{summary['tunnel_passed']}"
    )

    log(
        f"Primary subscription: "
        f"{summary['primary_count']}"
    )

    log(
        f"Fallback subscription: "
        f"{summary['fallback_count']}"
    )

    log(
        f"Elapsed: {elapsed} seconds"
    )

    log(
        f"Primary output: {PRIMARY_OUTPUT}"
    )

    log(
        f"Fallback output: {FALLBACK_OUTPUT}"
    )

    log(
        f"Report: {REPORT_OUTPUT}"
    )


if __name__ == "__main__":
    main()
