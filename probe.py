
import os
import re
import json
import time
import socket
import shutil
import hashlib
import tempfile
import subprocess
import statistics
import requests
import base64

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import urlsplit, parse_qs, unquote


SING_BOX = os.environ.get("SING_BOX", "./sing-box")

MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "8"))
MAX_CANDIDATES = int(os.environ.get("MAX_CANDIDATES", "300"))
MAX_SPEED_TESTS = int(os.environ.get("MAX_SPEED_TESTS", "50"))

TOP_COUNT = 20

CANDIDATES_FILE = "candidates.json"
US_TEMP_FILE = "us_subscription.tmp"

ALL_OUTPUT = "vless-ws-tls-all.txt"
US_OUTPUT = "vless-ws-tls.txt"
REPORT_FILE = "report.json"

TEST_URLS = [
    "https://example.com/",
    "https://www.wikipedia.org/",
    "https://www.microsoft.com/",
]

CLOUDFLARE_DOWNLOAD = (
    "https://speed.cloudflare.com/__down?bytes=2000000"
)

CLOUDFLARE_UPLOAD = (
    "https://speed.cloudflare.com/__up"
)

FAILURE_COUNTS = Counter()
FAILURE_LOCK = Lock()


def record_failure(reason):
    with FAILURE_LOCK:
        FAILURE_COUNTS[reason] += 1


def params_of(parsed):
    return {
        key: values[-1]
        for key, values in parse_qs(
            parsed.query,
            keep_blank_values=True
        ).items()
    }


def build_outbound(uri):
    parsed = urlsplit(uri.strip())
    params = params_of(parsed)

    if parsed.scheme.lower() != "vless":
        raise ValueError("Unsupported protocol")

    if params.get("type", "").lower() != "ws":
        raise ValueError("Not WebSocket")

    if params.get("security", "").lower() != "tls":
        raise ValueError("Not TLS")

    if not parsed.hostname or not parsed.port:
        raise ValueError("Missing server or port")

    user_id = unquote(parsed.username or "")

    if not user_id:
        raise ValueError("Missing UUID")

    host = params.get("host") or parsed.hostname

    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": parsed.hostname,
        "server_port": parsed.port,
        "uuid": user_id,
        "tls": {
            "enabled": True,
            "server_name": (
                params.get("sni")
                or params.get("servername")
                or host
            ),
            "insecure": params.get(
                "allowInsecure", "0"
            ).lower() in ("1", "true"),
        },
        "transport": {
            "type": "ws",
            "path": params.get("path", "/"),
        },
    }

    if params.get("alpn"):
        outbound["tls"]["alpn"] = (
            params["alpn"].split(",")
        )

    if params.get("fp"):
        outbound["tls"]["utls"] = {
            "enabled": True,
            "fingerprint": params["fp"],
        }

    if params.get("host"):
        outbound["transport"]["headers"] = {
            "Host": params["host"]
        }

    return outbound


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_proxy(port, process):
    deadline = time.time() + 8

    while time.time() < deadline:
        if process.poll() is not None:
            return False

        try:
            with socket.create_connection(
                ("127.0.0.1", port),
                timeout=0.3
            ):
                return True

        except OSError:
            time.sleep(0.2)

    return False


def launch_proxy(uri):
    outbound = build_outbound(uri)
    port = free_port()

    config = {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": port,
        }],
        "outbounds": [outbound],
        "route": {"final": "proxy"},
    }

    folder = tempfile.TemporaryDirectory()
    devnull = None
    process = None

    try:
        config_path = os.path.join(
            folder.name,
            "config.json"
        )

        with open(
            config_path,
            "w",
            encoding="utf-8"
        ) as file:
            json.dump(config, file)

        check = subprocess.run(
            [SING_BOX, "check", "-c", config_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )

        if check.returncode != 0:
            raise ValueError("INVALID_SING_BOX_CONFIG")

        devnull = open(os.devnull, "w")

        process = subprocess.Popen(
            [SING_BOX, "run", "-c", config_path],
            stdout=devnull,
            stderr=devnull,
        )

        if not wait_for_proxy(port, process):
            raise RuntimeError("SING_BOX_START_FAILED")

        return process, folder, devnull, port

    except Exception:
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=2)

            except Exception:
                try:
                    process.kill()
                    process.wait(timeout=2)
                except Exception:
                    pass

        if devnull is not None:
            devnull.close()

        folder.cleanup()
        raise


def stop_proxy(proxy):
    if proxy is None:
        return

    process, folder, devnull, _ = proxy

    try:
        if process.poll() is None:
            process.terminate()

        process.wait(timeout=3)

    except Exception:
        try:
            process.kill()
            process.wait(timeout=2)
        except Exception:
            pass

    try:
        devnull.close()
    except Exception:
        pass

    folder.cleanup()


def proxy_settings(port):
    address = f"socks5h://127.0.0.1:{port}"

    return {
        "http": address,
        "https": address,
    }


def request_latency(session, url):
    response = session.get(
        url,
        timeout=(7, 10),
        allow_redirects=True,
        stream=True,
    )

    status = response.status_code
    latency = response.elapsed.total_seconds() * 1000

    response.close()

    if status >= 500:
        raise RuntimeError(f"HTTP_{status}")

    return latency


def test_one(uri):
    proxy = None
    session = None

    try:
        proxy = launch_proxy(uri)

        port = proxy[3]

        session = requests.Session()
        session.trust_env = False
        session.proxies.update(
            proxy_settings(port)
        )

        latencies = []
        successes = 0
        total = len(TEST_URLS) + 2

        for url in TEST_URLS:
            try:
                latencies.append(
                    request_latency(session, url)
                )
                successes += 1

            except requests.exceptions.RequestException:
                pass

            except Exception:
                pass

        # Two additional requests to measure consistency.
        for _ in range(2):
            try:
                latencies.append(
                    request_latency(
                        session,
                        TEST_URLS[0]
                    )
                )
                successes += 1

            except Exception:
                pass

        success_rate = successes / total

        if successes < 2 or not latencies:
            record_failure("TUNNEL_TEST_FAILED")
            return None

        latency = statistics.median(latencies)

        jitter = (
            statistics.pstdev(latencies)
            if len(latencies) > 1
            else 0
        )

        return {
            "uri": uri,
            "latency": round(latency, 2),
            "jitter": round(jitter, 2),
            "success_rate": round(success_rate, 3),
            "successes": successes,
            "attempts": total,
            "download": None,
            "upload": None,
        }

    except subprocess.TimeoutExpired:
        record_failure("SING_BOX_TIMEOUT")

    except Exception as exc:
        record_failure(
            f"{type(exc).__name__}: {str(exc)[:120]}"
        )

    finally:
        if session is not None:
            session.close()

        stop_proxy(proxy)

    return None


def measure_speed(uri):
    proxy = None
    session = None

    try:
        proxy = launch_proxy(uri)
        port = proxy[3]

        session = requests.Session()
        session.trust_env = False
        session.proxies.update(
            proxy_settings(port)
        )

        download_speed = None
        upload_speed = None

        # Optional Cloudflare download test.
        try:
            start = time.monotonic()

            response = session.get(
                CLOUDFLARE_DOWNLOAD,
                timeout=(8, 20),
                stream=True,
            )

            response.raise_for_status()

            downloaded = 0

            for chunk in response.iter_content(65536):
                if chunk:
                    downloaded += len(chunk)

            response.close()

            elapsed = time.monotonic() - start

            if downloaded > 0 and elapsed > 0:
                download_speed = (
                    downloaded * 8 / elapsed / 1_000_000
                )

        except Exception:
            record_failure(
                "CLOUDFLARE_DOWNLOAD_UNAVAILABLE"
            )

        # Optional Cloudflare upload test.
        try:
            payload = os.urandom(512 * 1024)

            start = time.monotonic()

            response = session.post(
                CLOUDFLARE_UPLOAD,
                data=payload,
                headers={
                    "Content-Type": "application/octet-stream"
                },
                timeout=(8, 20),
            )

            response.raise_for_status()

            elapsed = time.monotonic() - start

            if elapsed > 0:
                upload_speed = (
                    len(payload) * 8 / elapsed / 1_000_000
                )

            response.close()

        except Exception:
            record_failure(
                "CLOUDFLARE_UPLOAD_UNAVAILABLE"
            )

        return download_speed, upload_speed

    except Exception:
        record_failure("SPEED_TEST_PROXY_FAILED")
        return None, None

    finally:
        if session is not None:
            session.close()

        stop_proxy(proxy)


def country_key(uri):
    remark = unquote(
        urlsplit(uri).fragment
    )

    flag = re.search(
        r"[\U0001F1E6-\U0001F1FF]{2}",
        remark
    )

    if flag:
        return flag.group(0)

    words = remark.strip().split()

    return words[0].lower() if words else "unknown"


def select_candidates(nodes):
    groups = defaultdict(list)

    for uri in nodes:
        key = country_key(uri)

        digest = hashlib.sha256(
            uri.encode("utf-8")
        ).hexdigest()

        groups[key].append((digest, uri))

    for key in groups:
        groups[key].sort()

    selected = []

    # Round-robin across country/name groups.
    keys = sorted(groups)

    while len(selected) < MAX_CANDIDATES:
        added = False

        for key in keys:
            if groups[key]:
                selected.append(
                    groups[key].pop(0)[1]
                )

                added = True

                if len(selected) >= MAX_CANDIDATES:
                    break

        if not added:
            break

    return selected


def score_result(item):
    stability = item["success_rate"] * 100

    latency_score = max(
        0,
        100 - item["latency"] / 10
    )

    jitter_score = max(
        0,
        100 - item["jitter"] / 5
    )

    download_score = (
        min(100, item["download"] * 2)
        if item["download"] is not None
        else 50
    )

    upload_score = (
        min(100, item["upload"] * 5)
        if item["upload"] is not None
        else 50
    )

    score = (
        stability * 0.35
        + download_score * 0.30
        + latency_score * 0.15
        + jitter_score * 0.15
        + upload_score * 0.05
    )

    return round(score, 2)


def safe_node_info(uri):
    parsed = urlsplit(uri)

    return {
        "server": parsed.hostname,
        "port": parsed.port,
        "remark": unquote(parsed.fragment)[:100],
    }


def write_json(data, filename):
    temp = filename + ".new"

    with open(temp, "w", encoding="utf-8") as file:
        json.dump(
            data,
            file,
            ensure_ascii=False,
            indent=2
        )

    os.replace(temp, filename)


def encode_subscription(nodes, filename):
    content = "\n".join(nodes)

    encoded = base64.b64encode(
        content.encode("utf-8")
    ).decode("ascii")

    temp = filename + ".new"

    with open(temp, "w", encoding="utf-8") as file:
        file.write(encoded)

    os.replace(temp, filename)


def main():
    global SING_BOX

    started = time.time()

    binary = shutil.which(SING_BOX)

    if binary is None and os.path.isfile(SING_BOX):
        binary = os.path.abspath(SING_BOX)

    if binary is None:
        raise RuntimeError("sing-box executable not found")

    SING_BOX = binary

    if not os.path.isfile(CANDIDATES_FILE):
        raise RuntimeError("candidates.json not found")

    with open(
        CANDIDATES_FILE,
        "r",
        encoding="utf-8"
    ) as file:
        nodes = json.load(file)

    if not isinstance(nodes, list):
        raise RuntimeError("Invalid candidates file")

    candidates = select_candidates(nodes)

    print(f"Source candidates: {len(nodes)}")
    print(f"Selected candidates: {len(candidates)}")
    print(f"Workers: {MAX_WORKERS}")

    results = []

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(test_one, uri): uri
            for uri in candidates
        }

        completed = 0

        for future in as_completed(futures):
            completed += 1

            try:
                result = future.result()

                if result:
                    results.append(result)

            except Exception as exc:
                record_failure(
                    f"FUTURE_{type(exc).__name__}"
                )

            if completed % 25 == 0:
                print(
                    f"Progress: {completed}/{len(candidates)} "
                    f"| Working: {len(results)}"
                )

    print(f"Tunnel working: {len(results)}")

    # Only the best preliminary candidates get speed tests.
    results.sort(
        key=lambda x: (
            -x["success_rate"],
            x["latency"],
            x["jitter"],
        )
    )

    speed_candidates = results[:MAX_SPEED_TESTS]

    print(
        f"Speed tests: {len(speed_candidates)}"
    )

    for index, item in enumerate(speed_candidates, 1):
        download, upload = measure_speed(item["uri"])

        item["download"] = (
            round(download, 2)
            if download is not None
            else None
        )

        item["upload"] = (
            round(upload, 2)
            if upload is not None
            else None
        )

        print(
            f"Speed test {index}/{len(speed_candidates)} "
            f"| Download: {item['download']} Mbps "
            f"| Upload: {item['upload']} Mbps"
        )

    for item in results:
        item["score"] = score_result(item)

    results.sort(
        key=lambda x: (
            -x["score"],
            -x["success_rate"],
            x["latency"],
        )
    )

    report = {
        "timestamp": time.strftime(
            "%Y-%m-%d %H:%M:%S UTC",
            time.gmtime()
        ),
        "status": "failed",
        "source_candidates": len(nodes),
        "selected_for_testing": len(candidates),
        "tunnel_successful": len(results),
        "speed_tested": len(speed_candidates),
        "maximum_candidates": MAX_CANDIDATES,
        "maximum_speed_tests": MAX_SPEED_TESTS,
        "required_top_count": TOP_COUNT,
        "ranking_weights": {
            "stability": 35,
            "download": 30,
            "latency": 15,
            "jitter": 15,
            "upload": 5,
        },
        "failures": dict(FAILURE_COUNTS),
        "top_results": [],
        "duration_seconds": round(
            time.time() - started,
            2
        ),
    }

    if len(results) < TOP_COUNT:
        report["reason"] = (
            f"Only {len(results)} working nodes; "
            f"{TOP_COUNT} required. Previous subscriptions preserved."
        )

        write_json(report, REPORT_FILE)

        print(report["reason"])

        raise SystemExit(1)

    top_nodes = results[:TOP_COUNT]

    report["status"] = "success"

    report["top_results"] = [
        {
            **safe_node_info(item["uri"]),
            "score": item["score"],
            "latency_ms": item["latency"],
            "jitter_ms": item["jitter"],
            "success_rate": item["success_rate"],
            "download_mbps": item["download"],
            "upload_mbps": item["upload"],
        }
        for item in top_nodes
    ]

    # Publish only after successful selection of 20 nodes.
    encode_subscription(
        [item["uri"] for item in top_nodes],
        ALL_OUTPUT
    )

    if not os.path.isfile(US_TEMP_FILE):
        raise RuntimeError("US temporary subscription missing")

    os.replace(US_TEMP_FILE, US_OUTPUT)

    report["duration_seconds"] = round(
        time.time() - started,
        2
    )

    write_json(report, REPORT_FILE)

    print("--------------------------------")
    print("SUCCESS")
    print(f"Selected: {len(top_nodes)}")
    print(f"Created: {ALL_OUTPUT}")
    print(f"Created: {US_OUTPUT}")
    print(f"Created: {REPORT_FILE}")
    print("--------------------------------")


if __name__ == "__main__":
    try:
        main()

    except Exception as exc:
        record_failure(
            f"FATAL_{type(exc).__name__}: {str(exc)[:180]}"
        )

        if os.path.isfile(CANDIDATES_FILE):
            write_json(
                {
                    "status": "failed",
                    "error": str(exc)[:500],
                    "failures": dict(FAILURE_COUNTS),
                },
                REPORT_FILE
            )

        raise
