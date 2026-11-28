
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import parse_qs, unquote, urlsplit

import requests

SING_BOX = os.environ.get("SING_BOX", "./sing-box")
MAX_WORKERS = 12

TEST_URLS = [
    "https://gemini.google.com/",
    "https://generativelanguage.googleapis.com/",
]

FAILURE_COUNTS = Counter()
FAILURE_LOCK = Lock()


def record_failure(reason):
    with FAILURE_LOCK:
        FAILURE_COUNTS[reason] += 1


def params_of(parsed):
    return {
        key: values[-1]
        for key, values in parse_qs(
            parsed.query, keep_blank_values=True
        ).items()
    }


def host_port(parsed):
    if not parsed.hostname or not parsed.port:
        raise ValueError("Missing host or port")
    return parsed.hostname, parsed.port


def tls_config(params):
    if params.get("security", "").lower() != "tls":
        return None

    tls = {
        "enabled": True,
        "server_name": (
            params.get("sni")
            or params.get("servername")
            or ""
        ),
        "insecure": params.get(
            "allowInsecure", "0"
        ).lower() in ("1", "true"),
    }

    if params.get("alpn"):
        tls["alpn"] = params["alpn"].split(",")

    if params.get("fp"):
        tls["utls"] = {
            "enabled": True,
            "fingerprint": params["fp"],
        }

    return tls


def parse_vless(parsed, params):
    host, port = host_port(parsed)
    user_id = unquote(parsed.username or "")

    if not user_id:
        raise ValueError("Missing VLESS UUID")

    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "uuid": user_id,
    }

    tls = tls_config(params)
    if tls:
        outbound["tls"] = tls

    transport = {
        "type": "ws",
        "path": params.get("path", "/"),
    }

    if params.get("host"):
        transport["headers"] = {
            "Host": params["host"]
        }

    outbound["transport"] = transport
    return outbound


def build_outbound(uri):
    parsed = urlsplit(uri.strip())
    params = params_of(parsed)

    if parsed.scheme.lower() != "vless":
        raise ValueError("Unsupported protocol")

    if params.get("type", "").lower() != "ws":
        raise ValueError("Not a WebSocket node")

    if params.get("security", "").lower() != "tls":
        raise ValueError("Not a TLS node")

    return parse_vless(parsed, params)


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
                timeout=0.3,
            ):
                return True
        except OSError:
            time.sleep(0.2)

    return False


def test_gemini(port):
    proxy = f"socks5h://127.0.0.1:{port}"
    proxies = {
        "http": proxy,
        "https": proxy,
    }

    successful_latencies = []
    errors = []

    for url in TEST_URLS:
        for attempt in range(2):
            try:
                response = requests.get(
                    url,
                    proxies=proxies,
                    headers={
                        "User-Agent": "Mozilla/5.0"
                    },
                    timeout=(15, 20),
                    allow_redirects=True,
                )

                status = response.status_code

                accepted = (
                    200 <= status < 400
                    or (
                        "generativelanguage.googleapis.com" in url
                        and status == 404
                    )
                )

                if accepted:
                    latency = (
                        response.elapsed.total_seconds() * 1000
                    )
                    successful_latencies.append(latency)
                    break

                errors.append(f"HTTP_{status}")

            except requests.exceptions.ConnectTimeout:
                errors.append("CONNECT_TIMEOUT")

            except requests.exceptions.ReadTimeout:
                errors.append("READ_TIMEOUT")

            except requests.exceptions.ProxyError as exc:
                errors.append(
                    f"PROXY_ERROR: {str(exc)[:180]}"
                )

            except requests.exceptions.RequestException as exc:
                errors.append(
                    f"REQUEST_ERROR: {type(exc).__name__}: {str(exc)[:180]}"
                )

            if attempt == 0:
                time.sleep(1)

    if successful_latencies:
        return round(min(successful_latencies), 2)

    record_failure(
        errors[-1] if errors else "GEMINI_UNREACHABLE"
    )
    return None


def test_one(uri):
    process = None

    try:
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

        with tempfile.TemporaryDirectory() as folder:
            config_path = os.path.join(
                folder, "config.json"
            )

            with open(
                config_path, "w", encoding="utf-8"
            ) as file:
                json.dump(config, file)

            check = subprocess.run(
                [
                    SING_BOX,
                    "check",
                    "-c",
                    config_path,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )

            if check.returncode != 0:
                record_failure("INVALID_SING_BOX_CONFIG")
                return None

            with open(os.devnull, "w") as devnull:
                process = subprocess.Popen(
                    [
                        SING_BOX,
                        "run",
                        "-c",
                        config_path,
                    ],
                    stdout=devnull,
                    stderr=devnull,
                )

                if not wait_for_proxy(port, process):
                    record_failure("SING_BOX_START_FAILED")
                    return None

                latency = test_gemini(port)

                if latency is None:
                    return None

        return {
            "uri": uri,
            "latency": latency,
            "status": "working",
        }

    except subprocess.TimeoutExpired:
        record_failure("SING_BOX_TIMEOUT")
        return None

    except Exception as exc:
        record_failure(
            f"EXCEPTION_{type(exc).__name__}: {str(exc)[:180]}"
        )
        return None

    finally:
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=3)
            except Exception:
                process.kill()


def probe_all(nodes):
    global SING_BOX

    FAILURE_COUNTS.clear()

    binary = shutil.which(SING_BOX)

    if binary is None and os.path.isfile(SING_BOX):
        binary = os.path.abspath(SING_BOX)

    if binary is None:
        raise RuntimeError("sing-box executable not found")

    SING_BOX = binary
    results = []

    print(f"Testing {len(nodes)} nodes...")
    print(f"Workers: {MAX_WORKERS}")

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = [
            executor.submit(test_one, node)
            for node in nodes
        ]

        completed = 0

        for future in as_completed(futures):
            completed += 1

            try:
                result = future.result()
                if result:
                    results.append(result)

            except Exception as exc:
                record_failure(
                    f"FUTURE_{type(exc).__name__}: {str(exc)[:180]}"
                )

            if completed % 25 == 0:
                print(
                    f"Progress: {completed}/{len(nodes)} | "
                    f"Working: {len(results)}"
                )

    results.sort(
        key=lambda item: item["latency"]
    )

    print("\nFailure diagnostics:")

    if FAILURE_COUNTS:
        for reason, count in FAILURE_COUNTS.most_common():
            print(f"{reason}: {count}")
    else:
        print("No failures recorded.")

    print(f"\nWorking nodes: {len(results)}")

    if results:
        print(
            f"Best measured response time: "
            f"{results[0]['latency']} ms"
        )

    return results
