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
CONNECT_TIMEOUT = float(os.environ.get("CONNECT_TIMEOUT", "8"))
READ_TIMEOUT = float(os.environ.get("READ_TIMEOUT", "10"))
STARTUP_TIMEOUT = float(os.environ.get("STARTUP_TIMEOUT", "12"))

MIN_SUCCESS_RATE = float(os.environ.get("MIN_SUCCESS_RATE", "0.75"))
MIN_SUCCESS_REQUESTS = int(os.environ.get("MIN_SUCCESS_REQUESTS", "3"))

TEST_ROUNDS = int(os.environ.get("TEST_ROUNDS", "2"))

SOCKS_PORT_START = 20000
SOCKS_PORT_END = 45000

CANDIDATES_FILE = "candidates.json"

PRIMARY_OUTPUT = "vless-sub.txt"
FALLBACK_OUTPUT = "vless-fallback.txt"
REPORT_OUTPUT = "report.json"

HEALTH_URLS = [
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://cp.cloudflare.com/generate_204",
    "https://www.microsoft.com/",
    "https://www.wikipedia.org/",
]

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"

COUNTRIES = ["US", "NL", "FR"]

USED_PORTS = set()
PORT_LOCK = Lock()


# ============================================================
# FILE HELPERS
# ============================================================

def atomic_write_text(path, content):
    temp_path = path + ".new"

    with open(temp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)

    os.replace(temp_path, path)


def atomic_write_json(path, data):
    temp_path = path + ".new"

    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    os.replace(temp_path, path)


def load_candidates():
    if not os.path.isfile(CANDIDATES_FILE):
        raise FileNotFoundError(CANDIDATES_FILE)

    with open(CANDIDATES_FILE, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError("candidates.json must contain a JSON list")

    candidates = []

    for item in data:
        if not isinstance(item, dict):
            continue

        uri = item.get("uri")

        if not isinstance(uri, str):
            continue

        uri = uri.strip()

        if not uri.startswith("vless://"):
            continue

        item["uri"] = uri
        candidates.append(item)

    return candidates


# ============================================================
# VLESS URI PARSER
# ============================================================

def parse_vless_uri(uri):
    parsed = urlsplit(uri)

    if parsed.scheme.lower() != "vless":
        raise ValueError("Invalid scheme")

    if not parsed.hostname or not parsed.port:
        raise ValueError("Missing server or port")

    if not parsed.username:
        raise ValueError("Missing UUID")

    params = parse_qs(parsed.query, keep_blank_values=True)

    normalized = {}

    for key, values in params.items():
        normalized[key.lower()] = [
            unquote(str(value)) for value in values
        ]

    def get_param(*names, default=""):
        for name in names:
            values = normalized.get(name.lower())

            if values:
                return values[0]

        return default

    return {
        "host": parsed.hostname,
        "port": parsed.port,
        "uuid": unquote(parsed.username),
        "name": unquote(parsed.fragment or ""),
        "params": normalized,
        "security": get_param("security", default="none").lower(),
        "transport": get_param("type", default="tcp").lower(),
        "sni": get_param("sni", "servername", default=""),
        "flow": get_param("flow", default=""),
    }


# ============================================================
# TCP TEST
# ============================================================

def tcp_test(candidate):
    try:
        parsed = parse_vless_uri(candidate["uri"])

        start = time.perf_counter()

        with socket.create_connection(
            (parsed["host"], parsed["port"]),
            timeout=TCP_TIMEOUT
        ):
            latency = (time.perf_counter() - start) * 1000

        return {
            "ok": True,
            "latency": round(latency, 2),
            "error": None,
        }

    except Exception as exc:
        return {
            "ok": False,
            "latency": None,
            "error": str(exc)[:300],
        }


# ============================================================
# SOCKS PORT ALLOCATION
# ============================================================

def allocate_socks_port():
    with PORT_LOCK:
        for port in range(SOCKS_PORT_START, SOCKS_PORT_END):
            if port in USED_PORTS:
                continue

            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind(("127.0.0.1", port))
                sock.close()

                USED_PORTS.add(port)
                return port

            except OSError:
                continue

    raise RuntimeError("No free SOCKS ports available")


def release_socks_port(port):
    with PORT_LOCK:
        USED_PORTS.discard(port)


# ============================================================
# SING-BOX CONFIGURATION
# ============================================================

def build_tls(parsed):
    params = parsed["params"]
    security = parsed["security"]

    if security not in ("tls", "reality"):
        return None

    def get(name, default=""):
        values = params.get(name.lower(), [])
        return values[0] if values else default

    server_name = (
        parsed["sni"]
        or get("sni")
        or get("servername")
        or parsed["host"]
    )

    tls = {
        "enabled": True,
        "server_name": server_name,
    }

    allow_insecure = get("allowInsecure", get("insecure", ""))
    if allow_insecure.lower() in ("1", "true", "yes"):
        tls["insecure"] = True

    alpn = get("alpn")
    if alpn:
        tls["alpn"] = [
            item.strip() for item in alpn.split(",") if item.strip()
        ]

    fingerprint = get("fp")
    if fingerprint:
        tls["utls"] = {
            "enabled": True,
            "fingerprint": fingerprint,
        }

    if security == "reality":
        public_key = get("pbk")
        short_id = get("sid")

        if not public_key:
            raise ValueError("Reality configuration missing public key")

        tls["reality"] = {
            "enabled": True,
            "public_key": public_key,
        }

        if short_id:
            tls["reality"]["short_id"] = short_id

    return tls


def build_transport(parsed):
    transport_type = parsed["transport"]
    params = parsed["params"]

    def get(name, default=""):
        values = params.get(name.lower(), [])
        return values[0] if values else default

    if transport_type in ("", "tcp"):
        return None

    if transport_type == "ws":
        transport = {
            "type": "ws",
        }

        path = get("path", "/")
        if path:
            transport["path"] = path

        host = get("host")
        if host:
            transport["headers"] = {
                "Host": host,
            }

        return transport

    if transport_type == "httpupgrade":
        transport = {
            "type": "httpupgrade",
        }

        path = get("path", "/")
        if path:
            transport["path"] = path

        host = get("host")
        if host:
            transport["host"] = host

        return transport

    if transport_type in ("http", "h2"):
        transport = {
            "type": "http",
        }

        path = get("path", "/")
        if path:
            transport["path"] = path

        host = get("host")
        if host:
            transport["host"] = [
                item.strip() for item in host.split(",") if item.strip()
            ]

        return transport

    if transport_type in ("grpc", "xhttp", "splithttp"):
        raise ValueError(
            "Unsupported transport intentionally excluded: "
            + transport_type
        )

    raise ValueError("Unsupported transport: " + transport_type)


def build_config(parsed, socks_port):
    outbound = {
        "type": "vless",
        "tag": "proxy",
        "server": parsed["host"],
        "server_port": parsed["port"],
        "uuid": parsed["uuid"],
    }

    if parsed["flow"]:
        outbound["flow"] = parsed["flow"]

    tls = build_tls(parsed)

    if tls:
        outbound["tls"] = tls

    transport = build_transport(parsed)

    if transport:
        outbound["transport"] = transport

    return {
        "log": {
            "level": "error",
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

def start_singbox(config, workdir):
    config_path = os.path.join(workdir, "config.json")

    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False)

    command = [
        SING_BOX,
        "run",
        "-c",
        config_path,
    ]

    log_path = os.path.join(workdir, "singbox.log")
    log_file = open(log_path, "w", encoding="utf-8")

    process = subprocess.Popen(
        command,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        cwd=workdir,
    )

    return process, log_file, log_path


def stop_singbox(process, log_file=None):
    if process is not None:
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

    if log_file is not None:
        try:
            log_file.close()
        except Exception:
            pass


def wait_for_proxy(port, process):
    deadline = time.time() + STARTUP_TIMEOUT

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
# REAL TUNNEL TEST
# ============================================================

def request_through_proxy(session, url, proxy_url):
    start = time.perf_counter()

    try:
        response = session.get(
            url,
            proxies={
                "http": proxy_url,
                "https": proxy_url,
            },
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            allow_redirects=True,
            stream=True,
        )

        status = response.status_code
        response.close()

        elapsed = (time.perf_counter() - start) * 1000

        if 200 <= status < 400:
            return {
                "ok": True,
                "latency": round(elapsed, 2),
                "status": status,
                "error": None,
            }

        return {
            "ok": False,
            "latency": round(elapsed, 2),
            "status": status,
            "error": "HTTP status " + str(status),
        }

    except Exception as exc:
        elapsed = (time.perf_counter() - start) * 1000

        return {
            "ok": False,
            "latency": round(elapsed, 2),
            "status": None,
            "error": str(exc)[:300],
        }


def test_real_tunnel(candidate):
    uri = candidate["uri"]

    port = None
    process = None
    log_file = None
    workdir = None

    results = []

    try:
        parsed = parse_vless_uri(uri)

        port = allocate_socks_port()

        workdir = tempfile.mkdtemp(prefix="vless_probe_")

        config = build_config(parsed, port)

        process, log_file, log_path = start_singbox(
            config,
            workdir
        )

        if not wait_for_proxy(port, process):
            error = "sing-box failed to start SOCKS proxy"

            if os.path.isfile(log_path):
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    log_text = f.read()[-1500:]
                    if log_text.strip():
                        error += ": " + log_text

            return {
                "ok": False,
                "success_count": 0,
                "total_requests": 0,
                "success_rate": 0,
                "median_latency": None,
                "jitter": None,
                "error": error[:1800],
                "requests": [],
            }

        proxy_url = "socks5h://127.0.0.1:" + str(port)

        session = requests.Session()
        session.headers.update({
            "User-Agent": USER_AGENT,
            "Connection": "close",
        })

        for round_number in range(TEST_ROUNDS):
            for url in HEALTH_URLS:
                if process.poll() is not None:
                    results.append({
                        "ok": False,
                        "latency": None,
                        "status": None,
                        "error": "sing-box process stopped",
                    })
                    continue

                result = request_through_proxy(
                    session,
                    url,
                    proxy_url
                )

                result["url"] = url
                result["round"] = round_number + 1

                results.append(result)

        session.close()

        total_requests = len(results)

        successful = [
            item for item in results if item["ok"]
        ]

        latencies = [
            item["latency"]
            for item in successful
            if item["latency"] is not None
        ]

        success_count = len(successful)

        success_rate = (
            success_count / total_requests
            if total_requests else 0
        )

        median_latency = (
            statistics.median(latencies)
            if latencies else None
        )

        jitter = None

        if len(latencies) >= 2:
            jitter = statistics.pstdev(latencies)

        accepted = (
            success_count >= MIN_SUCCESS_REQUESTS
            and success_rate >= MIN_SUCCESS_RATE
        )

        return {
            "ok": accepted,
            "success_count": success_count,
            "total_requests": total_requests,
            "success_rate": round(success_rate, 4),
            "median_latency": (
                round(median_latency, 2)
                if median_latency is not None else None
            ),
            "jitter": (
                round(jitter, 2)
                if jitter is not None else None
            ),
            "error": None if accepted else "Tunnel health threshold not met",
            "requests": results,
        }

    except Exception as exc:
        return {
            "ok": False,
            "success_count": sum(1 for item in results if item.get("ok")),
            "total_requests": len(results),
            "success_rate": 0,
            "median_latency": None,
            "jitter": None,
            "error": str(exc)[:1000],
            "requests": results,
        }

    finally:
        stop_singbox(process, log_file)

        if port is not None:
            release_socks_port(port)

        if workdir and os.path.isdir(workdir):
            shutil.rmtree(workdir, ignore_errors=True)


# ============================================================
# SCORING
# ============================================================

def node_score(tunnel_result):
    if not tunnel_result or not tunnel_result.get("ok"):
        return -1

    success_rate = tunnel_result.get("success_rate") or 0
    latency = tunnel_result.get("median_latency")
    jitter = tunnel_result.get("jitter")

    latency = latency if latency is not None else 10000
    jitter = jitter if jitter is not None else 10000

    score = (
        success_rate * 1000
        - min(latency, 5000) * 0.5
        - min(jitter, 3000) * 0.2
    )

    return round(score, 3)


# ============================================================
# PARALLEL TESTING
# ============================================================

def run_tcp_tests(candidates):
    results = [None] * len(candidates)

    print("Starting TCP screening:", len(candidates), flush=True)

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(tcp_test, candidate): index
            for index, candidate in enumerate(candidates)
        }

        completed = 0

        for future in as_completed(futures):
            index = futures[future]

            try:
                results[index] = future.result()
            except Exception as exc:
                results[index] = {
                    "ok": False,
                    "latency": None,
                    "error": str(exc)[:300],
                }

            completed += 1

            if completed % 50 == 0 or completed == len(candidates):
                print(
                    "TCP progress:",
                    completed,
                    "/",
                    len(candidates),
                    flush=True
                )

    return results


def run_tunnel_tests(candidates):
    results = [None] * len(candidates)

    print(
        "Starting real tunnel tests:",
        len(candidates),
        flush=True
    )

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(test_real_tunnel, candidate): index
            for index, candidate in enumerate(candidates)
        }

        completed = 0

        for future in as_completed(futures):
            index = futures[future]

            try:
                results[index] = future.result()
            except Exception as exc:
                results[index] = {
                    "ok": False,
                    "success_count": 0,
                    "total_requests": 0,
                    "success_rate": 0,
                    "median_latency": None,
                    "jitter": None,
                    "error": str(exc)[:1000],
                    "requests": [],
                }

            completed += 1

            if completed % 10 == 0 or completed == len(candidates):
                passed = sum(
                    1 for item in results
                    if item is not None and item.get("ok")
                )

                print(
                    "Tunnel progress:",
                    completed,
                    "/",
                    len(candidates),
                    "| Healthy:",
                    passed,
                    flush=True
                )

    return results


# ============================================================
# REPORT GENERATION
# ============================================================

def build_report_node(candidate, tcp_result, tunnel_result):
    parsed = parse_vless_uri(candidate["uri"])

    tunnel_ok = bool(
        tunnel_result and tunnel_result.get("ok")
    )

    return {
        "name": candidate.get("name") or parsed["name"],
        "country": candidate.get("country", "UNKNOWN"),
        "country_name": candidate.get("country_name", ""),
        "host": parsed["host"],
        "port": parsed["port"],
        "transport": parsed["transport"],
        "security": parsed["security"],
        "tcp": tcp_result,
        "tunnel": tunnel_result,
        "accepted": bool(tcp_result and tcp_result.get("ok") and tunnel_ok),
        "score": node_score(tunnel_result),
    }


def generate_outputs(candidates, tcp_results, tunnel_results):
    primary = []
    fallback = []

    report_nodes = []

    tcp_passed = 0
    tcp_failed = 0
    tunnel_passed = 0

    tunnel_index = 0

    for index, candidate in enumerate(candidates):
        tcp_result = tcp_results[index]

        if tcp_result and tcp_result.get("ok"):
            tcp_passed += 1

            tunnel_result = tunnel_results[tunnel_index]
            tunnel_index += 1

            if tunnel_result and tunnel_result.get("ok"):
                tunnel_passed += 1
                primary.append((candidate, tunnel_result))

            else:
                fallback.append(candidate)

        else:
            tcp_failed += 1
            tunnel_result = None
            fallback.append(candidate)

        try:
            report_node = build_report_node(
                candidate,
                tcp_result,
                tunnel_result
            )
        except Exception as exc:
            report_node = {
                "name": candidate.get("name", ""),
                "country": candidate.get("country", "UNKNOWN"),
                "tcp": tcp_result,
                "tunnel": tunnel_result,
                "accepted": False,
                "error": str(exc)[:500],
            }

        report_nodes.append(report_node)

    primary.sort(
        key=lambda item: item[1].get("score", -1),
        reverse=True
    )

    primary_uris = [
        candidate["uri"] for candidate, _ in primary
    ]

    fallback_uris = [
        candidate["uri"] for candidate in fallback
    ]

    country_stats = {}

    for country in COUNTRIES:
        country_candidates = [
            item for item in candidates
            if item.get("country") == country
        ]

        country_primary = [
            item for item, _ in primary
            if item.get("country") == country
        ]

        country_stats[country] = {
            "candidates": len(country_candidates),
            "healthy": len(country_primary),
        }

    report = {
        "status": "success" if primary_uris else "no_healthy_nodes",
        "summary": {
            "total_candidates": len(candidates),
            "tcp_passed": tcp_passed,
            "tcp_failed": tcp_failed,
            "tunnel_tested": tcp_passed,
            "tunnel_passed": tunnel_passed,
            "primary_count": len(primary_uris),
            "fallback_count": len(fallback_uris),
            "not_tunnel_tested": 0,
        },
        "country_stats": country_stats,
        "settings": {
            "max_workers": MAX_WORKERS,
            "tcp_timeout": TCP_TIMEOUT,
            "connect_timeout": CONNECT_TIMEOUT,
            "read_timeout": READ_TIMEOUT,
            "startup_timeout": STARTUP_TIMEOUT,
            "test_rounds": TEST_ROUNDS,
            "minimum_success_rate": MIN_SUCCESS_RATE,
            "minimum_success_requests": MIN_SUCCESS_REQUESTS,
            "grpc_enabled": False,
            "all_tcp_positive_nodes_tested": True,
        },
        "nodes": report_nodes,
    }

    # Save report even if no healthy node exists.
    atomic_write_json(REPORT_OUTPUT, report)

    # Never overwrite the previous primary subscription with an empty file.
    if not primary_uris:
        raise RuntimeError(
            "No healthy tunnel nodes found. "
            "Previous subscription files were preserved."
        )

    atomic_write_text(
        PRIMARY_OUTPUT,
        "\n".join(primary_uris) + "\n"
    )

    atomic_write_text(
        FALLBACK_OUTPUT,
        "\n".join(fallback_uris) + ("\n" if fallback_uris else "")
    )

    return report


# ============================================================
# SING-BOX VALIDATION
# ============================================================

def validate_singbox():
    if not os.path.isfile(SING_BOX):
        raise FileNotFoundError(
            "sing-box executable not found: " + SING_BOX
        )

    if os.name != "nt":
        os.chmod(SING_BOX, 0o755)

    result = subprocess.run(
        [SING_BOX, "version"],
        capture_output=True,
        text=True,
        timeout=15,
    )

    if result.returncode != 0:
        raise RuntimeError(
            "sing-box version check failed: "
            + (result.stderr or result.stdout)[-1000:]
        )

    print("sing-box version:", result.stdout.strip(), flush=True)


# ============================================================
# MAIN
# ============================================================

def main():
    started = time.time()

    if MAX_WORKERS < 1:
        raise ValueError("MAX_WORKERS must be at least 1")

    if TEST_ROUNDS < 1:
        raise ValueError("TEST_ROUNDS must be at least 1")

    if not 0 <= MIN_SUCCESS_RATE <= 1:
        raise ValueError("MIN_SUCCESS_RATE must be between 0 and 1")

    validate_singbox()

    candidates = load_candidates()

    if not candidates:
        raise RuntimeError("No valid VLESS candidates found")

    print("Candidates loaded:", len(candidates), flush=True)

    tcp_results = run_tcp_tests(candidates)

    tcp_positive = [
        candidate
        for candidate, result in zip(candidates, tcp_results)
        if result and result.get("ok")
    ]

    print(
        "TCP-positive candidates:",
        len(tcp_positive),
        flush=True
    )

    # Every TCP-positive candidate is tested.
    tunnel_results = run_tunnel_tests(tcp_positive)

    report = generate_outputs(
        candidates,
        tcp_results,
        tunnel_results
    )

    report["elapsed_seconds"] = round(
        time.time() - started,
        2
    )

    atomic_write_json(REPORT_OUTPUT, report)

    summary = report["summary"]

    print("\n========== FINAL REPORT ==========", flush=True)
    print("Total candidates:", summary["total_candidates"], flush=True)
    print("TCP passed:", summary["tcp_passed"], flush=True)
    print("TCP failed:", summary["tcp_failed"], flush=True)
    print("Tunnel tested:", summary["tunnel_tested"], flush=True)
    print("Tunnel passed:", summary["tunnel_passed"], flush=True)
    print("Primary nodes:", summary["primary_count"], flush=True)
    print("Fallback nodes:", summary["fallback_count"], flush=True)
    print("Elapsed seconds:", report["elapsed_seconds"], flush=True)
    print("==================================", flush=True)


if __name__ == "__main__":
    main()
