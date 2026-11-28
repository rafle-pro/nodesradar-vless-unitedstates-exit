import os
import re
import json
import time
import base64
import binascii
import socket
import shutil
import tempfile
import subprocess
import statistics
import hashlib
import requests

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from urllib.parse import urlsplit, parse_qs, unquote


# ============================================================
# SETTINGS
# ============================================================

SING_BOX = os.environ.get("SING_BOX", "./sing-box")

MAX_WORKERS = max(1, int(os.environ.get("MAX_WORKERS", "8")))
MAX_CANDIDATES = max(1, int(os.environ.get("MAX_CANDIDATES", "600")))
MAX_SPEED_TESTS = max(0, int(os.environ.get("MAX_SPEED_TESTS", "50")))

TOP_COUNT = 20
MIN_SUCCESS_RATE = 0.80
MAX_LATENCY_MS = 2000

HEALTH_URLS = [
    "https://www.google.com/generate_204",
    "https://www.wikipedia.org/",
    "https://www.microsoft.com/",
]
JITTER_URL = "https://www.microsoft.com/"

CLOUDFLARE_DOWNLOAD = "https://speed.cloudflare.com/__down?bytes=2000000"
CLOUDFLARE_UPLOAD = "https://speed.cloudflare.com/__up"

CONNECT_TIMEOUT = 5
READ_TIMEOUT = 7

CANDIDATES_FILE = "candidates.json"
US_TEMP_FILE = "us_subscription.tmp"

ALL_OUTPUT = "vless-ws-tls-all.txt"
US_OUTPUT = "vless-ws-tls.txt"
REPORT_FILE = "report.json"

MAX_PER_ENDPOINT = 3

RANKING_WEIGHTS = {
    "stability": 50,
    "latency": 25,
    "jitter": 15,
    "speed": 10,
}

FAILURE_COUNTS = Counter()
FAILURE_LOCK = Lock()


# ============================================================
# GENERAL HELPERS
# ============================================================

def record_failure(reason):
    with FAILURE_LOCK:
        FAILURE_COUNTS[str(reason)[:180]] += 1


def short_error(exc):
    message = str(exc).replace("\n", " ").strip()
    return f"{type(exc).__name__}: {message[:180]}"


def params_of(parsed):
    return {
        key: values[-1]
        for key, values in parse_qs(
            parsed.query, keep_blank_values=True
        ).items()
    }


def decode_subscription_file(filename):
    """
    Read a plain-text or Base64 subscription file.
    Supports standard and URL-safe Base64, with or without padding.
    Missing files are treated as an empty subscription.
    """
    if not os.path.isfile(filename):
        return []

    try:
        with open(filename, "r", encoding="utf-8-sig") as file:
            content = file.read().strip()
    except OSError as exc:
        record_failure(f"US_SUBSCRIPTION_READ_{short_error(exc)}")
        return []

    if not content:
        return []

    decoded_content = None
    compact = re.sub(r"\s+", "", content)

    # Try Base64 only when the content does not already look like links.
    if "vless://" not in content.lower():
        candidates = [compact]

        # Add missing padding; support URL-safe alphabet.
        padded = compact + ("=" * (-len(compact) % 4))
        candidates.append(padded)

        for candidate in candidates:
            try:
                raw = base64.urlsafe_b64decode(candidate.encode("ascii"))
                text = raw.decode("utf-8-sig")
                if "vless://" in text.lower():
                    decoded_content = text
                    break
            except (ValueError, UnicodeError, binascii.Error):
                continue

    if decoded_content is not None:
        content = decoded_content

    nodes = []
    seen = set()

    for line in content.splitlines():
        line = line.strip().lstrip("\ufeff")
        if line.lower().startswith("vless://") and line not in seen:
            seen.add(line)
            nodes.append(line)

    return nodes


def load_candidates():
    if not os.path.isfile(CANDIDATES_FILE):
        raise RuntimeError("candidates.json not found")

    with open(CANDIDATES_FILE, "r", encoding="utf-8") as file:
        nodes = json.load(file)

    if not isinstance(nodes, list):
        raise RuntimeError("Invalid candidates.json format")

    unique = []
    seen = set()

    for node in nodes:
        if not isinstance(node, str):
            continue
        node = node.strip()
        if not node.lower().startswith("vless://"):
            continue
        if node not in seen:
            seen.add(node)
            unique.append(node)

    if not unique:
        raise RuntimeError("No valid VLESS candidates")

    return unique


def country_key(uri):
    remark = unquote(urlsplit(uri).fragment or "")

    flag = re.search(r"[\U0001F1E6-\U0001F1FF]{2}", remark)
    if flag:
        return flag.group(0)

    words = remark.strip().split()
    return words[0].lower() if words else "unknown"


def is_us_node(uri):
    remark = unquote(urlsplit(uri).fragment or "").lower()

    patterns = [
        r"\busa\b",
        r"\bu\.s\.a\.?\b",
        r"\bunited[\s_-]+states\b",
        r"\bunited[\s_-]+states[\s_-]+of[\s_-]+america\b",
        r"🇺🇸",
        r"\bamerica\b",
        r"^us$",
        r"\bus[-_ ]\w+",
        r"\b(us|usa)[-_ ]?\d+\b",
    ]

    return any(re.search(pattern, remark) for pattern in patterns)


def endpoint_key(uri):
    parsed = urlsplit(uri)
    try:
        port = parsed.port or 0
    except ValueError:
        port = 0
    return ((parsed.hostname or "").lower(), port)


def select_candidates(nodes):
    groups = defaultdict(list)

    for uri in nodes:
        key = country_key(uri)
        digest = hashlib.sha256(uri.encode("utf-8")).hexdigest()
        groups[key].append((digest, uri))

    for key in groups:
        groups[key].sort()

    selected = []
    keys = sorted(groups)

    while len(selected) < MAX_CANDIDATES:
        added = False
        for key in keys:
            if groups[key]:
                selected.append(groups[key].pop(0)[1])
                added = True
                if len(selected) >= MAX_CANDIDATES:
                    break
        if not added:
            break

    return selected


# ============================================================
# SING-BOX CONFIGURATION
# ============================================================

def build_outbound(uri):
    parsed = urlsplit(uri)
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
            "path": unquote(params.get("path", "/")),
        },
    }

    if params.get("alpn"):
        outbound["tls"]["alpn"] = params["alpn"].split(",")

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
    deadline = time.monotonic() + 8

    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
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
        config_path = os.path.join(folder.name, "config.json")
        with open(config_path, "w", encoding="utf-8") as file:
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


def create_session(port):
    address = f"socks5h://127.0.0.1:{port}"
    session = requests.Session()
    session.trust_env = False
    session.proxies.update({"http": address, "https": address})
    session.headers.update({
        "User-Agent": "Mozilla/5.0",
        "Accept": "*/*",
    })
    return session


# ============================================================
# HEALTH, LATENCY AND JITTER
# ============================================================

def request_latency(session, url):
    response = session.get(
        url,
        timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
        allow_redirects=True,
        stream=True,
    )

    try:
        status = response.status_code
        latency = response.elapsed.total_seconds() * 1000

        # 4xx (except proxy-auth 407) still proves that the
        # remote HTTP endpoint was reached. 5xx is rejected.
        if status >= 500:
            raise RuntimeError(f"HTTP_{status}")
        if status == 407:
            raise RuntimeError("HTTP_PROXY_AUTH_REQUIRED")

        return latency, status
    finally:
        response.close()


def test_one(uri):
    proxy = None
    session = None

    try:
        proxy = launch_proxy(uri)
        session = create_session(proxy[3])

        all_latencies = []
        jitter_latencies = []
        successful = 0
        attempts = 6
        request_errors = []

        for url in HEALTH_URLS:
            try:
                latency, _ = request_latency(session, url)
                all_latencies.append(latency)
                successful += 1
            except Exception as exc:
                request_errors.append(short_error(exc))

        for _ in range(3):
            try:
                latency, _ = request_latency(session, JITTER_URL)
                all_latencies.append(latency)
                jitter_latencies.append(latency)
                successful += 1
            except Exception as exc:
                request_errors.append(short_error(exc))

        success_rate = successful / attempts

        if not all_latencies:
            record_failure("HEALTH_CHECK_FAILED")
            return None

        latency = statistics.median(all_latencies)
        jitter = (
            statistics.pstdev(jitter_latencies)
            if len(jitter_latencies) >= 2
            else None
        )

        if success_rate < MIN_SUCCESS_RATE or latency > MAX_LATENCY_MS:
            record_failure("HEALTH_CHECK_FAILED")
            return None

        return {
            "uri": uri,
            "latency": round(latency, 2),
            "jitter": round(jitter, 2) if jitter is not None else None,
            "success_rate": round(success_rate, 3),
            "successes": successful,
            "attempts": attempts,
            "request_errors": request_errors[:6],
            "download": None,
            "upload": None,
            "download_diagnostic": None,
            "upload_diagnostic": None,
            "speed_proxy_error": None,
        }

    except subprocess.TimeoutExpired:
        record_failure("SING_BOX_TIMEOUT")
    except Exception as exc:
        record_failure(short_error(exc))
    finally:
        if session is not None:
            session.close()
        stop_proxy(proxy)

    return None


# ============================================================
# OPTIONAL SPEED TESTS
# ============================================================

def speed_request(session, method, url, **kwargs):
    started = time.monotonic()
    response = None

    # Internal metadata must never be passed to requests.request().
    payload_size = kwargs.pop("_payload_size", None)

    try:
        response = session.request(method, url, **kwargs)
        status = response.status_code

        if status < 200 or status >= 300:
            return {
                "ok": False,
                "http_status": status,
                "error": f"HTTP_{status}",
                "elapsed_seconds": round(time.monotonic() - started, 3),
                "bytes": 0,
                "mbps": None,
            }

        if method.upper() == "GET":
            total_bytes = 0
            for chunk in response.iter_content(65536):
                if chunk:
                    total_bytes += len(chunk)
        else:
            if payload_size is None:
                content_length = response.request.headers.get("Content-Length")
                payload_size = int(content_length) if content_length else 0
            total_bytes = int(payload_size)

        elapsed = time.monotonic() - started
        if total_bytes <= 0 or elapsed <= 0:
            raise RuntimeError("EMPTY_SPEED_RESPONSE")

        mbps = total_bytes * 8 / elapsed / 1_000_000

        return {
            "ok": True,
            "http_status": status,
            "error": None,
            "elapsed_seconds": round(elapsed, 3),
            "bytes": total_bytes,
            "mbps": round(mbps, 2),
        }

    except Exception as exc:
        status = response.status_code if response is not None else None
        return {
            "ok": False,
            "http_status": status,
            "error": short_error(exc),
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "bytes": 0,
            "mbps": None,
        }
    finally:
        if response is not None:
            response.close()


def measure_speed(uri):
    proxy = None
    session = None

    result = {
        "download": None,
        "upload": None,
        "download_diagnostic": None,
        "upload_diagnostic": None,
        "speed_proxy_error": None,
    }

    try:
        proxy = launch_proxy(uri)
        session = create_session(proxy[3])

        download = speed_request(
            session,
            "GET",
            CLOUDFLARE_DOWNLOAD,
            timeout=(CONNECT_TIMEOUT, 20),
            stream=True,
        )
        result["download"] = download["mbps"]
        result["download_diagnostic"] = download

        payload = os.urandom(512 * 1024)
        upload = speed_request(
            session,
            "POST",
            CLOUDFLARE_UPLOAD,
            data=payload,
            headers={"Content-Type": "application/octet-stream"},
            timeout=(CONNECT_TIMEOUT, 20),
            _payload_size=len(payload),
        )
        result["upload"] = upload["mbps"]
        result["upload_diagnostic"] = upload

        if not download["ok"]:
            record_failure("SPEED_DOWNLOAD_FAILED")
        if not upload["ok"]:
            record_failure("SPEED_UPLOAD_FAILED")

    except Exception as exc:
        result["speed_proxy_error"] = short_error(exc)
        record_failure("SPEED_TEST_PROXY_FAILED")
    finally:
        if session is not None:
            session.close()
        stop_proxy(proxy)

    return result


# ============================================================
# RANKING
# ============================================================

def latency_score(value):
    if value is None:
        return None
    return max(0, min(100, 100 - value / 10))


def jitter_score(value):
    if value is None:
        return None
    return max(0, min(100, 100 - value / 5))


def speed_score(item):
    values = []
    if item.get("download") is not None:
        values.append(min(100, item["download"] * 2))
    if item.get("upload") is not None:
        values.append(min(100, item["upload"] * 5))
    return statistics.mean(values) if values else None


def score_result(item):
    metrics = {
        "stability": (
            item["success_rate"] * 100,
            RANKING_WEIGHTS["stability"],
        ),
        "latency": (
            latency_score(item["latency"]),
            RANKING_WEIGHTS["latency"],
        ),
        "jitter": (
            jitter_score(item["jitter"]),
            RANKING_WEIGHTS["jitter"],
        ),
        "speed": (
            speed_score(item),
            RANKING_WEIGHTS["speed"],
        ),
    }

    weighted_total = 0
    active_weight = 0
    active_metrics = []

    for name, (value, weight) in metrics.items():
        if value is None:
            continue
        weighted_total += value * weight
        active_weight += weight
        active_metrics.append(name)

    if not active_weight:
        return 0, active_metrics

    return round(weighted_total / active_weight, 2), active_metrics


def select_top_nodes(results):
    ranked = sorted(
        results,
        key=lambda item: (
            -item["score"],
            -item["success_rate"],
            item["latency"],
            item["jitter"] if item["jitter"] is not None else float("inf"),
        ),
    )

    selected = []
    endpoint_counts = Counter()
    selected_uris = set()

    for item in ranked:
        key = endpoint_key(item["uri"])
        if endpoint_counts[key] >= MAX_PER_ENDPOINT:
            continue

        selected.append(item)
        selected_uris.add(item["uri"])
        endpoint_counts[key] += 1

        if len(selected) == TOP_COUNT:
            return selected

    # Relax endpoint cap only if needed to reach 20.
    for item in ranked:
        if item["uri"] in selected_uris:
            continue
        selected.append(item)
        selected_uris.add(item["uri"])
        if len(selected) == TOP_COUNT:
            break

    return selected


# ============================================================
# REPORT AND OUTPUT HELPERS
# ============================================================

def safe_node_info(uri):
    parsed = urlsplit(uri)
    try:
        port = parsed.port
    except ValueError:
        port = None

    return {
        "server": parsed.hostname,
        "port": port,
        "remark": unquote(parsed.fragment or "")[:100],
    }


def public_result(item):
    return {
        **safe_node_info(item["uri"]),
        "score": item["score"],
        "score_basis": item["score_basis"],
        "latency_ms": item["latency"],
        "jitter_ms": item["jitter"],
        "success_rate": item["success_rate"],
        "download_mbps": item["download"],
        "upload_mbps": item["upload"],
        "download_diagnostic": item["download_diagnostic"],
        "upload_diagnostic": item["upload_diagnostic"],
        "speed_proxy_error": item.get("speed_proxy_error"),
        "request_errors": item.get("request_errors", []),
    }


def write_json(data, filename):
    temp = filename + ".new"
    try:
        with open(temp, "w", encoding="utf-8") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
        os.replace(temp, filename)
    finally:
        if os.path.exists(temp):
            os.remove(temp)


def encode_subscription(nodes, filename):
    if not nodes:
        raise RuntimeError(f"Refusing to create empty subscription: {filename}")

    content = "\n".join(nodes)
    encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
    temp = filename + ".new"

    with open(temp, "w", encoding="utf-8") as file:
        file.write(encoded)

    return temp


def publish_pair(global_nodes, us_nodes):
    if len(global_nodes) != TOP_COUNT:
        raise RuntimeError("Global subscription must contain 20 nodes")
    if not us_nodes:
        raise RuntimeError("No healthy US nodes; previous outputs preserved")

    global_temp = encode_subscription(global_nodes, ALL_OUTPUT)
    us_temp = None
    targets = []
    backups = {}
    replaced = []
    committed = False

    try:
        us_temp = encode_subscription(us_nodes, US_OUTPUT)
        targets = [(global_temp, ALL_OUTPUT), (us_temp, US_OUTPUT)]

        # Prepare backups before replacing either output.
        for _, target in targets:
            if os.path.exists(target):
                backup = target + ".backup"
                shutil.copy2(target, backup)
                backups[target] = backup

        for temp, target in targets:
            os.replace(temp, target)
            replaced.append(target)

        committed = True

    except Exception:
        rollback_errors = []

        for target in reversed(replaced):
            backup = backups.get(target)
            try:
                if backup and os.path.exists(backup):
                    os.replace(backup, target)
                elif os.path.exists(target):
                    os.remove(target)
            except Exception as rollback_exc:
                rollback_errors.append(
                    f"{target}: {short_error(rollback_exc)}"
                )

        if rollback_errors:
            raise RuntimeError(
                "Publication failed and rollback was incomplete: "
                + "; ".join(rollback_errors)
            )
        raise

    finally:
        for temp in (global_temp, us_temp):
            if temp and os.path.exists(temp):
                os.remove(temp)

        # Keep backups if rollback itself failed; otherwise remove them.
        if committed:
            for backup in backups.values():
                if os.path.exists(backup):
                    os.remove(backup)


# ============================================================
# MAIN
# ============================================================

def failure_report(reason, started, **extra):
    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "status": "failed",
        "reason": reason,
        "failures": dict(FAILURE_COUNTS),
        "previous_subscriptions_preserved": True,
        "duration_seconds": round(time.monotonic() - started, 2),
        **extra,
    }


def main():
    global SING_BOX
    started = time.monotonic()

    binary = shutil.which(SING_BOX)
    if binary is None and os.path.isfile(SING_BOX):
        binary = os.path.abspath(SING_BOX)
    if binary is None:
        raise RuntimeError("sing-box executable not found")
    SING_BOX = binary

    nodes = load_candidates()
    candidates = select_candidates(nodes)

    # US detection uses both the optional temporary subscription
    # and the country/flag in each candidate's remark.
    us_temp_nodes = set(decode_subscription_file(US_TEMP_FILE))
    candidate_set = set(nodes)

    us_candidates = {
        uri for uri in nodes if is_us_node(uri)
    }
    us_candidates.update(us_temp_nodes.intersection(candidate_set))

    if not os.path.isfile(US_TEMP_FILE):
        print("Notice: us_subscription.tmp not found; US remark fallback enabled")

    print("========================================")
    print("VLESS WS TLS HEALTH AND STABILITY TEST")
    print("========================================")
    print(f"Source candidates: {len(nodes)}")
    print(f"Selected candidates: {len(candidates)}")
    print(f"US candidates: {len(us_candidates)}")
    print(f"Workers: {MAX_WORKERS}")
    print(f"Speed test limit: {MAX_SPEED_TESTS}")
    print("----------------------------------------")

    results = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {executor.submit(test_one, uri): uri for uri in candidates}
        completed = 0

        for future in as_completed(futures):
            completed += 1
            try:
                result = future.result()
                if result is not None:
                    results.append(result)
            except Exception as exc:
                record_failure(f"FUTURE_{short_error(exc)}")

            if completed % 25 == 0 or completed == len(candidates):
                print(
                    f"Progress: {completed}/{len(candidates)}"
                    f" | Healthy: {len(results)}"
                )

    print("----------------------------------------")
    print(f"Healthy nodes: {len(results)}")

    if len(results) < TOP_COUNT:
        reason = (
            f"Only {len(results)} healthy nodes; {TOP_COUNT} required. "
            "Previous subscriptions preserved."
        )
        report = failure_report(
            reason,
            started,
            source_candidates=len(nodes),
            selected_for_testing=len(candidates),
            tunnel_successful=len(results),
            required_top_count=TOP_COUNT,
        )
        write_json(report, REPORT_FILE)
        print(reason)
        raise SystemExit(1)

    # Initial order: health/stability, latency and jitter.
    for item in results:
        item["score"], item["score_basis"] = score_result(item)

    results.sort(
        key=lambda item: (
            -item["success_rate"],
            item["latency"],
            item["jitter"] if item["jitter"] is not None else float("inf"),
        )
    )

    speed_candidates = results[:min(MAX_SPEED_TESTS, len(results))]
    print("----------------------------------------")
    print(f"Optional speed tests: {len(speed_candidates)}")

    # Speed tests are deliberately optional and sequential to avoid
    # creating too many simultaneous sing-box processes.
    for index, item in enumerate(speed_candidates, 1):
        speed = measure_speed(item["uri"])
        item.update(speed)
        item["score"], item["score_basis"] = score_result(item)

        download_error = (
            (item["download_diagnostic"] or {}).get("error")
        )
        upload_error = (
            (item["upload_diagnostic"] or {}).get("error")
        )

        print(
            f"Speed {index}/{len(speed_candidates)}"
            f" | Download: {item['download']}"
            f" | Upload: {item['upload']}"
            f" | Download error: {download_error}"
            f" | Upload error: {upload_error}"
        )

    # Re-score every healthy node. Missing speed values are excluded
    # and remaining weights are normalized.
    for item in results:
        item["score"], item["score_basis"] = score_result(item)

    top_nodes = select_top_nodes(results)
    if len(top_nodes) != TOP_COUNT:
        reason = "Could not select exactly 20 global nodes"
        write_json(
            failure_report(
                reason,
                started,
                healthy_nodes=len(results),
                required_top_count=TOP_COUNT,
            ),
            REPORT_FILE,
        )
        raise SystemExit(1)

    # US output contains only healthy nodes classified as US by remark
    # or present in the decoded US temporary subscription.
    us_results = [item for item in results if item["uri"] in us_candidates]

    if not us_results:
        reason = (
            "No healthy US nodes were found among tested candidates. "
            "Previous subscriptions preserved."
        )
        report = failure_report(
            reason,
            started,
            source_candidates=len(nodes),
            selected_for_testing=len(candidates),
            tunnel_successful=len(results),
            us_healthy_count=0,
            required_top_count=TOP_COUNT,
        )
        write_json(report, REPORT_FILE)
        print(reason)
        raise SystemExit(1)

    us_results.sort(
        key=lambda item: (
            -item["score"],
            -item["success_rate"],
            item["latency"],
            item["jitter"] if item["jitter"] is not None else float("inf"),
        )
    )

    report = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "status": "ready_to_publish",
        "ranking_method": "stability_first_latency_jitter_optional_speed",
        "source_candidates": len(nodes),
        "selected_for_testing": len(candidates),
        "tunnel_successful": len(results),
        "healthy_nodes": len(results),
        "speed_tested": len(speed_candidates),
        "successful_download_tests": sum(
            1 for item in speed_candidates if item["download"] is not None
        ),
        "successful_upload_tests": sum(
            1 for item in speed_candidates if item["upload"] is not None
        ),
        "required_top_count": TOP_COUNT,
        "health_thresholds": {
            "minimum_success_rate": MIN_SUCCESS_RATE,
            "maximum_latency_ms": MAX_LATENCY_MS,
            "health_urls": HEALTH_URLS,
            "jitter_url": JITTER_URL,
            "jitter_repeated_requests": 3,
        },
        "us_detection": {
            "temporary_file": US_TEMP_FILE,
            "temporary_file_exists": os.path.isfile(US_TEMP_FILE),
            "remark_fallback_enabled": True,
            "us_candidates": len(us_candidates),
            "healthy_us_nodes": len(us_results),
            "geo_ip_lookup": False,
        },
        "ranking_weights": RANKING_WEIGHTS,
        "missing_speed_policy": (
            "Missing speed measurements are excluded from scoring; "
            "remaining weights are normalized."
        ),
        "endpoint_diversity": {
            "initial_max_per_endpoint": MAX_PER_ENDPOINT,
            "fallback": "Fill remaining slots from ranked nodes if required.",
        },
        "failures": dict(FAILURE_COUNTS),
        "top_results": [public_result(item) for item in top_nodes],
        "us_results": [public_result(item) for item in us_results],
        "global_selected": len(top_nodes),
        "us_healthy_count": len(us_results),
        "duration_seconds": round(time.monotonic() - started, 2),
    }

    # Preserve diagnostic report even if publication fails.
    write_json(report, REPORT_FILE)

    publish_pair(
        [item["uri"] for item in top_nodes],
        [item["uri"] for item in us_results],
    )

    report["status"] = "success"
    report["duration_seconds"] = round(time.monotonic() - started, 2)
    write_json(report, REPORT_FILE)

    print("========================================")
    print("SUCCESS")
    print(f"Healthy nodes: {len(results)}")
    print(f"Global subscription: {len(top_nodes)}")
    print(f"US subscription: {len(us_results)}")
    print(f"Speed tested: {len(speed_candidates)}")
    print(f"Created: {ALL_OUTPUT}")
    print(f"Created: {US_OUTPUT}")
    print(f"Created: {REPORT_FILE}")
    print("========================================")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        record_failure(f"FATAL_{short_error(exc)}")
        failure_report_data = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "status": "failed",
            "error": short_error(exc),
            "failures": dict(FAILURE_COUNTS),
            "previous_subscriptions_preserved": True,
        }
        try:
            write_json(failure_report_data, REPORT_FILE)
        except Exception:
            pass
        raise
