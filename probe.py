import base64
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import unquote, urlsplit

import requests

XRAY = os.environ.get("XRAY_PATH", "./xray")
TEST_URLS = [
    "https://generativelanguage.googleapis.com/",
    "https://gemini.google.com/",
]
TIMEOUT = 9
MAX_WORKERS = 12


def decode_subscription(data):
    data = data.strip()
    if not data:
        return []

    if re.search(r"(?m)^(vless|ss|trojan|hysteria2|tuic)://", data):
        return [x.strip() for x in data.splitlines() if x.strip()]

    try:
        decoded = base64.b64decode(
            re.sub(r"\s+", "", data) + "=" * (-len(re.sub(r"\s+", "", data)) % 4)
        ).decode("utf-8")
        return [x.strip() for x in decoded.splitlines() if x.strip()]
    except Exception:
        return []


def protocol_of(uri):
    return urlsplit(uri).scheme.lower()


def make_config(uri, port):
    scheme = protocol_of(uri)
    parsed = urlsplit(uri)
    query = dict(
        item.split("=", 1) for item in parsed.query.split("&") if "=" in item
    )
    host = parsed.hostname
    remote_port = parsed.port
    if not host or not remote_port:
        raise ValueError("Invalid server address")

    if scheme == "vless":
        user = unquote(parsed.username or "")
        security = query.get("security", "none")
        network = query.get("type", "tcp")
        stream = {"network": network}

        if security == "reality":
            stream["security"] = "reality"
            stream["realitySettings"] = {
                "serverName": query.get("sni", ""),
                "fingerprint": query.get("fp", "chrome"),
                "publicKey": query.get("pbk", ""),
                "shortId": query.get("sid", ""),
                "spiderX": query.get("spx", "/"),
            }
        elif security == "tls":
            stream["security"] = "tls"
            stream["tlsSettings"] = {
                "serverName": query.get("sni", ""),
                "alpn": query.get("alpn", "").split(",") if query.get("alpn") else [],
            }

        if network == "ws":
            stream["wsSettings"] = {
                "path": unquote(query.get("path", "/")),
                "headers": {"Host": query.get("host", host)},
            }
        elif network == "grpc":
            stream["grpcSettings"] = {
                "serviceName": query.get("serviceName", "")
            }

        outbound = {
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": host,
                    "port": remote_port,
                    "users": [{"id": user, "encryption": query.get("encryption", "none")}],
                }]
            },
            "streamSettings": stream,
        }

    elif scheme == "trojan":
        outbound = {
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": host,
                    "port": remote_port,
                    "password": unquote(parsed.username or ""),
                }]
            },
            "streamSettings": {
                "network": query.get("type", "tcp"),
                "security": "tls",
                "tlsSettings": {
                    "serverName": query.get("sni", query.get("peer", host)),
                    "alpn": ["h2", "http/1.1"],
                },
            },
        }

    elif scheme == "ss":
        raw = uri[5:].split("#", 1)[0]
        raw = raw.split("?", 1)[0]
        if "@" not in raw:
            raw = base64.urlsafe_b64decode(
                raw + "=" * (-len(raw) % 4)
            ).decode()
        else:
            raw = unquote(raw)
        credentials, server = raw.rsplit("@", 1)
        method, password = credentials.split(":", 1)
        server_host, server_port = server.rsplit(":", 1)
        outbound = {
            "protocol": "shadowsocks",
            "settings": {
                "servers": [{
                    "address": server_host,
                    "port": int(server_port),
                    "method": method,
                    "password": password,
                }]
            },
        }

    else:
        raise ValueError("Unsupported protocol: " + scheme)

    return {
        "log": {"loglevel": "error"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": False},
        }],
        "outbounds": [outbound],
    }


def test_node(uri):
    local_port = 20000 + (os.getpid() % 10000)
    local_port += hash(uri) % 1000

    try:
        config = make_config(uri, local_port)

        with tempfile.TemporaryDirectory() as folder:
            config_path = os.path.join(folder, "config.json")
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump(config, f)

            process = subprocess.Popen(
                [XRAY, "run", "-c", config_path],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            start = time.monotonic()
            try:
                for _ in range(30):
                    if process.poll() is not None:
                        return None
                    try:
                        with socket.create_connection(
                            ("127.0.0.1", local_port), timeout=0.2
                        ):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    return None

                session = requests.Session()
                session.proxies = {
                    "http": f"socks5h://127.0.0.1:{local_port}",
                    "https": f"socks5h://127.0.0.1:{local_port}",
                }

                for url in TEST_URLS:
                    try:
                        response = session.get(url, timeout=TIMEOUT)
                        if response.status_code < 500:
                            return {
                                "uri": uri,
                                "latency": round((time.monotonic() - start) * 1000),
                                "status": response.status_code,
                            }
                    except requests.RequestException:
                        continue

                return None
            finally:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()

    except Exception:
        return None


def probe_all(nodes):
    results = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [executor.submit(test_node, node) for node in nodes]
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)

    return sorted(results, key=lambda x: x["latency"])
