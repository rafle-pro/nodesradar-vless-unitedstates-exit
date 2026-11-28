import base64
import json
import os
import re
import requests

from urllib.parse import urlsplit, parse_qs, unquote

SOURCE = "https://radarhub.top/protocols/vless.txt"

CANDIDATES_FILE = "candidates.json"
US_TEMP_FILE = "us_subscription.tmp"

TIMEOUT = 40


def decode_subscription(text):
    text = text.strip()

    if "vless://" in text:
        return text

    try:
        decoded = base64.b64decode(
            text + "=" * (-len(text) % 4)
        ).decode("utf-8", errors="ignore")

        if "vless://" in decoded:
            return decoded
    except Exception:
        pass

    return text


def get_vless_nodes(text):
    decoded = decode_subscription(text)

    nodes = []
    seen = set()

    for line in decoded.splitlines():
        line = line.strip()

        if line.startswith("vless://") and line not in seen:
            nodes.append(line)
            seen.add(line)

    return nodes


def is_ws_tls(node):
    try:
        parsed = urlsplit(node)

        if parsed.scheme.lower() != "vless":
            return False

        params = parse_qs(parsed.query)

        network = params.get("type", [""])[-1].lower()
        security = params.get("security", [""])[-1].lower()

        return network == "ws" and security == "tls"

    except Exception:
        return False


def is_us_node(node):
    try:
        remark = unquote(
            urlsplit(node).fragment
        ).lower()

        patterns = [
            r"\busa\b",
            r"\bu\.s\.a\b",
            r"\bunited states\b",
            r"\bunited states of america\b",
            r"🇺🇸",
            r"\bamerica\b",
            r"^us$",
            r"\bus[-_]\w+",
        ]

        return any(
            re.search(pattern, remark)
            for pattern in patterns
        )

    except Exception:
        return False


def encode_subscription(nodes, filename):
    content = "\n".join(nodes)

    encoded = base64.b64encode(
        content.encode("utf-8")
    ).decode("ascii")

    temp = filename + ".new"

    with open(temp, "w", encoding="utf-8") as file:
        file.write(encoded)

    os.replace(temp, filename)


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


def main():
    print("Downloading source...")

    response = requests.get(
        SOURCE,
        timeout=TIMEOUT,
        headers={"User-Agent": "Mozilla/5.0"}
    )

    response.raise_for_status()

    source_nodes = get_vless_nodes(response.text)

    print(f"Total VLESS nodes: {len(source_nodes)}")

    ws_tls_nodes = [
        node for node in source_nodes
        if is_ws_tls(node)
    ]

    print(f"VLESS WS TLS nodes: {len(ws_tls_nodes)}")

    us_nodes = [
        node for node in ws_tls_nodes
        if is_us_node(node)
    ]

    if not ws_tls_nodes:
        raise RuntimeError(
            "No VLESS WS TLS nodes found. Previous outputs preserved."
        )

    if not us_nodes:
        raise RuntimeError(
            "No US nodes detected. Previous outputs preserved."
        )

    write_json(
        ws_tls_nodes,
        CANDIDATES_FILE
    )

    encode_subscription(
        us_nodes,
        US_TEMP_FILE
    )

    print("--------------------------------")
    print(f"US candidates: {len(us_nodes)}")
    print(f"Global candidates: {len(ws_tls_nodes)}")
    print(f"Created: {CANDIDATES_FILE}")
    print(f"Created: {US_TEMP_FILE}")
    print("--------------------------------")


if __name__ == "__main__":
    main()
