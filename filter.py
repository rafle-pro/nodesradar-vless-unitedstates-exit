
import base64
import re
import requests

from urllib.parse import urlsplit, parse_qs, unquote

SOURCE = "https://radarhub.top/protocols/vless.txt"

US_OUTPUT = "vless-ws-tls.txt"
ALL_OUTPUT = "vless-ws-tls-all.txt"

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

        if not line.startswith("vless://"):
            continue

        if line not in seen:
            nodes.append(line)
            seen.add(line)

    return nodes


def is_ws_tls(node):
    try:
        parsed = urlsplit(node)

        if parsed.scheme.lower() != "vless":
            return False

        params = parse_qs(parsed.query)

        network = params.get("type", [""])[0].lower()
        security = params.get("security", [""])[0].lower()

        return network == "ws" and security == "tls"

    except Exception:
        return False


def is_us_node(node):
    try:
        remark = unquote(urlsplit(node).fragment).lower()

        patterns = [
            r"\busa\b",
            r"\bu\.s\.a\b",
            r"\bunited states\b",
            r"\bunited states of america\b",
            r"\bu\.s\.\b",
            r"🇺🇸",
            r"\bamerica\b",
            r"\bus\b",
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

    with open(filename, "w", encoding="utf-8") as file:
        file.write(encoded)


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

    encode_subscription(us_nodes, US_OUTPUT)
    encode_subscription(ws_tls_nodes, ALL_OUTPUT)

    print("--------------------------------")
    print(f"US nodes: {len(us_nodes)}")
    print(f"All countries: {len(ws_tls_nodes)}")
    print(f"Created: {US_OUTPUT}")
    print(f"Created: {ALL_OUTPUT}")
    print("--------------------------------")


if __name__ == "__main__":
    main()
