import base64
import re
import os
from urllib.parse import unquote, urlsplit, parse_qs

import requests

SOURCE = "https://radarhub.top/protocols/vless.txt"
OUTPUT = "vless-ws-tls.txt"

HEADERS = {"User-Agent": "Mozilla/5.0"}


def decode_subscription(data):
    data = data.strip()

    if not data:
        return []

    if re.search(r"(?m)^vless://", data, re.I):
        return [
            line.strip()
            for line in data.splitlines()
            if line.strip()
        ]

    compact = re.sub(r"\s+", "", data)
    compact += "=" * (-len(compact) % 4)

    try:
        decoded = base64.b64decode(
            compact
        ).decode("utf-8")

        return [
            line.strip()
            for line in decoded.splitlines()
            if line.strip()
        ]
    except Exception:
        return []


def is_us_node(line):
    try:
        remark = unquote(
            urlsplit(line).fragment
        ).lower()

        return bool(re.search(
            r"(united[\s_-]*states|u\.s\.a\.?|🇺🇸|(?:^|[\s_-])us(?:$|[\s_-]))",
            remark,
        ))
    except Exception:
        return False


def is_vless_ws_tls(line):
    try:
        parsed = urlsplit(line)

        if parsed.scheme.lower() != "vless":
            return False

        params = parse_qs(
            parsed.query,
            keep_blank_values=True,
        )

        network = params.get(
            "type", [""]
        )[-1].lower()

        security = params.get(
            "security", [""]
        )[-1].lower()

        return (
            network == "ws"
            and security == "tls"
            and parsed.hostname is not None
            and parsed.port is not None
            and parsed.username is not None
        )

    except Exception:
        return False


def main():
    print("Downloading source...")

    response = requests.get(
        SOURCE,
        headers=HEADERS,
        timeout=90,
    )
    response.raise_for_status()

    nodes = decode_subscription(response.text)

    selected = []
    seen = set()

    for node in nodes:
        if node in seen:
            continue

        if is_us_node(node) and is_vless_ws_tls(node):
            selected.append(node)
            seen.add(node)

    print(f"Total source nodes: {len(nodes)}")
    print(f"US VLESS WS TLS nodes: {len(selected)}")

    if not selected:
        raise RuntimeError(
            "No matching nodes found. Previous output preserved."
        )

    encoded = base64.b64encode(
        "\n".join(selected).encode("utf-8")
    ).decode("ascii")

    temp_output = OUTPUT + ".tmp"

    with open(temp_output, "w", encoding="utf-8") as file:
        file.write(encoded + "\n")

    os.replace(temp_output, OUTPUT)

    print(f"Published nodes: {len(selected)}")
    print(f"Output file: {OUTPUT}")


if __name__ == "__main__":
    main()
