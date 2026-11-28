
import base64
import re
import os
from urllib.parse import unquote, urlsplit, parse_qs

import requests
from probe import probe_all

SOURCE = "https://radarhub.top/protocols/vless.txt"

OUTPUT = "vless-ws-tls.txt"
MAX_NODES = 700
MIN_HEALTHY = 1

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

        if network != "ws" or security != "tls":
            return False

        if not parsed.hostname or not parsed.port:
            return False

        if not parsed.username:
            return False

        return True

    except Exception:
        return False


def main():
    print("Downloading VLESS source...")

    response = requests.get(
        SOURCE,
        headers=HEADERS,
        timeout=90,
    )

    response.raise_for_status()

    nodes = decode_subscription(response.text)

    candidates = []
    seen = set()

    for node in nodes:
        if node in seen:
            continue

        if not is_us_node(node):
            continue

        if not is_vless_ws_tls(node):
            continue

        seen.add(node)
        candidates.append(node)

    print(f"Total VLESS nodes: {len(nodes)}")
    print(
        f"US VLESS WS TLS candidates: {len(candidates)}"
    )

    if not candidates:
        raise RuntimeError(
            "No US VLESS WS TLS nodes found. "
            "Previous output was preserved."
        )

    results = probe_all(candidates)

    if not results:
        raise RuntimeError(
            "No working nodes found. "
            "Previous output was preserved."
        )

    results.sort(
        key=lambda item: item["latency"]
    )

    selected = results[:MAX_NODES]

    output_nodes = [
        item["uri"] for item in selected
    ]

    encoded = base64.b64encode(
        "\n".join(output_nodes).encode("utf-8")
    ).decode("ascii")

    temp_output = OUTPUT + ".tmp"

    with open(
        temp_output,
        "w",
        encoding="utf-8",
    ) as file:
        file.write(encoded + "\n")

    os.replace(temp_output, OUTPUT)

    print(f"Healthy nodes: {len(results)}")
    print(f"Published nodes: {len(output_nodes)}")
    print(
        f"Best measured response time: "
        f"{selected[0]['latency']} ms"
    )
    print(f"Output file: {OUTPUT}")


if __name__ == "__main__":
    main()
