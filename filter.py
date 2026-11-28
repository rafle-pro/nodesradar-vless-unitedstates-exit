import base64
import re
from urllib.parse import unquote, urlsplit

import requests
from probe import probe_all

SOURCES = {
    "vless": "https://radarhub.top/protocols/vless.txt",
    "ss": "https://radarhub.top/protocols/ss.txt",
    "trojan": "https://radarhub.top/protocols/trojan.txt",
    "hysteria2": "https://radarhub.top/protocols/hysteria2.txt",
    "tuic": "https://radarhub.top/protocols/tuic.txt",
}

OUTPUT = "vless-us.txt"
MAX_NODES = 700
MIN_HEALTHY = 50

HEADERS = {"User-Agent": "Mozilla/5.0"}


def decode_subscription(data):
    data = data.strip()

    if not data:
        return []

    if re.search(
        r"(?m)^(vless|ss|trojan|hysteria2|hy2|tuic)://",
        data,
        re.I,
    ):
        return [line.strip() for line in data.splitlines() if line.strip()]

    compact = re.sub(r"\s+", "", data)
    compact += "=" * (-len(compact) % 4)

    try:
        decoded = base64.b64decode(compact).decode("utf-8")
        return [line.strip() for line in decoded.splitlines() if line.strip()]
    except Exception:
        return []


def is_us_node(line):
    try:
        parsed = urlsplit(line)
        remark = unquote(parsed.fragment).lower()

        return bool(re.search(
            r"(united[\s_-]*states|u\.s\.a\.?|🇺🇸|(?:^|[\s_-])us(?:$|[\s_-]))",
            remark,
        ))
    except Exception:
        return False


def main():
    candidates = []
    seen = set()

    for protocol, url in SOURCES.items():
        print(f"Downloading {protocol}...")

        response = requests.get(
            url,
            headers=HEADERS,
            timeout=90,
        )
        response.raise_for_status()

        nodes = decode_subscription(response.text)
        protocol_count = 0

        for node in nodes:
            if node in seen:
                continue

            if not is_us_node(node):
                continue

            if urlsplit(node).scheme.lower() not in (
                "vless", "ss", "trojan", "hysteria2", "hy2", "tuic"
            ):
                continue

            seen.add(node)
            candidates.append(node)
            protocol_count += 1

        print(f"{protocol}: {protocol_count} US candidates")

    if not candidates:
        raise RuntimeError("No US nodes were found.")

    print(f"Total unique US candidates: {len(candidates)}")

    results = probe_all(candidates)

    if len(results) < MIN_HEALTHY:
        raise RuntimeError(
            f"Only {len(results)} working nodes found; "
            f"at least {MIN_HEALTHY} are required. "
            "Previous subscription was not replaced."
        )

    selected = results[:MAX_NODES]
    output_nodes = [item["uri"] for item in selected]

    encoded = base64.b64encode(
        "\n".join(output_nodes).encode("utf-8")
    ).decode("ascii")

    temp_output = OUTPUT + ".tmp"

    with open(temp_output, "w", encoding="utf-8") as file:
        file.write(encoded + "\n")

    import os
    os.replace(temp_output, OUTPUT)

    print(f"Healthy nodes: {len(results)}")
    print(f"Published nodes: {len(output_nodes)}")


if __name__ == "__main__":
    main()
