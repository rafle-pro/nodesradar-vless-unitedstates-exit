import base64
import json
import requests

from urllib.parse import urlsplit, parse_qs

SOURCE = "https://radarhub.top/protocols/vless.txt"
CANDIDATES_FILE = "candidates.json"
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


def get_nodes(text):
    decoded = decode_subscription(text)
    nodes = []
    seen = set()

    for line in decoded.splitlines():
        line = line.strip()

        if not line.startswith("vless://") or line in seen:
            continue

        try:
            parsed = urlsplit(line)
            params = parse_qs(parsed.query)

            if parsed.scheme.lower() != "vless":
                continue

            if params.get("type", [""])[-1].lower() != "ws":
                continue

            if params.get("security", [""])[-1].lower() != "tls":
                continue

            if not parsed.hostname or not parsed.port:
                continue

            if not parsed.username:
                continue

            nodes.append(line)
            seen.add(line)

        except Exception:
            continue

    return nodes


def main():
    print("Downloading VLESS source...")

    response = requests.get(
        SOURCE,
        timeout=TIMEOUT,
        headers={"User-Agent": "Mozilla/5.0"}
    )
    response.raise_for_status()

    nodes = get_nodes(response.text)

    if not nodes:
        raise RuntimeError(
            "No valid VLESS WS TLS nodes found. "
            "Previous subscriptions are untouched."
        )

    temp = CANDIDATES_FILE + ".new"

    with open(temp, "w", encoding="utf-8") as file:
        json.dump(nodes, file, ensure_ascii=False)

    import os
    os.replace(temp, CANDIDATES_FILE)

    print("--------------------------------")
    print(f"Valid WS TLS candidates: {len(nodes)}")
    print(f"Created: {CANDIDATES_FILE}")
    print("--------------------------------")


if __name__ == "__main__":
    main()
