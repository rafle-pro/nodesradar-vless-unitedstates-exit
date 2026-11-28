
import base64
import json
import os
import random
import re
import time

from collections import defaultdict
from urllib.parse import urlsplit, parse_qs, unquote

import requests


# ============================================================
# CONFIGURATION
# ============================================================

SOURCE = "https://radarhub.top/protocols/vless.txt"

CANDIDATES_FILE = "candidates.json"

MAX_CANDIDATES = int(
    os.environ.get("MAX_CANDIDATES", "600")
)

TIMEOUT = 40
MAX_RETRIES = 3

# Reproducible selection across identical source lists.
RANDOM_SEED = 42


# ============================================================
# DOWNLOAD
# ============================================================

def download_source():
    headers = {
        "User-Agent": "Mozilla/5.0",
        "Accept": "text/plain,*/*",
    }

    last_error = None

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            print(
                f"Downloading source "
                f"(attempt {attempt}/{MAX_RETRIES})..."
            )

            response = requests.get(
                SOURCE,
                timeout=TIMEOUT,
                headers=headers,
            )

            response.raise_for_status()

            if not response.text.strip():
                raise RuntimeError("Empty source response")

            return response.text

        except Exception as exc:
            last_error = exc

            print(f"Download failed: {exc}")

            if attempt < MAX_RETRIES:
                time.sleep(attempt * 2)

    raise RuntimeError(
        f"Could not download source: {last_error}"
    )


# ============================================================
# SUBSCRIPTION DECODING
# ============================================================

def decode_subscription(text):
    text = text.strip()

    if "vless://" in text:
        return text

    compact = "".join(text.split())

    try:
        decoded = base64.b64decode(
            compact + "=" * (-len(compact) % 4),
            validate=False,
        ).decode(
            "utf-8",
            errors="ignore",
        )

        if "vless://" in decoded:
            return decoded

    except Exception:
        pass

    return text


# ============================================================
# NODE VALIDATION
# ============================================================

def parse_node(line):
    parsed = urlsplit(line)

    if parsed.scheme.lower() != "vless":
        return None

    if not parsed.hostname or not parsed.port:
        return None

    if not parsed.username:
        return None

    params = parse_qs(
        parsed.query,
        keep_blank_values=True,
    )

    network = params.get("type", [""])[-1].lower()
    security = params.get("security", [""])[-1].lower()

    if network != "ws":
        return None

    if security != "tls":
        return None

    remark = unquote(parsed.fragment or "")

    # Country grouping is based on remarks only,
    # not on actual GeoIP information.
    country = detect_country(remark)

    return {
        "uri": line,
        "country": country,
        "remark": remark,
    }


# ============================================================
# COUNTRY DETECTION
# ============================================================

COUNTRY_PATTERNS = [
    ("US", r"🇺🇸|united[\s_-]*states|\busa\b|\bamerica\b"),
    ("JP", r"🇯🇵|japan|\bjp\b"),
    ("SG", r"🇸🇬|singapore|\bsg\b"),
    ("DE", r"🇩🇪|germany|\bde\b"),
    ("NL", r"🇳🇱|netherlands|\bnl\b"),
    ("GB", r"🇬🇧|united[\s_-]*kingdom|\buk\b|\bgreat[\s_-]*britain\b"),
    ("FR", r"🇫🇷|france|\bfr\b"),
    ("CA", r"🇨🇦|canada|\bca\b"),
    ("KR", r"🇰🇷|south[\s_-]*korea|\bkorea\b|\bkr\b"),
    ("HK", r"🇭🇰|hong[\s_-]*kong|\bhk\b"),
    ("TW", r"🇹🇼|taiwan|\btw\b"),
    ("FI", r"🇫🇮|finland|\bfi\b"),
    ("SE", r"🇸🇪|sweden|\bse\b"),
    ("CH", r"🇨🇭|switzerland|\bch\b"),
    ("TR", r"🇹🇷|turkey|\btürkiye\b|\btr\b"),
    ("RU", r"🇷🇺|russia|\bru\b"),
    ("AU", r"🇦🇺|australia|\bau\b"),
    ("BR", r"🇧🇷|brazil|\bbr\b"),
    ("IN", r"🇮🇳|india|\bin\b"),
    ("IR", r"🇮🇷|iran|\bir\b"),
]


def detect_country(remark):
    value = remark.lower()

    for country, pattern in COUNTRY_PATTERNS:
        if re.search(pattern, value, re.IGNORECASE):
            return country

    return "UNKNOWN"


# ============================================================
# EXTRACT NODES
# ============================================================

def get_nodes(text):
    decoded = decode_subscription(text)

    nodes = []
    seen = set()

    for line in decoded.splitlines():
        line = line.strip()

        if not line.startswith("vless://"):
            continue

        if line in seen:
            continue

        try:
            item = parse_node(line)

            if item is None:
                continue

            nodes.append(item)
            seen.add(line)

        except Exception:
            continue

    return nodes


# ============================================================
# BALANCED SELECTION
# ============================================================

def select_candidates(nodes, maximum):
    if len(nodes) <= maximum:
        return nodes

    groups = defaultdict(list)

    for node in nodes:
        groups[node["country"]].append(node)

    rng = random.Random(RANDOM_SEED)

    # Shuffle within each country to avoid source-order bias.
    for country_nodes in groups.values():
        rng.shuffle(country_nodes)

    countries = sorted(groups.keys())

    selected = []
    positions = {
        country: 0
        for country in countries
    }

    # Round-robin selection across detected countries.
    while len(selected) < maximum:
        added = False

        for country in countries:
            position = positions[country]
            country_nodes = groups[country]

            if position >= len(country_nodes):
                continue

            selected.append(country_nodes[position])
            positions[country] += 1
            added = True

            if len(selected) >= maximum:
                break

        if not added:
            break

    return selected


# ============================================================
# SAVE ATOMICALLY
# ============================================================

def save_candidates(nodes):
    output = [
        node["uri"]
        for node in nodes
    ]

    temp = CANDIDATES_FILE + ".new"

    with open(
        temp,
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            output,
            file,
            ensure_ascii=False,
        )
        file.flush()
        os.fsync(file.fileno())

    os.replace(
        temp,
        CANDIDATES_FILE,
    )


# ============================================================
# MAIN
# ============================================================

def main():
    print("================================")
    print("VLESS WS TLS Candidate Filter")
    print("================================")

    if MAX_CANDIDATES < 20:
        raise RuntimeError(
            "MAX_CANDIDATES must be at least 20"
        )

    source_text = download_source()

    nodes = get_nodes(source_text)

    print(f"Valid unique candidates: {len(nodes)}")

    if not nodes:
        raise RuntimeError(
            "No valid VLESS WS TLS nodes found. "
            "Previous candidates file preserved."
        )

    selected = select_candidates(
        nodes,
        MAX_CANDIDATES,
    )

    if len(selected) < 20:
        raise RuntimeError(
            "Insufficient candidates after filtering. "
            "Previous candidates file preserved."
        )

    save_candidates(selected)

    country_counts = defaultdict(int)

    for node in selected:
        country_counts[node["country"]] += 1

    print("--------------------------------")
    print(f"Source candidates: {len(nodes)}")
    print(f"Selected candidates: {len(selected)}")
    print("--------------------------------")

    print("Country distribution:")

    for country, count in sorted(
        country_counts.items(),
        key=lambda item: (-item[1], item[0]),
    ):
        print(f"{country}: {count}")

    print("--------------------------------")
    print(f"Created: {CANDIDATES_FILE}")
    print("Candidate selection completed.")
    print("--------------------------------")


if __name__ == "__main__":
    main()
