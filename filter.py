
import os
import re
import json
import base64
import hashlib
import random
import requests

from urllib.parse import urlsplit, unquote, parse_qs
from collections import Counter, defaultdict


# ============================================================
# SETTINGS
# ============================================================

SOURCE_URL = "https://radarhub.top/protocols/vless.txt"

OUTPUT_FILE = "candidates.json"

REQUEST_TIMEOUT = 45
RETRIES = 3

# 0 = بدون محدودیت
MAX_CANDIDATES = int(os.environ.get("MAX_CANDIDATES", "6000"))

ALLOWED_COUNTRIES = {
    "US": "United States",
    "NL": "Netherlands",
    "FR": "France",
}

COUNTRY_ORDER = ["US", "NL", "FR"]

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
)


# ============================================================
# COUNTRY DETECTION
# ============================================================

COUNTRY_PATTERNS = {
    "US": [
        r"🇺🇸",
        r"\bunited[\s_-]*states\b",
        r"\bunited[\s_-]*states[\s_-]*of[\s_-]*america\b",
        r"\bu[\s_-]*s[\s_-]*a\b",
        r"\busa\b",
        r"\bu\.s\.a\.\b",
        r"\bu\.s\.\b",
        r"\bus\b",
        r"\bamerica\b",
        r"美国",
        r"美國",
    ],

    "NL": [
        r"🇳🇱",
        r"\bnetherlands\b",
        r"\bthe[\s_-]*netherlands\b",
        r"\bholland\b",
        r"\bnederland\b",
        r"\bnl\b",
        r"荷兰",
        r"荷蘭",
    ],

    "FR": [
        r"🇫🇷",
        r"\bfrance\b",
        r"\bfrench\b",
        r"\bfr\b",
        r"法国",
        r"法國",
    ],
}

COMPILED_COUNTRY_PATTERNS = {
    country: [
        re.compile(pattern, re.IGNORECASE)
        for pattern in patterns
    ]
    for country, patterns in COUNTRY_PATTERNS.items()
}


def detect_country(remark):
    """
    Detect country from the VLESS remark.

    Nodes with unknown or ambiguous country labels
    are intentionally excluded.
    """

    if not remark:
        return None

    text = unquote(str(remark))
    matches = set()

    for country, patterns in COMPILED_COUNTRY_PATTERNS.items():
        for pattern in patterns:
            if pattern.search(text):
                matches.add(country)
                break

    if len(matches) != 1:
        return None

    country = next(iter(matches))

    if country not in ALLOWED_COUNTRIES:
        return None

    return country


# ============================================================
# SUBSCRIPTION DECODING
# ============================================================

def decode_base64_content(content):
    content = content.strip()

    if not content:
        return ""

    content = re.sub(r"\s+", "", content)

    # Support URL-safe Base64.
    content = content.replace("-", "+").replace("_", "/")

    content += "=" * ((4 - len(content) % 4) % 4)

    try:
        decoded = base64.b64decode(
            content,
            validate=False
        )

        return decoded.decode(
            "utf-8",
            errors="replace"
        )

    except Exception:
        return ""


def decode_subscription(content):
    """
    Supports:
    - Plain text subscriptions
    - Base64 subscriptions
    - URL-safe Base64 subscriptions
    """

    if not content:
        return ""

    content = content.lstrip("\ufeff").strip()

    if "vless://" in content.lower():
        return content

    decoded = decode_base64_content(content)

    if "vless://" in decoded.lower():
        return decoded

    return content


# ============================================================
# VLESS URI PARSER
# ============================================================

def parse_node(uri):
    """
    Parse a VLESS URI without restricting transport
    or security types.

    Supported URI schemes:
    - VLESS TCP
    - VLESS WS
    - VLESS gRPC
    - VLESS HTTPUpgrade
    - VLESS XHTTP
    - VLESS Reality
    - VLESS TLS
    - Other valid VLESS transports
    """

    if not uri:
        return None

    uri = uri.strip()

    if not uri.lower().startswith("vless://"):
        return None

    try:
        parsed = urlsplit(uri)

        if parsed.scheme.lower() != "vless":
            return None

        if not parsed.hostname:
            return None

        host = parsed.hostname.strip().lower()

        if not host:
            return None

        port = parsed.port

        if port is None or not (1 <= port <= 65535):
            return None

        username = unquote(parsed.username or "")

        if not username:
            return None

        # VLESS user ID should be a valid UUID.
        uuid_pattern = re.compile(
            r"^[0-9a-fA-F]{8}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{12}$"
        )

        if not uuid_pattern.match(username):
            return None

        remark = unquote(parsed.fragment or "").strip()

        if not remark:
            return None

        country = detect_country(remark)

        if country is None:
            return None

        query = parse_qs(
            parsed.query,
            keep_blank_values=True
        )

        params = {
            key: values[0] if values else ""
            for key, values in query.items()
        }

        transport = (
            params.get("type")
            or params.get("network")
            or "tcp"
        ).lower()

        security = (
            params.get("security")
            or "none"
        ).lower()

        # Keep the original URI intact.
        # This is important for client compatibility.
        return {
            "uri": uri,
            "name": remark,
            "country": country,
            "country_name": ALLOWED_COUNTRIES[country],
            "host": host,
            "port": port,
            "uuid": username,
            "transport": transport,
            "security": security,
            "params": params,
        }

    except Exception:
        return None


# ============================================================
# DOWNLOAD SOURCE
# ============================================================

def download_source():
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/plain,*/*",
        "Cache-Control": "no-cache",
    }

    last_error = None

    for attempt in range(1, RETRIES + 1):
        try:
            print(
                f"[DOWNLOAD] Attempt "
                f"{attempt}/{RETRIES}"
            )

            response = requests.get(
                SOURCE_URL,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
            )

            response.raise_for_status()

            content = response.text

            if not content.strip():
                raise RuntimeError(
                    "Source returned an empty response."
                )

            decoded = decode_subscription(content)

            if "vless://" not in decoded.lower():
                raise RuntimeError(
                    "No VLESS links found in source."
                )

            print(
                f"[DOWNLOAD] Received "
                f"{len(decoded):,} characters."
            )

            return decoded

        except Exception as exc:
            last_error = exc

            print(
                f"[DOWNLOAD] Failed: {exc}"
            )

    raise RuntimeError(
        f"Unable to download source after "
        f"{RETRIES} attempts: {last_error}"
    )


# ============================================================
# EXTRACT VLESS LINKS
# ============================================================

def extract_vless_lines(content):
    nodes = []

    for line in content.splitlines():
        line = line.strip()

        if not line:
            continue

        # A subscription may contain multiple links
        # on a line separated by whitespace.
        for item in re.split(r"\s+", line):
            if item.lower().startswith("vless://"):
                nodes.append(item)

    return nodes


# ============================================================
# DEDUPLICATION
# ============================================================

def deduplicate_nodes(nodes):
    """
    Remove exact duplicate VLESS URIs.

    Different configurations on the same server
    are preserved because their transport/security
    parameters may differ.
    """

    seen = set()
    unique = []

    for node in nodes:
        uri = node["uri"]

        if uri in seen:
            continue

        seen.add(uri)
        unique.append(node)

    return unique


# ============================================================
# FAIR CANDIDATE SELECTION
# ============================================================

def select_candidates(nodes):
    """
    Select candidates across the three allowed countries.

    Selection is balanced between countries when possible.
    A deterministic hash-based ordering prevents the same
    early entries from always dominating the selection.
    """

    if MAX_CANDIDATES < 0:
        raise ValueError(
            "MAX_CANDIDATES cannot be negative."
        )

    if MAX_CANDIDATES == 0:
        return nodes

    grouped = defaultdict(list)

    for node in nodes:
        grouped[node["country"]].append(node)

    # Stable pseudo-random ordering.
    for country in COUNTRY_ORDER:
        grouped[country].sort(
            key=lambda node: hashlib.sha256(
                node["uri"].encode("utf-8")
            ).hexdigest()
        )

    selected = []

    indexes = {
        country: 0
        for country in COUNTRY_ORDER
    }

    while len(selected) < MAX_CANDIDATES:
        added_in_round = False

        for country in COUNTRY_ORDER:
            index = indexes[country]
            country_nodes = grouped[country]

            if index >= len(country_nodes):
                continue

            selected.append(country_nodes[index])

            indexes[country] += 1
            added_in_round = True

            if len(selected) >= MAX_CANDIDATES:
                break

        if not added_in_round:
            break

    return selected


# ============================================================
# SAVE OUTPUT
# ============================================================

def save_candidates(nodes):
    temporary_file = OUTPUT_FILE + ".new"

    with open(
        temporary_file,
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(
            nodes,
            file,
            ensure_ascii=False,
            indent=2,
        )

    os.replace(
        temporary_file,
        OUTPUT_FILE
    )


# ============================================================
# MAIN
# ============================================================

def main():
    print("=" * 65)
    print("VLESS CANDIDATE GENERATOR")
    print("=" * 65)

    print(f"Source: {SOURCE_URL}")
    print(f"Allowed countries: {', '.join(COUNTRY_ORDER)}")
    print(f"Maximum candidates: {MAX_CANDIDATES or 'Unlimited'}")

    # 1. Download source.
    content = download_source()

    # 2. Extract links.
    raw_links = extract_vless_lines(content)

    print(
        f"\n[EXTRACT] Raw VLESS links: "
        f"{len(raw_links):,}"
    )

    if not raw_links:
        raise RuntimeError(
            "No VLESS links extracted."
        )

    # 3. Parse and filter.
    parsed_nodes = []

    rejected_invalid = 0
    rejected_country = 0

    for index, uri in enumerate(raw_links, start=1):
        node = parse_node(uri)

        if node is None:
            # Distinguish invalid links from unsupported
            # or unknown country labels for diagnostics.
            try:
                parsed = urlsplit(uri)
                remark = unquote(parsed.fragment or "")

                if (
                    parsed.scheme.lower() == "vless"
                    and parsed.hostname
                    and parsed.port
                    and parsed.username
                ):
                    rejected_country += 1
                else:
                    rejected_invalid += 1

            except Exception:
                rejected_invalid += 1

            continue

        parsed_nodes.append(node)

        if index % 2000 == 0:
            print(
                f"[PARSE] Processed "
                f"{index:,}/{len(raw_links):,}"
            )

    print(
        f"\n[PARSE] Valid allowed-country nodes: "
        f"{len(parsed_nodes):,}"
    )

    print(
        f"[PARSE] Rejected invalid nodes: "
        f"{rejected_invalid:,}"
    )

    print(
        f"[PARSE] Rejected unknown/ambiguous country: "
        f"{rejected_country:,}"
    )

    if not parsed_nodes:
        raise RuntimeError(
            "No valid VLESS nodes found for "
            "US, Netherlands or France."
        )

    # 4. Deduplicate.
    unique_nodes = deduplicate_nodes(parsed_nodes)

    print(
        f"[DEDUP] Unique nodes: "
        f"{len(unique_nodes):,}"
    )

    # 5. Country statistics before selection.
    country_counts = Counter(
        node["country"]
        for node in unique_nodes
    )

    print("\n[COUNTRIES] Available nodes:")

    for country in COUNTRY_ORDER:
        print(
            f"  {country} "
            f"({ALLOWED_COUNTRIES[country]}): "
            f"{country_counts.get(country, 0):,}"
        )

    # 6. Balanced selection.
    candidates = select_candidates(unique_nodes)

    if not candidates:
        raise RuntimeError(
            "Candidate selection returned no nodes."
        )

    # 7. Save JSON for probe.py.
    save_candidates(candidates)

    selected_counts = Counter(
        node["country"]
        for node in candidates
    )

    print("\n[SELECTION] Selected candidates:")

    for country in COUNTRY_ORDER:
        print(
            f"  {country}: "
            f"{selected_counts.get(country, 0):,}"
        )

    print("\n" + "=" * 65)
    print("CANDIDATE GENERATION COMPLETED")
    print("=" * 65)

    print(f"Raw links: {len(raw_links):,}")
    print(f"Valid unique nodes: {len(unique_nodes):,}")
    print(f"Selected candidates: {len(candidates):,}")
    print(f"Output file: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
