
import os
import re
import json
import base64
import hashlib
import requests

from urllib.parse import urlsplit, unquote, parse_qs
from collections import defaultdict


# ============================================================
# SETTINGS
# ============================================================

SOURCE_URL = "https://radarhub.top/protocols/vless.txt"
OUTPUT_FILE = "candidates.json"

REQUEST_TIMEOUT = 45
RETRIES = 3

MAX_CANDIDATES = int(os.environ.get("MAX_CANDIDATES", "6000"))

ALLOWED_COUNTRIES = {"US", "NL", "FR"}
COUNTRY_ORDER = ["US", "NL", "FR"]

USER_AGENT = "Mozilla/5.0 (compatible; VLESS-Filter/1.0)"


# ============================================================
# COUNTRY DETECTION
# ============================================================

COUNTRY_PATTERNS = {
    "US": [
        r"🇺🇸",
        r"\bUSA\b",
        r"\bUS\b",
        r"\bUnited[\s_-]*States\b",
        r"\bAmerica\b",
        r"美国",
        r"美國",
    ],
    "NL": [
        r"🇳🇱",
        r"\bNetherlands\b",
        r"\bNederland\b",
        r"\bHolland\b",
        r"\bNL\b",
        r"荷兰",
        r"荷蘭",
    ],
    "FR": [
        r"🇫🇷",
        r"\bFrance\b",
        r"\bFrench\b",
        r"\bFR\b",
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


def detect_country(uri):
    """
    Country detection is based on the VLESS remark.
    Ambiguous or unknown countries are rejected.
    """

    try:
        remark = unquote(urlsplit(uri).fragment)
    except Exception:
        return None

    matches = []

    for country, patterns in COMPILED_COUNTRY_PATTERNS.items():
        if any(pattern.search(remark) for pattern in patterns):
            matches.append(country)

    if len(matches) != 1:
        return None

    country = matches[0]

    if country not in ALLOWED_COUNTRIES:
        return None

    return country


# ============================================================
# URI VALIDATION
# ============================================================

UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}$"
)


def validate_vless_uri(uri):
    """
    Validate basic VLESS URI structure without modifying it.
    """

    if not isinstance(uri, str):
        return False

    uri = uri.strip()

    if not uri.lower().startswith("vless://"):
        return False

    try:
        parsed = urlsplit(uri)

        if parsed.scheme.lower() != "vless":
            return False

        if not parsed.hostname:
            return False

        if not parsed.port:
            return False

        uuid = parsed.username

        if not uuid or not UUID_PATTERN.match(uuid):
            return False

        return True

    except Exception:
        return False


# ============================================================
# SOURCE DOWNLOAD
# ============================================================

def download_source():
    last_error = None

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/plain,*/*",
    }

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

            content = response.text.strip()

            if not content:
                raise ValueError("Source returned empty content")

            print(
                f"[DOWNLOAD] Received "
                f"{len(content)} characters"
            )

            return content

        except Exception as error:
            last_error = error

            print(
                f"[DOWNLOAD ERROR] {error}"
            )

    raise RuntimeError(
        f"Unable to download source: {last_error}"
    )


# ============================================================
# BASE64 DECODING
# ============================================================

def decode_base64_if_needed(content):
    content = content.strip()

    if "vless://" in content.lower():
        return content

    candidates = [
        content,
        content.replace("-", "+").replace("_", "/"),
    ]

    for candidate in candidates:
        try:
            padding = "=" * (
                (-len(candidate)) % 4
            )

            decoded = base64.b64decode(
                candidate + padding,
                validate=False,
            ).decode("utf-8", errors="ignore")

            if "vless://" in decoded.lower():
                return decoded

        except Exception:
            continue

    return content


# ============================================================
# URI EXTRACTION
# ============================================================

def extract_vless_uris(content):
    content = decode_base64_if_needed(content)

    pattern = re.compile(
        r"vless://[^\s\"'<>]+",
        re.IGNORECASE,
    )

    found = pattern.findall(content)

    cleaned = []

    for uri in found:
        uri = uri.strip()

        uri = uri.rstrip(
            ")]},;"
        )

        if validate_vless_uri(uri):
            cleaned.append(uri)

    return cleaned


# ============================================================
# DEDUPLICATION
# ============================================================

def deduplicate_uris(uris):
    seen = set()
    result = []

    for uri in uris:
        key = hashlib.sha256(
            uri.encode("utf-8")
        ).hexdigest()

        if key in seen:
            continue

        seen.add(key)
        result.append(uri)

    return result


# ============================================================
# COUNTRY GROUPING
# ============================================================

def group_by_country(uris):
    groups = defaultdict(list)

    for uri in uris:
        country = detect_country(uri)

        if country is None:
            continue

        groups[country].append(uri)

    return groups


# ============================================================
# BALANCED SELECTION
# ============================================================

def balanced_selection(groups, maximum):
    """
    Round-robin selection:
    US -> NL -> FR -> US -> NL -> FR ...

    This avoids allowing one country to dominate
    the candidate list.
    """

    if maximum <= 0:
        return []

    selected = []

    positions = {
        country: 0
        for country in COUNTRY_ORDER
    }

    while len(selected) < maximum:

        added_in_round = False

        for country in COUNTRY_ORDER:

            position = positions[country]
            country_nodes = groups.get(country, [])

            if position >= len(country_nodes):
                continue

            selected.append(
                country_nodes[position]
            )

            positions[country] += 1
            added_in_round = True

            if len(selected) >= maximum:
                break

        if not added_in_round:
            break

    return selected


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 60)
    print("VLESS FILTER")
    print("=" * 60)

    print(
        f"[CONFIG] Maximum candidates: "
        f"{MAX_CANDIDATES}"
    )

    print(
        f"[CONFIG] Allowed countries: "
        f"{', '.join(COUNTRY_ORDER)}"
    )

    # Download
    content = download_source()

    # Extract
    extracted = extract_vless_uris(content)

    print(
        f"[EXTRACT] Valid VLESS URIs: "
        f"{len(extracted)}"
    )

    # Deduplicate
    unique_uris = deduplicate_uris(extracted)

    print(
        f"[DEDUP] Unique URIs: "
        f"{len(unique_uris)}"
    )

    # Country grouping
    groups = group_by_country(unique_uris)

    print("\n[COUNTRY COUNTS]")

    for country in COUNTRY_ORDER:
        print(
            f"{country}: "
            f"{len(groups.get(country, []))}"
        )

    # Balanced selection
    selected = balanced_selection(
        groups,
        MAX_CANDIDATES,
    )

    # Save as list of URI strings.
    # This matches the previous probe.py input format.
    temporary_file = OUTPUT_FILE + ".new"

    with open(
        temporary_file,
        "w",
        encoding="utf-8",
    ) as file:
        json.dump(
            selected,
            file,
            ensure_ascii=False,
            indent=2,
        )

    os.replace(
        temporary_file,
        OUTPUT_FILE,
    )

    # Final statistics
    selected_groups = group_by_country(selected)

    print("\n[SELECTED COUNTS]")

    for country in COUNTRY_ORDER:
        print(
            f"{country}: "
            f"{len(selected_groups.get(country, []))}"
        )

    print("\n[RESULT]")

    print(
        f"Extracted: {len(extracted)}"
    )

    print(
        f"Unique: {len(unique_uris)}"
    )

    print(
        f"Selected: {len(selected)}"
    )

    print(
        f"Output: {OUTPUT_FILE}"
    )

    if not selected:
        raise RuntimeError(
            "No valid candidates found for US, NL or FR"
        )

    print("\n[OK] Candidate generation completed.")


if __name__ == "__main__":
    main()
