
import base64
import re
import urllib.request
from urllib.parse import unquote, urlsplit

SOURCE = "https://radarhub.top/protocols/vless.txt"
OUTPUT = "vless-us.txt"

def fetch(url):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0"}
    )
    with urllib.request.urlopen(request, timeout=90) as response:
        return response.read().decode("utf-8").strip()

def decode_subscription(data):
    data = data.strip()

    if "vless://" in data:
        return data.splitlines()

    data = re.sub(r"\s+", "", data)
    data += "=" * (-len(data) % 4)

    decoded = base64.b64decode(data).decode("utf-8")
    return decoded.splitlines()

def is_us_vless(line):
    line = line.strip()

    if not line.startswith("vless://"):
        return False

    remark = unquote(urlsplit(line).fragment).lower()

    # Match explicit US country labels, not arbitrary "us" substrings.
    return bool(re.search(
        r"(united[\s_-]*states|u\.s\.a\.?|🇺🇸|(?:^|[\s_\-])us(?:$|[\s_\-]))",
        remark
    ))

def main():
    source_data = fetch(SOURCE)
    nodes = decode_subscription(source_data)

    # Remove empty lines and duplicates while preserving order.
    result = []
    seen = set()

    for node in nodes:
        node = node.strip()

        if node and node not in seen and is_us_vless(node):
            result.append(node)
            seen.add(node)

    if not result:
        raise RuntimeError(
            "No VLESS nodes with an explicit US country label were found. "
            "The source format or node remarks may have changed."
        )

    encoded = base64.b64encode(
        "\n".join(result).encode("utf-8")
    ).decode("ascii")

    with open(OUTPUT, "w", encoding="utf-8") as file:
        file.write(encoded + "\n")

    print(f"Total VLESS nodes: {len(nodes)}")
    print(f"US VLESS nodes: {len(result)}")

if __name__ == "__main__":
    main()
