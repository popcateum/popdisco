"""Publish a signed EIP-1459 tree to the Popcateum Cloudflare zone."""
import json
import os
import re
import shlex
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ZONE = "popcateum.org"
ROOTS = {"execution": "popdisco." + ZONE, "beacon": "beacon.popdisco." + ZONE}


def api(path, method="GET", body=None):
    req = Request(
        "https://api.cloudflare.com/client/v4" + path,
        method=method,
        headers={
            "Authorization": "Bearer " + os.environ["CLOUDFLARE_API_TOKEN"],
            "Content-Type": "application/json",
        },
        data=None if body is None else json.dumps(body).encode(),
    )
    try:
        with urlopen(req, timeout=30) as response:
            result = json.load(response)
    except HTTPError as error:
        raise SystemExit(f"Cloudflare {method} {path}: HTTP {error.code}: {error.read().decode()}") from error
    if not result["success"]:
        raise SystemExit(f"Cloudflare {method} {path}: {result['errors']}")
    return result["result"]


def quoted(value):
    # DNS TXT segments may contain at most 255 bytes. EIP-1459 uses ASCII.
    return " ".join(json.dumps(value[i:i + 255]) for i in range(0, len(value), 255))


def sequence(root):
    match = re.search(r" seq=(\d+) sig=", root)
    if not match:
        raise ValueError("Invalid tree root")
    return int(match[1])


def publish(records, network="execution"):
    root_name = ROOTS[network]
    zones = api("/zones?" + urlencode({"name": ZONE}))
    if len(zones) != 1 or zones[0]["name"] != ZONE:
        raise SystemExit(f"No access to {ZONE}")
    endpoint = f"/zones/{zones[0]['id']}/dns_records"

    def get_txt(name):
        rows = api(endpoint + "?" + urlencode({"type": "TXT", "name": name, "per_page": 100}))
        for row in rows:
            if row["type"] == "TXT" and row["name"].lower() == name:
                raw = row["content"]
                value = "".join(shlex.split(raw)) if raw.startswith('"') else raw
                if value.startswith(("enrtree-", "enr:", "enrtree://")):
                    yield row["id"], value

    def put(name, value):
        matches = list(get_txt(name))
        if len(matches) > 1:
            raise SystemExit(f"Multiple discovery TXT records at {name}")
        body = {"type": "TXT", "name": name, "content": quoted(value), "ttl": 300 if name == root_name else 86400}
        if not matches:
            api(endpoint, "POST", body)
            return
        record_id, old = matches[0]
        if old == value:
            return
        if name != root_name or sequence(old) >= sequence(value):
            raise SystemExit(f"Refusing to overwrite a conflicting or newer record at {name}")
        api(f"{endpoint}/{record_id}", "PATCH", body)

    root = records[root_name]
    for name, value in records.items():
        if name == root_name:
            continue
        if not re.fullmatch(r"[a-z2-7]{26}\." + re.escape(root_name), name):
            raise SystemExit(f"Unexpected tree entry name: {name}")
        put(name, value)
    # Cached older roots remain resolvable because their immutable children are retained.
    put(root_name, root)
    print(f"Published sequence {sequence(root)} with {len(records)} TXT records at {root_name}")


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as src:
        publish(json.load(src), sys.argv[2] if len(sys.argv) > 2 else "execution")
