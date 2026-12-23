"""Publish a signed EIP-1459 tree to the Popcateum Cloudflare zone."""
import argparse
import json
import math
import os
import re
import shlex
import subprocess
import sys
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


ZONE = "popcateum.org"
ROOTS = {"execution": "popdisco." + ZONE, "beacon": "beacon.popdisco." + ZONE}
GRACE_SECONDS = 48 * 60 * 60
MARKER = "popdisco:unused-since="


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
    return result


def quoted(value):
    # DNS TXT segments may contain at most 255 bytes. EIP-1459 uses ASCII.
    return " ".join(json.dumps(value[i:i + 255]) for i in range(0, len(value), 255))


def sequence(root):
    match = re.search(r" seq=(\d+) sig=", root)
    if not match:
        raise ValueError("Invalid tree root")
    return int(match[1])


def child_name(name, root):
    return re.fullmatch(r"[a-z2-7]{26}\." + re.escape(root), name)


def inventory(endpoint, root):
    """Read every page before making any changes. Never cross tree boundaries."""
    rows = {}
    page = 1
    while True:
        params = {"type": "TXT", "name.endswith": root, "page": page, "per_page": 100}
        response = api(endpoint + "?" + urlencode(params))
        for row in response["result"]:
            name = row["name"].lower()
            if row["type"] != "TXT" or (name != root and not child_name(name, root)):
                continue
            raw = row["content"]
            value = "".join(shlex.split(raw)) if raw.startswith('"') else raw
            if not value.startswith(("enrtree-", "enr:", "enrtree://")):
                continue
            if name in rows:
                raise SystemExit(f"Multiple discovery TXT records at {name}")
            rows[name] = {**row, "value": value}
        info = response["result_info"]
        if info["page"] != page:
            raise SystemExit("Unexpected Cloudflare page")
        if page >= info["total_pages"]:
            return rows
        page += 1


def unused_children(rows, network, tree):
    # Use the pinned gpop client to verify signatures, hashes and both subtrees.
    command = [tree] if tree else ["go", "run", "-mod=readonly", "."]
    values = {name: row["value"] for name, row in rows.items()}
    try:
        result = subprocess.run(
            command + ["-network", network, "-mode", "unused"],
            input=json.dumps(values), text=True, stdout=subprocess.PIPE,
            env={k: v for k, v in os.environ.items() if k != "CLOUDFLARE_API_TOKEN"},
            check=True, timeout=120,
        )
    except (subprocess.SubprocessError, OSError) as error:
        print(f"Skipping cleanup: cannot verify public DNS ({error})", file=sys.stderr)
        return None
    return set(json.loads(result.stdout))


def unchanged(endpoint, row):
    current = api(f"{endpoint}/{row['id']}")["result"]
    fields = ("id", "type", "name", "content", "comment", "modified_on", "comment_modified_on")
    if any(current.get(key) != row.get(key) for key in fields):
        raise SystemExit(f"Cloudflare record changed during cleanup: {row['name']}")


def cleanup(endpoint, network, rows, pending, tree):
    root = ROOTS[network]
    unused = unused_children(rows, network, tree) if root in rows else None
    now = time.time()
    marked = cleared = deleted = 0
    for name, row in rows.items():
        if not child_name(name, root):
            continue
        path = f"{endpoint}/{row['id']}"
        comment = row.get("comment") or ""
        match = re.fullmatch(MARKER + r"([0-9]{10,12})", comment)
        if name in pending or (unused is not None and name not in unused):
            # Clear before publishing, including retries after a failed upload.
            if match:
                unchanged(endpoint, row)
                api(path, "PATCH", {"comment": ""})
                cleared += 1
        elif unused is not None and name in unused:
            if not comment:
                unchanged(endpoint, row)
                api(path, "PATCH", {"comment": MARKER + str(math.ceil(time.time()))})
                marked += 1
            elif match and now - int(match[1]) >= GRACE_SECONDS:
                # Recheck both the candidate and the root under the workflow lock.
                unchanged(endpoint, row)
                unchanged(endpoint, rows[root])
                api(path, "DELETE")
                deleted += 1
    print(f"Cleanup at {root}: marked {marked}, cleared {cleared}, deleted {deleted}")
    return unused is not None


def publish(records, network="execution", tree=None):
    root_name = ROOTS[network]
    zones = api("/zones?" + urlencode({"name": ZONE}))["result"]
    if len(zones) != 1 or zones[0]["name"] != ZONE:
        raise SystemExit(f"No access to {ZONE}")
    endpoint = f"/zones/{zones[0]['id']}/dns_records"
    rows = inventory(endpoint, root_name)
    if records is None:
        if not cleanup(endpoint, network, rows, {}, tree):
            raise SystemExit("Cleanup requires a verified public tree")
        return

    root = records[root_name]
    seq = sequence(root)
    for name, value in records.items():
        if name != root_name and not child_name(name, root_name):
            raise SystemExit(f"Unexpected tree entry name: {name}")
        if name in rows and rows[name]["value"] != value:
            if name != root_name or sequence(rows[name]["value"]) >= seq:
                raise SystemExit(f"Refusing to overwrite a conflicting or newer record at {name}")

    # Free space before POST so a full zone can recover. Protect the union of
    # the verified published tree and the complete incoming signed tree.
    cleanup(endpoint, network, rows, records, tree)
    for name in [n for n in records if n != root_name] + [root_name]:
        value = records[name]
        body = {"type": "TXT", "name": name, "content": quoted(value), "ttl": 300 if name == root_name else 86400}
        if name not in rows:
            api(endpoint, "POST", body)
        elif rows[name]["value"] != value:
            unchanged(endpoint, rows[name])
            api(f"{endpoint}/{rows[name]['id']}", "PATCH", body)
    print(f"Published sequence {seq} with {len(records)} TXT records at {root_name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("records", nargs="?", help="signed JSON file")
    mode.add_argument("--cleanup-only", choices=ROOTS, metavar="NETWORK",
                      help="clean up a verified tree without publishing")
    parser.add_argument("network", choices=ROOTS, nargs="?", default="execution")
    parser.add_argument("--tree", help="path to the compiled Go tree verifier")
    args = parser.parse_args()
    if args.cleanup_only:
        publish(None, args.cleanup_only, args.tree)
    else:
        with open(args.records, encoding="utf-8") as src:
            publish(json.load(src), args.network, args.tree)
