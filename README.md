# Popdisco

Popcateum mainnet execution nodes use the signed ENR tree at `popdisco.popcateum.org` to find peers. The public key and DNS name are pinned in [tree-url.txt](tree-url.txt). [nodes.json](nodes.json) is the current published list. [seeds.json](seeds.json) pins the operator node IDs that start discovery.

## Automatic discovery

Every hour at minute 17 (UTC), the [crawler workflow](.github/workflows/crawl.yml) runs on a GitHub-hosted Linux runner for about five minutes. GitHub can delay scheduled jobs. A new public execution node can join by peering with the network and advertising a reachable signed ENR. Operators do not need to submit a pull request for routine additions.

The crawler walks the discv4 DHT and rechecks the existing list. It requests the signed ENR over UDP and connects to the advertised TCP endpoint with authenticated RLPx. It checks the negotiated eth protocol, network ID 1213, the Popcateum genesis hash and the fork ID in both the ENR and eth Status. A discovered peer must advertise a fork ID seen on a verified seed in that run. Operators doing a planned network upgrade should update the pinned gpop dependency when fork or protocol support changes.

The two pinned IDs remain in the list if a check fails. If all seeds fail, the workflow stops and retains the published list and failure history. A dynamic peer is removed only on a repeated failure at least 24 hours after its first recorded failure. A successful check clears its failure in [crawl-state.json](crawl-state.json).

Only changes to the ENR list increment its sequence. The workflow commits the list and failure history on main. It calls the DNS publisher directly after a change and retries a previous publication when DNS differs from GitHub. The network probe has read-only repository access. Signing and Cloudflare credentials are passed only to the separate publication workflow.

## Run or test the crawler

Use **Actions → Crawl public peers → Run workflow**. Select **trial** for a 45-second read-only probe. The logs show the UDP and TCP results for each seed. To run it locally from this checkout:

```sh
go run ./cmd/crawl -duration 45s -out dist/trial
```

To change a permanent seed, edit its ID in `seeds.json` and include the corresponding verified ENR in `nodes.json`. Increment `sequence` when the ENR list changes. Pinning is for operator-managed bootstrap nodes.

## DNS publication

The workflow uses repository secrets `POPDISCO_SIGNING_KEY` (the dedicated secp256k1 tree key) and `CLOUDFLARE_API_TOKEN` (Zone Read and DNS Edit on `popcateum.org`). Keep a private backup of the signing key. Replacing it requires updating the URL trusted by clients. The workflow publishes only the Popdisco root and its content-addressed TXT children. A workflow dispatch on `main` retries publication.

## Verify discovery

From a checkout of this repository, use the public URL to fetch the complete tree.

```sh
devp2p dns sync "$(cat tree-url.txt)" /tmp/popdisco-tree
```

`go run . -mode live` checks the public DNS sequence and every ENR against the current checkout. Allow for cached TXT records after a change. An older Maine Coon binary can use the same list with `gpop --discovery.dns "$(cat tree-url.txt)"`. Updated clients enable the list automatically in mainnet full and snap sync modes.
