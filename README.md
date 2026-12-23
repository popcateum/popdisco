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

### Retiring old TXT records

After each successful non-trial crawl, the publisher checks for unused records, even if the node list stayed the same. Execution and beacon use separate workflow locks and DNS names. Cleanup runs before uploads so a full Cloudflare zone can recover on a later retry.

The Go client verifies the signed public tree, including both the ENR and link branches. Every live entry must match Cloudflare. If verification fails, the publisher skips deletion and can still upload missing records. Cleanup only considers direct TXT children whose names match the hash of an ENR or branch. It protects both the live tree and the incoming publication.

On first observing an unused child, the publisher stores `popdisco:unused-since=<Unix seconds>` in its Cloudflare comment. It leaves operator comments alone. Reuse clears the timer. After at least 48 hours, a subsequent run rechecks the root and candidate before deleting the child. Existing records without a timer get the full grace period, even during a quota outage. A failed upload leaves the old root in place and does not reset unrelated timers.

Run `python3 -m unittest test_publish` and `go test ./...` to test the cleanup rules without Cloudflare credentials.

## Verify discovery

From a checkout of this repository, use the public URL to fetch the complete tree.

```sh
devp2p dns sync "$(cat tree-url.txt)" /tmp/popdisco-tree
```

`go run . -mode live` checks the public DNS sequence and every ENR against the current checkout. Allow for cached TXT records after a change. An older Maine Coon binary can use the same list with `gpop --discovery.dns "$(cat tree-url.txt)"`. Updated clients enable the list automatically in mainnet full and snap sync modes.

## Beacon discovery

Poprysm reads the separately signed tree at `beacon.popdisco.popcateum.org`. The [public key and domain](beacon/tree-url.txt), [published ENRs](beacon/nodes.json) and [operator seed ENRs](beacon/seeds.json) are independent of the execution tree. The beacon publisher uses the repository secret `BEACON_DISCO_SIGNING_KEY`. Back up the corresponding private key offline.

The scheduled probe reuses a dedicated P2P identity from `BEACON_CRAWLER_KEY` so repeated probes from one IP retain the same peer ID. Local runs keep an owner-only key in the operating system configuration directory under `popdisco/beacon-crawler.key`. DNS signing and Cloudflare credentials are scoped to the separate publisher.

The [beacon crawler](.github/workflows/crawl-beacon.yml) runs hourly at minute 37 UTC. It starts from both operator seeds and the previous publication, walks discv5, requests a signed ENR from the advertised UDP endpoint, authenticates the corresponding libp2p identity over TCP and checks beacon Status v1 through Electra and Status v2 from Fulu (epoch 1530). The signed ENR and Status must both match the current fork digest derived from Popcateum's deposit-driven genesis and fork schedule.

| Beacon fork | Epoch | Fork version | Digest |
|---|---:|---|---|
| Fulu | 1530 | `0x909ca706` | `c37f7359` |
| Popping | 4500 | `0x909ca709` | `bfe577b8` |
| Popsicle | 11000 | `0x909ca70a` | `03906539` |
| Gloas | 11010 | `0x909ca70b` | `1cc62d89` |

All four forks retain the limit of nine blobs per block introduced at Electra (epoch 1520). Gpop v1.17.13 tracks the execution fork IDs for builder contract installation at epoch 11000 and Amsterdam at epoch 11010. Update [the fork schedule](cmd/crawl/beacon_forks.go) when the network changes its fork versions or blob limits.

A reachable community peer can supply the next generation of peers even if every operator seed has gone offline. A repeated failure at least 24 hours after the first failure retires a published record when another peer passes verification. If all checks fail the crawler preserves the last publication. If all published addresses and all configured seeds permanently disappear, add a new verified public seed to restore contact.

Run a local read-only trial from the repository root:

```sh
go test ./cmd/crawl
go run ./cmd/crawl -network beacon -duration 45s -out dist/beacon-trial
go run . -network beacon -mode live
```

To bootstrap from a replacement operator, add its signed public beacon ENR to `beacon/seeds.json` and run **Crawl public beacon peers**. Downloading or syncing a full chain and possessing validator keys are unnecessary for this crawler.
