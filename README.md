# Popdisco

Popcateum mainnet execution nodes use the signed ENR tree at `popdisco.popcateum.org` to find peers. The public key and DNS name are pinned in [tree-url.txt](tree-url.txt). This repository manages the operator list. Joining the P2P network does not enroll a node in the list.

## Add or update an execution node

1. Run `admin.nodeInfo.enr` in the operator's gpop console. From another network, check the advertised endpoint with `devp2p rlpx ping <enr>` and `devp2p discv4 requestenr <enr>`.
2. Open a pull request editing [nodes.json](nodes.json). Append the signed ENR, or replace the previous record for the same node ID. Increase the top-level `sequence` by one. Remove a retired node in the same way.
3. Merge the change into `main`. GitHub Actions validates the ENRs, signs the tree, verifies both the signature and every record with gpop's DNS client, and publishes DNS TXT records. New immutable records are written first, followed by the signed root. Retained records allow resolvers with a cached older root to finish their lookup.

The workflow uses repository secrets `POPDISCO_SIGNING_KEY` (the dedicated secp256k1 tree key) and `CLOUDFLARE_API_TOKEN` (Zone Read and DNS Edit on `popcateum.org`). Keep a private backup of the signing key. Replacing it requires updating the URL trusted by clients. The workflow publishes only the Popdisco root and its content-addressed TXT children. A workflow dispatch on `main` retries publication.

## Verify discovery

From a checkout of this repository, use the public URL to fetch the complete tree.

```sh
devp2p dns sync "$(cat tree-url.txt)" /tmp/popdisco-tree
```

`go run . -mode live` checks the public DNS sequence and every ENR against the current checkout. Allow for cached TXT records after a change. An older Maine Coon binary can use the same list with `gpop --discovery.dns "$(cat tree-url.txt)"`. Updated clients enable the list automatically in mainnet full and snap sync modes.
