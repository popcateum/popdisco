// Build and verify the execution-node discovery tree using the gpop DNS client.
package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/popcateum/go-popcateum/crypto"
	"github.com/popcateum/go-popcateum/p2p/dnsdisc"
	"github.com/popcateum/go-popcateum/p2p/enode"
	"github.com/popcateum/go-popcateum/p2p/enr"
)

const executionDomain = "popdisco.popcateum.org"

type records map[string]string

func (r records) LookupTXT(_ context.Context, name string) ([]string, error) {
	value, ok := r[strings.ToLower(strings.TrimSuffix(name, "."))]
	if !ok {
		return nil, fmt.Errorf("missing TXT record %s", name)
	}
	return []string{value}, nil
}

// unusedChildren checks the entire signed public tree against Cloudflare, even
// when a quota error has left DNS behind nodes.json. Only content-addressed
// children produced by this publisher can be considered for cleanup.
func unusedChildren(domain string, live, cloud records) ([]string, error) {
	if live[domain] == "" || len(live) < 2 {
		return nil, errors.New("incomplete public tree")
	}
	active := make(map[string]bool, len(live))
	for name, value := range live {
		name = strings.ToLower(name)
		if cloud[name] != value {
			return nil, fmt.Errorf("public DNS and Cloudflare differ at %s", name)
		}
		active[name] = true
	}
	unused := []string{}
	for name, value := range cloud {
		if active[name] || !(strings.HasPrefix(value, "enr:") || strings.HasPrefix(value, "enrtree-branch:")) {
			continue
		}
		hash := crypto.Keccak256([]byte(value))[:16]
		label := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(hash)
		if name == strings.ToLower(label)+"."+domain {
			unused = append(unused, name)
		}
	}
	return unused, nil
}

func run(mode, network string) error {
	domain, directory := executionDomain, "."
	switch network {
	case "execution":
	case "beacon":
		domain, directory = "beacon."+executionDomain, "beacon"
	default:
		return fmt.Errorf("unknown discovery network %q", network)
	}
	raw, err := os.ReadFile(filepath.Join(directory, "nodes.json"))
	if err != nil {
		return err
	}
	var list struct {
		Sequence uint     `json:"sequence"`
		Nodes    []string `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	if list.Sequence == 0 || len(list.Nodes) == 0 {
		return errors.New("provide a positive sequence number and at least one node")
	}
	nodes := make([]*enode.Node, 0, len(list.Nodes))
	expected := make(map[enode.ID]string)
	for _, record := range list.Nodes {
		n, err := enode.Parse(enode.ValidSchemes, record)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(record, "enr:") || !n.IP().IsGlobalUnicast() || n.IP().IsPrivate() || n.TCP() == 0 || n.UDP() == 0 {
			return fmt.Errorf("node %v must have a signed ENR and public TCP and UDP endpoints", n.ID())
		}
		if network == "beacon" {
			var eth2 []byte
			if err := n.Load(enr.WithEntry("eth2", &eth2)); err != nil || len(eth2) != 16 {
				return fmt.Errorf("missing beacon fork data for %s", n.ID())
			}
		}
		if _, found := expected[n.ID()]; found {
			return fmt.Errorf("duplicate node ID %v", n.ID())
		}
		nodes = append(nodes, n)
		expected[n.ID()] = record
	}
	tree, err := dnsdisc.MakeTree(list.Sequence, nodes, nil)
	if err != nil {
		return err
	}
	pin, err := os.ReadFile(filepath.Join(directory, "tree-url.txt"))
	if err != nil {
		return err
	}
	url := strings.TrimSpace(string(pin))
	name, _, err := dnsdisc.ParseURL(url)
	if err != nil || name != domain {
		return errors.New("invalid URL in tree-url.txt")
	}
	var cfg dnsdisc.Config
	var txt records
	switch mode {
	case "check":
		return nil
	case "live", "unused":
		// The default resolver follows the same path as gpop on this host.
	case "sign":
		key, err := crypto.HexToECDSA(strings.TrimSpace(os.Getenv("POPDISCO_SIGNING_KEY")))
		if err != nil {
			return errors.New("POPDISCO_SIGNING_KEY must contain the tree signing key")
		}
		signedURL, err := tree.Sign(key, domain)
		if err != nil || signedURL != url {
			return errors.New("signing key does not match tree-url.txt")
		}
		txt = make(records)
		for name, value := range tree.ToTXT(domain) {
			txt[strings.ToLower(name)] = value
		}
		cfg.Resolver = txt
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	got, err := dnsdisc.NewClient(cfg).SyncTree(url)
	if err != nil {
		return err
	}
	if mode == "unused" {
		var cloud records
		if err := json.NewDecoder(os.Stdin).Decode(&cloud); err != nil {
			return err
		}
		unused, err := unusedChildren(domain, got.ToTXT(domain), cloud)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(unused)
	}
	if got.Seq() != list.Sequence || len(got.Nodes()) != len(expected) {
		return errors.New("resolved tree sequence or node count differs from nodes.json")
	}
	for _, n := range got.Nodes() {
		if expected[n.ID()] != n.String() {
			return fmt.Errorf("unexpected ENR for %v", n.ID())
		}
	}
	if mode == "sign" {
		return json.NewEncoder(os.Stdout).Encode(txt)
	}
	fmt.Printf("Public DNS verified: sequence %d, %d nodes\n", got.Seq(), len(got.Nodes()))
	return nil
}

func main() {
	mode := flag.String("mode", "check", "check, sign, live, or unused")
	network := flag.String("network", "execution", "execution or beacon discovery tree")
	flag.Parse()
	if err := run(*mode, *network); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
