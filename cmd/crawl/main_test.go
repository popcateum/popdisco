package main

import (
	"net"
	"testing"
	"time"

	"github.com/popcateum/go-popcateum/core/forkid"
	"github.com/popcateum/go-popcateum/p2p/enode"
)

func TestExecutionSeedForkAfterOsaka(t *testing.T) {
	// Both execution seeds advertise this fork after Popcateum's Osaka activation.
	osaka := forkid.ID{Hash: [4]byte{0x64, 0x17, 0xab, 0x97}}
	if err := executionForkFilter(osaka); err != nil {
		t.Fatalf("Popcateum Osaka seed rejected: %v", err)
	}
	unknown := forkid.ID{Hash: [4]byte{0xde, 0xad, 0xbe, 0xef}}
	if err := executionForkFilter(unknown); err == nil {
		t.Fatal("accepted an unknown fork")
	}
}

func TestRemovalNeedsRepeatedFailureAndRecoveryResetsIt(t *testing.T) {
	n := new(enode.Node)
	nodes := map[string]*enode.Node{"known": n}
	misses := map[string]time.Time{}
	now := time.Unix(1700000000, 0)
	updateMembership(nodes, misses, "unknown", nil, now)
	updateMembership(nodes, misses, "known", nil, now)
	updateMembership(nodes, misses, "known", nil, now.Add(23*time.Hour))
	if len(misses) != 1 || nodes["known"] != n {
		t.Fatal("unpublished node tracked or peer prematurely removed")
	}
	updateMembership(nodes, misses, "known", n, now.Add(24*time.Hour))
	if len(misses) != 0 {
		t.Fatal("successful revalidation must clear previous failures")
	}
	updateMembership(nodes, misses, "known", nil, now.Add(25*time.Hour))
	updateMembership(nodes, misses, "known", nil, now.Add(50*time.Hour))
	if len(misses) != 0 || len(nodes) != 0 {
		t.Fatal("peer remained after persistent failure")
	}
}

func TestPublicEndpoint(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "192.168.1.1", "100.64.1.1", "169.254.169.254", "168.63.129.16", "0.0.0.0", "fc00::1", "::1", "2001:db8::1", "224.1.2.3"} {
		if publicIP(net.ParseIP(ip)) {
			t.Errorf("accepted non-public %s", ip)
		}
	}
	if !publicIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("public IPv4 rejected")
	}
}

func TestManifestOnlyBumpsForChangedMembership(t *testing.T) {
	var list manifest
	if err := read("../../nodes.json", &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Nodes) < 2 {
		t.Fatal("missing seeds")
	}
	a, b := list.Nodes[0], list.Nodes[1]
	list = manifest{Sequence: 10, Nodes: []string{b, a}}
	nodes := make(map[string]*enode.Node)
	for _, record := range list.Nodes {
		n, err := enode.Parse(enode.ValidSchemes, record)
		if err != nil {
			t.Fatal(err)
		}
		nodes[n.ID().String()] = n
	}
	list.apply(nodes)
	if list.Sequence != 10 || list.Nodes[0] != b {
		t.Fatal("reordered unchanged ENRs or bumped sequence")
	}
	for id := range nodes {
		delete(nodes, id)
		break
	}
	list.apply(nodes)
	if list.Sequence != 11 || len(list.Nodes) != 1 {
		t.Fatal("removal did not bump sequence")
	}
	list.apply(nodes)
	if list.Sequence != 11 {
		t.Fatal("retry bumped sequence")
	}
}
