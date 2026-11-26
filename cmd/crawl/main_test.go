package main

import (
	"net"
	"testing"
	"time"

	"github.com/popcateum/go-popcateum/p2p/enode"
)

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
