package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	p2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/popcateum/go-popcateum/crypto"
	"github.com/popcateum/go-popcateum/p2p/discover"
	"github.com/popcateum/go-popcateum/p2p/enode"
	"github.com/popcateum/go-popcateum/p2p/enr"
)

func beaconRecord(n *enode.Node) bool {
	return n != nil && n.Pubkey() != nil && publicIP(n.IP()) && n.UDP() != 0 && n.TCP() != 0
}

func verifyBeacon(ctx context.Context, d *discover.UDPv5, t *noise.Transport, n *enode.Node) (*enode.Node, error) {
	if !beaconRecord(n) {
		return nil, errors.New("missing public beacon endpoint")
	}
	got, err := d.RequestENR(n)
	if err != nil {
		return nil, err
	}
	if !beaconRecord(got) || got.ID() != n.ID() || got.Seq() < n.Seq() || (got.Seq() == n.Seq() && got.String() != n.String()) {
		return nil, errors.New("invalid or stale signed beacon ENR")
	}
	if !got.IP().Equal(n.IP()) || got.UDP() != n.UDP() {
		if _, err := d.Ping(got); err != nil {
			return nil, fmt.Errorf("advertised UDP endpoint: %w", err)
		}
	}
	var fork []byte
	spec := activeFork(time.Now()).status()
	if err := got.Load(enr.WithEntry("eth2", &fork)); err != nil || len(fork) != 16 {
		return nil, errors.New("missing or invalid beacon ENR eth2 field")
	}
	if !bytes.Equal(fork[:4], spec.digest[:]) {
		return nil, fmt.Errorf("ENR fork %x, expected Popcateum fork %x", fork[:4], spec.digest)
	}
	if err := verifyBeaconTCP(ctx, got, t, spec); err != nil {
		return nil, err
	}
	return got, nil
}

// The previous publication is itself a source of bootnodes. No particular
// operator needs to be online. A newer signed record takes priority.
func beaconCandidates(pins, published []string) (map[string]*enode.Node, error) {
	nodes := map[string]*enode.Node{}
	for _, records := range [][]string{pins, published} {
		for _, record := range records {
			n, err := enode.Parse(enode.ValidSchemes, record)
			if err != nil {
				return nil, err
			}
			if !beaconRecord(n) || len(n.Record().Signature()) == 0 {
				return nil, errors.New("invalid public beacon record")
			}
			id := n.ID().String()
			if old := nodes[id]; old == nil || old.Seq() < n.Seq() {
				nodes[id] = n
			}
		}
	}
	return nodes, nil
}

func crawlBeacon(duration time.Duration, out string) error {
	if duration <= 0 {
		return errors.New("duration must be positive")
	}
	var current manifest
	var pins []string
	misses := map[string]time.Time{}
	if err := read("beacon/nodes.json", &current); err != nil {
		return err
	}
	if err := read("beacon/seeds.json", &pins); err != nil {
		return err
	}
	if err := read("beacon/crawl-state.json", &misses); err != nil {
		return err
	}
	nodes, err := beaconCandidates(nil, current.Nodes)
	if err != nil {
		return err
	}
	candidates, err := beaconCandidates(pins, current.Nodes)
	if err != nil {
		return err
	}
	var seeds []*enode.Node
	for _, n := range candidates {
		seeds = append(seeds, n)
	}
	if len(seeds) == 0 {
		return errors.New("no previous beacon peers or operator seeds")
	}
	key, err := beaconCrawlerKey()
	if err != nil {
		return err
	}
	identity, err := p2pcrypto.UnmarshalSecp256k1PrivateKey(crypto.FromECDSA(key))
	if err != nil {
		return err
	}
	transport, err := noise.New(identity)
	if err != nil {
		return err
	}
	db, err := enode.OpenDB("")
	if err != nil {
		return err
	}
	defer db.Close()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return err
	}
	self := enode.NewLocalNode(db, key)
	self.SetFallbackUDP(sock.LocalAddr().(*net.UDPAddr).Port)
	disc, err := discover.ListenV5(sock, self, discover.Config{PrivateKey: key, Bootnodes: seeds})
	if err != nil {
		sock.Close()
		return err
	}
	defer disc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	probe := func(n *enode.Node) (*enode.Node, error) { return verifyBeacon(ctx, disc, transport, n) }
	if err := collectBeaconPeers(ctx, candidates, nodes, misses, disc.RandomNodes, probe); err != nil {
		return err
	}
	current.apply(nodes)
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	if err := save(out, "nodes.json", current); err != nil {
		return err
	}
	return save(out, "crawl-state.json", misses)
}

// Revalidate previously published peers before walking the DHT. Keep the last
// publication intact on a complete outage, including its failure timestamps.
func collectBeaconPeers(ctx context.Context, candidates, nodes map[string]*enode.Node, misses map[string]time.Time, randomNodes func() enode.Iterator, probe func(*enode.Node) (*enode.Node, error)) error {
	checked := map[string]uint64{}
	live := 0
	now := time.Now().UTC().Truncate(time.Second)
	check := func(n *enode.Node) {
		if !beaconRecord(n) || ctx.Err() != nil {
			return
		}
		id := n.ID().String()
		if seq, ok := checked[id]; ok && seq >= n.Seq() {
			return
		}
		if old := nodes[id]; old != nil && old.Seq() > n.Seq() {
			return
		}
		checked[id] = n.Seq()
		got, err := probe(n)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if candidates[id] != nil {
				log.Printf("beacon %s: %v", id, err)
			}
			updateMembership(nodes, misses, id, nil, now)
			return
		}
		live++
		updateMembership(nodes, misses, id, got, now)
		log.Printf("verified public beacon %s at %s (discv5 + authenticated Status)", id, net.JoinHostPort(got.IP().String(), fmt.Sprint(got.TCP())))
	}
	for _, n := range candidates {
		check(n)
	}
	it := randomNodes()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			it.Close()
		case <-done:
		}
	}()
	for ctx.Err() == nil && it.Next() {
		check(it.Node())
	}
	close(done)
	it.Close()
	if live == 0 {
		return errors.New("no verified beacon peers; retaining previous publication")
	}
	return nil
}
