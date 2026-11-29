package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"

	"time"

	"github.com/popcateum/go-popcateum/core/forkid"
	"github.com/popcateum/go-popcateum/crypto"
	"github.com/popcateum/go-popcateum/p2p/discover"
	"github.com/popcateum/go-popcateum/p2p/enode"
)

type manifest struct {
	Sequence uint64   `json:"sequence"`
	Nodes    []string `json:"nodes"`
}

// Reordering nodes in Git does not change the DNS tree. Keep the old sequence
// and ordering unless the set of signed records actually changed.
func (m *manifest) apply(nodes map[string]*enode.Node) {
	original := make(map[string]bool, len(m.Nodes))
	for _, record := range m.Nodes {
		original[record] = true
	}
	changed := len(nodes) != len(m.Nodes)
	ids := make([]string, 0, len(nodes))
	for id, n := range nodes {
		ids = append(ids, id)
		if !original[n.String()] {
			changed = true
		}
	}
	if !changed {
		return
	}
	sort.Strings(ids)
	m.Sequence++
	m.Nodes = make([]string, 0, len(ids))
	for _, id := range ids {
		m.Nodes = append(m.Nodes, nodes[id].String())
	}
}

func read(file string, dst interface{}) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

func save(dir, name string, value interface{}) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0644)
}

func verified(ctx context.Context, d *discover.UDPv4, n *enode.Node, key *ecdsa.PrivateKey) (*enode.Node, forkid.ID, error) {
	if !publicIP(n.IP()) || n.UDP() == 0 {
		return nil, forkid.ID{}, errors.New("no public discovery endpoint")
	}
	// A sequence-zero query makes RequestENR return the signed response instead of
	// substituting the input record. Confirm a changed UDP endpoint directly.
	target := enode.NewV4(n.Pubkey(), n.IP(), n.TCP(), n.UDP())
	got, err := d.RequestENR(target)
	if err != nil {
		return nil, forkid.ID{}, err
	}
	if !publicIP(got.IP()) || got.UDP() == 0 {
		return nil, forkid.ID{}, errors.New("non-public signed ENR endpoint")
	}
	if !n.IP().Equal(got.IP()) || n.UDP() != got.UDP() {
		again, err := d.RequestENR(enode.NewV4(got.Pubkey(), got.IP(), got.TCP(), got.UDP()))
		if err != nil {
			return nil, forkid.ID{}, err
		}
		if again.String() != got.String() {
			return nil, forkid.ID{}, errors.New("advertised UDP endpoint returned a different record")
		}
	}
	if got.Seq() < n.Seq() || (len(n.Record().Signature()) > 0 && n.Seq() == got.Seq() && got.String() != n.String()) {
		return nil, forkid.ID{}, errors.New("stale ENR sequence")
	}
	fork, err := checkPeer(ctx, got, key)
	return got, fork, err
}

// Only actually attempted dynamic peers age out, and only in a run with a live seed.
func updateMembership(nodes map[string]*enode.Node, misses map[string]time.Time, id string, good *enode.Node, now time.Time) {
	if good != nil {
		nodes[id] = good
		delete(misses, id)
		return
	}
	if nodes[id] == nil {
		return
	}
	first, ok := misses[id]
	if !ok {
		misses[id] = now
		return
	}
	if now.Sub(first) >= 24*time.Hour {
		delete(nodes, id)
		delete(misses, id)
	}
}

func crawl(duration time.Duration, out string) error {
	if duration <= 0 {
		return errors.New("duration must be positive")
	}
	var current manifest
	var pins []string
	misses := map[string]time.Time{}
	if err := read("nodes.json", &current); err != nil {
		return err
	}
	if err := read("seeds.json", &pins); err != nil {
		return err
	}
	if err := read("crawl-state.json", &misses); err != nil {
		return err
	}
	nodes := map[string]*enode.Node{}
	for _, record := range current.Nodes {
		n, err := enode.Parse(enode.ValidSchemes, record)
		if err != nil {
			return err
		}
		nodes[n.ID().String()] = n
	}
	var seeds []*enode.Node
	pinned := map[string]bool{}
	for _, id := range pins {
		n := nodes[id]
		if n == nil || pinned[id] || !publicIP(n.IP()) || n.UDP() == 0 {
			return fmt.Errorf("invalid pinned seed %.16s", id)
		}
		seeds = append(seeds, n)
		pinned[id] = true
	}
	if len(seeds) == 0 {
		return errors.New("no pinned discovery seeds")
	}
	key, err := crypto.GenerateKey()
	if err != nil {
		return err
	}
	db, err := enode.OpenDB("")
	if err != nil {
		return err
	}
	defer db.Close()
	route, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: seeds[0].IP(), Port: seeds[0].UDP()})
	if err != nil {
		return err
	}
	source := route.LocalAddr().(*net.UDPAddr).IP
	route.Close()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return err
	}
	self := enode.NewLocalNode(db, key)
	self.SetFallbackIP(source)
	self.SetFallbackUDP(sock.LocalAddr().(*net.UDPAddr).Port)
	d, err := discover.ListenV4(sock, self, discover.Config{PrivateKey: key, Bootnodes: seeds})
	if err != nil {
		sock.Close()
		return err
	}
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	now := time.Now().UTC().Truncate(time.Second)
	forks := map[forkid.ID]bool{}
	passed := map[string]bool{}
	attempts := map[string]map[string]bool{}
	endpoint := func(n *enode.Node) string { return (&net.UDPAddr{IP: n.IP(), Port: n.UDP()}).String() }
	liveSeeds := 0
	for _, n := range seeds {
		id := n.ID().String()
		attempts[id] = map[string]bool{endpoint(n): true}
		got, fork, err := verified(ctx, d, n, key)
		if err != nil {
			log.Printf("seed %v: %v", n.ID(), err)
			continue
		}
		nodes[id] = got
		passed[id] = true
		delete(misses, id)
		forks[fork] = true
		liveSeeds++
		log.Printf("seed %v: UDP ENR + TCP eth Status OK (network 1213, fork %x)", n.ID(), fork.Hash)
	}
	if liveSeeds == 0 {
		return errors.New("no seed passed UDP and TCP checks; preserving the previous list")
	}
	verify := func(n *enode.Node) {
		id := n.ID().String()
		addr := endpoint(n)
		if passed[id] || attempts[id][addr] || len(attempts[id]) >= 2 || ctx.Err() != nil || n.Pubkey() == nil {
			return
		}
		if attempts[id] == nil {
			attempts[id] = make(map[string]bool)
		}
		attempts[id][addr] = true
		got, fork, err := verified(ctx, d, n, key)
		if ctx.Err() != nil {
			return
		}
		if err != nil || !forks[fork] {
			if !pinned[id] {
				updateMembership(nodes, misses, id, nil, now)
			}
			return
		}
		if old := nodes[id]; old != nil && (got.Seq() < old.Seq() || (got.Seq() == old.Seq() && got.String() != old.String())) {
			return
		}
		passed[id] = true
		updateMembership(nodes, misses, id, got, now)
		log.Printf("verified public peer %s", id)
	}
	for _, n := range nodes {
		verify(n)
	}
	it := d.RandomNodes()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			it.Close()
		case <-done:
		}
	}()
	for ctx.Err() == nil && it.Next() {
		verify(it.Node())
	}
	close(done)
	it.Close()
	current.apply(nodes)
	if err := os.MkdirAll(out, 0755); err != nil {
		return err
	}
	if err := save(out, "nodes.json", current); err != nil {
		return err
	}
	if err := save(out, "crawl-state.json", misses); err != nil {
		return err
	}
	log.Printf("verified seeds %d/%d; considered %d IDs; published candidates %d; sequence %d", liveSeeds, len(seeds), len(attempts), len(current.Nodes), current.Sequence)
	return nil
}

func main() {
	duration := flag.Duration("duration", 5*time.Minute, "discovery window")
	out := flag.String("out", "dist/crawl", "output directory")
	network := flag.String("network", "execution", "execution or beacon network")
	flag.Parse()
	var err error
	switch *network {
	case "execution":
		err = crawl(*duration, *out)
	case "beacon":
		err = crawlBeacon(*duration, *out)
	default:
		log.Fatalf("unknown network %q", *network)
	}
	if err != nil {
		log.Fatal(err)
	}
}
