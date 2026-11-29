package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/golang/snappy"
	"github.com/popcateum/go-popcateum/crypto"
	"github.com/popcateum/go-popcateum/p2p/enode"
	"github.com/popcateum/go-popcateum/p2p/enr"
)

func publicTestBeacon(t *testing.T) *enode.Node {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var rec enr.Record
	rec.Set(enr.IP(net.IPv4(8, 8, 8, 8)))
	rec.Set(enr.TCP(33000))
	rec.Set(enr.UDP(32000))
	if err := enode.SignV4(&rec, key); err != nil {
		t.Fatal(err)
	}
	n, err := enode.New(enode.ValidSchemes, &rec)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBeaconDiscoveryAfterOperatorExit(t *testing.T) {
	a, b, c := publicTestBeacon(t), publicTestBeacon(t), publicTestBeacon(t)
	pins := []string{a.String()}
	current := manifest{Sequence: 4, Nodes: []string{a.String(), b.String()}}
	candidates, err := beaconCandidates(pins, current.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := beaconCandidates(nil, current.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	misses := map[string]time.Time{a.ID().String(): time.Now().Add(-25 * time.Hour)}
	walk := func() enode.Iterator { return enode.IterNodes([]*enode.Node{c}) }
	probe := func(n *enode.Node) (*enode.Node, error) {
		if n.ID() == a.ID() {
			return nil, errors.New("offline")
		}
		return n, nil
	}
	if err := collectBeaconPeers(context.Background(), candidates, nodes, misses, walk, probe); err != nil {
		t.Fatal(err)
	}
	current.apply(nodes)
	if current.Sequence != 5 || len(nodes) != 2 || nodes[b.ID().String()] == nil || nodes[c.ID().String()] == nil || nodes[a.ID().String()] != nil {
		t.Fatal("surviving community node and newly discovered peer must replace retired operator")
	}
	outage := func(*enode.Node) (*enode.Node, error) { return nil, errors.New("offline") }
	if err := collectBeaconPeers(context.Background(), candidates, nodes, misses, walk, outage); err == nil {
		t.Fatal("should not publish an unverified or empty tree")
	}
}

type statusExchange struct {
	*bytes.Reader
	out bytes.Buffer
}

func (s *statusExchange) Write(b []byte) (int, error) { return s.out.Write(b) }

func TestBeaconForkScheduleAndStatus(t *testing.T) {
	for _, tc := range []struct {
		offset int64
		want   string
	}{{-1, "929c6662"}, {191, "929c6662"}, {192, "038a83d5"}, {383, "038a83d5"}, {384, "346647f2"}} {
		if got := fmt.Sprintf("%x", beaconDigest(time.Unix(genesisTime+tc.offset, 0))); got != tc.want {
			t.Fatalf("offset %d: %s", tc.offset, got)
		}
	}
	want := beaconDigest(time.Unix(genesisTime, 0))
	for _, correct := range []bool{true, false} {
		var msg [84]byte
		copy(msg[:], want[:])
		if !correct {
			msg[0] ^= 1
		}
		var response bytes.Buffer
		response.Write([]byte{0, 84})
		w := snappy.NewBufferedWriter(&response)
		if _, err := w.Write(msg[:]); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		rw := &statusExchange{Reader: bytes.NewReader(response.Bytes())}
		if err := exchangeStatus(rw, want); (err == nil) != correct {
			t.Fatalf("correct=%v err=%v", correct, err)
		}
	}
}

func TestBeaconCrawlerKeyPersistence(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BEACON_CRAWLER_KEY", "")
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("AppData", home)
	first, err := beaconCrawlerKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := beaconCrawlerKey()
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(again) {
		t.Fatal("local peer identity changed")
	}
	hosted, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BEACON_CRAWLER_KEY", hex.EncodeToString(crypto.FromECDSA(hosted)))
	loaded, err := beaconCrawlerKey()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Equal(hosted) {
		t.Fatal("workflow identity was not used")
	}
}
