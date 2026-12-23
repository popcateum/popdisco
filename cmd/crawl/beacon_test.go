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
		if got := fmt.Sprintf("%x", activeFork(time.Unix(genesisTime+tc.offset, 0)).digest()); got != tc.want {
			t.Fatalf("offset %d: %s", tc.offset, got)
		}
	}
	for _, tc := range []struct {
		epoch  int64
		fork   beaconFork
		digest string
	}{
		{1500, capella, "2246df4e"}, {1510, deneb, "ae65dfc9"}, {1520, electra, "a045a376"}, {1530, fulu, "c37f7359"},
		{4500, popping, "bfe577b8"}, {11000, popsicle, "03906539"}, {11010, gloas, "1cc62d89"},
	} {
		at := time.Unix(genesisTime+tc.epoch*secondsPerEpoch, 0)
		if activeFork(at.Add(-time.Second)) != tc.fork-1 || activeFork(at) != tc.fork ||
			fmt.Sprintf("%x", tc.fork.digest()) != tc.digest {
			t.Fatalf("wrong boundary at epoch %d", tc.epoch)
		}
	}
	for _, f := range []beaconFork{bellatrix, capella, deneb, electra, fulu, popping, popsicle, gloas} {
		spec := f.status()
		path, size := spec.protocol, spec.size
		wantPath, wantSize := "/eth2/beacon_chain/req/status/1/ssz_snappy", 84
		if f >= fulu {
			wantPath, wantSize = "/eth2/beacon_chain/req/status/2/ssz_snappy", 92
		}
		if path != wantPath || size != wantSize {
			t.Fatalf("fork %d: status %s (%d)", f, path, size)
		}
		for _, tc := range []struct {
			name        string
			length      int
			wrongDigest bool
			badRange    bool
			valid       bool
		}{
			{"valid", size, false, false, true}, {"different fork", size, true, false, false}, {"truncated", size - 1, false, false, false}, {"extra byte", size + 1, false, false, false}, {"unavailable head", size, false, true, f < fulu},
		} {
			t.Run(fmt.Sprintf("%d/%s", f, tc.name), func(t *testing.T) {
				msg := make([]byte, tc.length)
				digest := f.digest()
				copy(msg, digest[:])
				if tc.wrongDigest {
					previous := (f - 1).digest()
					copy(msg, previous[:])
				}
				if tc.badRange && f >= fulu {
					msg[84] = 1
				}
				var response bytes.Buffer
				response.Write([]byte{0, byte(tc.length)})
				w := snappy.NewBufferedWriter(&response)
				if _, err := w.Write(msg); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				rw := &statusExchange{Reader: bytes.NewReader(response.Bytes())}
				if err := exchangeStatus(rw, spec); (err == nil) != tc.valid {
					t.Fatalf("err %v, want valid %t", err, tc.valid)
				}
			})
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
