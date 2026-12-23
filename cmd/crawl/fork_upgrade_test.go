package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/popcateum/go-popcateum/core/forkid"
	"github.com/popcateum/go-popcateum/params"
)

func TestMainnetForkTransitions(t *testing.T) {
	// Pin the block height after the block-based forks and vary only the timestamp.
	const height = params.PopcateumFirstPoSHeight
	for _, tc := range []struct {
		epoch  int64
		digest string
		hash   [4]byte
		next   uint64
	}{
		{10999, "bfe577b8", [4]byte{0x64, 0x17, 0xab, 0x97}, 1798054338},
		{11000, "03906539", [4]byte{0x53, 0x2f, 0x7f, 0x42}, 1798056258},
		{11009, "03906539", [4]byte{0x53, 0x2f, 0x7f, 0x42}, 1798056258},
		{11010, "1cc62d89", [4]byte{0x9c, 0x17, 0xc8, 0x12}, 0},
	} {
		at := genesisTime + tc.epoch*secondsPerEpoch
		if got := fmt.Sprintf("%x", activeFork(time.Unix(at, 0)).status().digest); got != tc.digest {
			t.Errorf("epoch %d: beacon digest %s, want %s", tc.epoch, got, tc.digest)
		}
		want := forkid.ID{Hash: tc.hash, Next: tc.next}
		if err := executionForkFilter(want); err != nil {
			t.Errorf("epoch %d: rejected execution fork %x: %v", tc.epoch, tc.hash, err)
		}
		if got := forkid.NewID(params.PopcateumChainConfig, executionGenesis, height, uint64(at)); got != want {
			t.Errorf("epoch %d: execution fork ID %x/%d, want %x/%d", tc.epoch, got.Hash, got.Next, tc.hash, tc.next)
		}
	}
}
