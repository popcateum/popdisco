package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
)

// Popcateum mainnet has 6-second slots and 32 slots per epoch.
const genesisTime int64 = 1795942338
const secondsPerEpoch = 6 * 32
const genesisValidatorsRoot = "4ac30c0a8a8e768aa9c1d22ce6cc750dccc5dd7e36d6914c98a72e2b6a93c6d8"

type beaconFork uint8

const (
	phase0 beaconFork = iota
	altair
	bellatrix
	capella
	deneb
	electra
	fulu
	popping
	popsicle
	gloas
)

// Mainnet fork versions share the prefix 0x909ca7. Suffixes 07 and 08 remain unused.
var forkSchedule = [...]struct {
	epoch  int64
	suffix byte
}{
	phase0:    {0, 0x00},
	altair:    {1, 0x01},
	bellatrix: {2, 0x02},
	capella:   {1500, 0x03},
	deneb:     {1510, 0x04},
	electra:   {1520, 0x05},
	fulu:      {1530, 0x06},
	popping:   {4500, 0x09},
	popsicle:  {11000, 0x0a},
	gloas:     {11010, 0x0b},
}

func activeFork(now time.Time) beaconFork {
	for f := beaconFork(len(forkSchedule) - 1); f > phase0; f-- {
		if now.Unix() >= genesisTime+secondsPerEpoch*forkSchedule[f].epoch {
			return f
		}
	}
	return phase0
}

func (f beaconFork) digest() [4]byte {
	var forkData [64]byte
	copy(forkData[:], []byte{0x90, 0x9c, 0xa7, forkSchedule[f].suffix})
	root, _ := hex.DecodeString(genesisValidatorsRoot)
	copy(forkData[32:], root)
	hash := sha256.Sum256(forkData[:])
	var digest [4]byte
	copy(digest[:], hash[:4])
	if f >= fulu {
		// EIP-7892 mixes the epoch of the last blob-limit change and its limit.
		// Electra raised the maximum to 9. No BPO is scheduled after it.
		var blobParams [16]byte
		binary.LittleEndian.PutUint64(blobParams[:8], uint64(forkSchedule[electra].epoch))
		binary.LittleEndian.PutUint64(blobParams[8:], 9)
		mask := sha256.Sum256(blobParams[:])
		for i := range digest {
			digest[i] ^= mask[i]
		}
	}
	return digest
}
