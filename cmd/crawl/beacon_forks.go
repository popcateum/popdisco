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
)

var forkEpochs = [...]int64{phase0: 0, altair: 1, bellatrix: 2, capella: 1500, deneb: 1510, electra: 1520, fulu: 1530}

func activeFork(now time.Time) beaconFork {
	for f := fulu; f > phase0; f-- {
		if now.Unix() >= genesisTime+secondsPerEpoch*forkEpochs[f] {
			return f
		}
	}
	return phase0
}

func (f beaconFork) digest() [4]byte {
	var forkData [64]byte
	copy(forkData[:], []byte{0x90, 0x9c, 0xa7, byte(f)})
	root, _ := hex.DecodeString(genesisValidatorsRoot)
	copy(forkData[32:], root)
	hash := sha256.Sum256(forkData[:])
	var digest [4]byte
	copy(digest[:], hash[:4])
	if f >= fulu {
		// EIP-7892 mixes the epoch of the last blob-limit change and its limit.
		// Electra raised the maximum to 9. No BPO is scheduled after it.
		var blobParams [16]byte
		binary.LittleEndian.PutUint64(blobParams[:8], uint64(forkEpochs[electra]))
		binary.LittleEndian.PutUint64(blobParams[8:], 9)
		mask := sha256.Sum256(blobParams[:])
		for i := range digest {
			digest[i] ^= mask[i]
		}
	}
	return digest
}
