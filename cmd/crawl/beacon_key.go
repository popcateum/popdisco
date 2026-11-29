package main

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/popcateum/go-popcateum/crypto"
)

// Repeated probes must present the same identity. Prysm tracks how many
// distinct peer IDs it has seen at each IP, including disconnected peers.
func beaconCrawlerKey() (*ecdsa.PrivateKey, error) {
	if value := os.Getenv("BEACON_CRAWLER_KEY"); value != "" {
		return crypto.HexToECDSA(strings.TrimSpace(value))
	}
	root, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	directory := filepath.Join(root, "popdisco")
	file := filepath.Join(directory, "beacon-crawler.key")
	key, err := crypto.LoadECDSA(file)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	key, err = crypto.GenerateKey()
	if err != nil {
		return nil, err
	}
	// Link a complete, owner-only file into place, including on simultaneous first use.
	temp, err := os.CreateTemp(directory, ".beacon-key-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(temp.Name())
	_, writeErr := fmt.Fprintf(temp, "%x", crypto.FromECDSA(key))
	closeErr := temp.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if err = os.Link(temp.Name(), file); errors.Is(err, os.ErrExist) {
		return crypto.LoadECDSA(file)
	}
	return key, err
}
