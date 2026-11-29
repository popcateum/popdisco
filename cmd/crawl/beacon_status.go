package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/golang/snappy"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/muxer/mplex"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	ms "github.com/multiformats/go-multistream"
	ethcrypto "github.com/popcateum/go-popcateum/crypto"
	"github.com/popcateum/go-popcateum/p2p/enode"
)

// Poprysm mainnet genesis: the first 64 validators funded at EL block 8,938,624.
const genesisValidatorsRoot = "4ac30c0a8a8e768aa9c1d22ce6cc750dccc5dd7e36d6914c98a72e2b6a93c6d8"
const genesisTime int64 = 1795942338
const secondsPerEpoch = 6 * 32
const statusProtocol = "/eth2/beacon_chain/req/status/1/ssz_snappy"

func beaconDigest(now time.Time) [4]byte {
	var forkData [64]byte
	copy(forkData[:], []byte{0x90, 0x9c, 0xa7, 0})
	if now.Unix() >= genesisTime+2*secondsPerEpoch {
		forkData[3] = 2
	} else if now.Unix() >= genesisTime+secondsPerEpoch {
		forkData[3] = 1
	}
	root, _ := hex.DecodeString(genesisValidatorsRoot)
	copy(forkData[32:], root)
	hash := sha256.Sum256(forkData[:])
	return [4]byte{hash[0], hash[1], hash[2], hash[3]}
}

// Status v1 is a fixed-size SSZ container. The request describes a fresh peer
// with no finalized checkpoint. Responses carry a result byte, length and framed Snappy.
func exchangeStatus(s io.ReadWriter, digest [4]byte) error {
	var status [84]byte
	copy(status[:], digest[:])
	if _, err := s.Write([]byte{byte(len(status))}); err != nil {
		return err
	}
	w := snappy.NewBufferedWriter(s)
	if _, err := w.Write(status[:]); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	r := bufio.NewReader(io.LimitReader(s, 4096))
	code, err := r.ReadByte()
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("Status rejected with code %d", code)
	}
	size, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	if size != uint64(len(status)) {
		return fmt.Errorf("invalid Status length %d", size)
	}
	if _, err := io.ReadFull(snappy.NewReader(r), status[:]); err != nil {
		return err
	}
	if !bytes.Equal(status[:4], digest[:]) {
		return errors.New("wrong beacon Status fork digest")
	}
	return nil
}

func verifyBeaconTCP(ctx context.Context, n *enode.Node, t *noise.Transport, digest [4]byte) error {
	pub, err := crypto.UnmarshalSecp256k1PublicKey(ethcrypto.CompressPubkey(n.Pubkey()))
	if err != nil {
		return err
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "tcp", net.JoinHostPort(n.IP().String(), strconv.Itoa(n.TCP())))
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := ms.SelectProtoOrFail(noise.ID, conn); err != nil {
		return err
	}
	secured, err := t.SecureOutbound(ctx, conn, id)
	if err != nil {
		return err
	}
	defer secured.Close()
	protocol, err := ms.SelectOneOf([]string{"/yamux/1.0.0", "/mplex/6.7.0"}, secured)
	if err != nil {
		return err
	}
	var mux network.Multiplexer = yamux.DefaultTransport
	if protocol == "/mplex/6.7.0" {
		mux = mplex.DefaultTransport
	}
	session, err := mux.NewConn(secured, false, nil)
	if err != nil {
		return err
	}
	defer session.Close()
	stream, err := session.OpenStream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	if err := ms.SelectProtoOrFail(statusProtocol, stream); err != nil {
		return fmt.Errorf("negotiate beacon Status: %w", err)
	}
	return exchangeStatus(stream, digest)
}
