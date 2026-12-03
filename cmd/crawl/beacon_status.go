package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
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

type beaconStatusSpec struct {
	protocol string
	size     int
	digest   [4]byte
}

func (f beaconFork) status() beaconStatusSpec {
	if f >= fulu {
		return beaconStatusSpec{"/eth2/beacon_chain/req/status/2/ssz_snappy", 92, f.digest()}
	}
	return beaconStatusSpec{"/eth2/beacon_chain/req/status/1/ssz_snappy", 84, f.digest()}
}

// An empty history advertises a fresh peer on this network. Status v2 appends
// earliest_available_slot after head_slot.
func exchangeStatus(s io.ReadWriter, spec beaconStatusSpec) error {
	status := make([]byte, spec.size)
	copy(status, spec.digest[:])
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
	responseSize, err := binary.ReadUvarint(r)
	if err != nil {
		return err
	}
	if responseSize != uint64(len(status)) {
		return fmt.Errorf("invalid Status length %d", responseSize)
	}
	if _, err := io.ReadFull(snappy.NewReader(r), status[:]); err != nil {
		return err
	}
	if !bytes.Equal(status[:4], spec.digest[:]) {
		return fmt.Errorf("Status fork %x, expected Popcateum fork %x", status[:4], spec.digest)
	}
	if spec.size == 92 && binary.LittleEndian.Uint64(status[84:92]) > binary.LittleEndian.Uint64(status[76:84]) {
		return errors.New("peer earliest available slot exceeds head slot")
	}
	return nil
}

func verifyBeaconTCP(ctx context.Context, n *enode.Node, t *noise.Transport, spec beaconStatusSpec) error {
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
	if err := ms.SelectProtoOrFail(spec.protocol, stream); err != nil {
		return fmt.Errorf("negotiate beacon Status: %w", err)
	}
	return exchangeStatus(stream, spec)
}
