package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/popcateum/go-popcateum/core"
	"github.com/popcateum/go-popcateum/core/forkid"
	"github.com/popcateum/go-popcateum/crypto"
	"github.com/popcateum/go-popcateum/eth/protocols/eth"
	"github.com/popcateum/go-popcateum/p2p"
	"github.com/popcateum/go-popcateum/p2p/enode"
	"github.com/popcateum/go-popcateum/p2p/enr"
	"github.com/popcateum/go-popcateum/p2p/netutil"
	"github.com/popcateum/go-popcateum/p2p/rlpx"
	"github.com/popcateum/go-popcateum/params"
	"github.com/popcateum/go-popcateum/rlp"
)

// The devp2p Hello packet precedes negotiation of the eth subprotocol.
type hello struct {
	Version    uint64
	Name       string
	Caps       []p2p.Cap
	ListenPort uint64
	ID         []byte
	Rest       []rlp.RawValue `rlp:"tail"`
}

var (
	executionGenesis    = core.DefaultPopcateumGenesisBlock().ToBlock()
	executionForkFilter = forkid.NewStaticFilter(params.PopcateumChainConfig, executionGenesis)
)

func publicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || netutil.IsLAN(ip) || netutil.IsSpecialNetwork(ip) {
		return false
	}
	v4 := ip.To4()
	return v4 == nil || (v4[0] < 224 && !(v4[0] == 100 && v4[1]&0xc0 == 64) && !ip.Equal(net.IPv4(168, 63, 129, 16)))
}

func writePacket(conn *rlpx.Conn, code uint64, packet interface{}) error {
	b, err := rlp.EncodeToBytes(packet)
	if err != nil {
		return err
	}
	_, err = conn.Write(code, b)
	return err
}

func readPacket(conn *rlpx.Conn, want uint64, packet interface{}) error {
	code, b, _, err := conn.Read()
	if err != nil {
		return err
	}
	if code != want || len(b) > 2048 {
		return fmt.Errorf("unexpected message %d (%d bytes), expected %d", code, len(b), want)
	}
	return rlp.DecodeBytes(b, packet)
}

func checkPeer(ctx context.Context, n *enode.Node, key *ecdsa.PrivateKey) (forkid.ID, error) {
	var entry struct {
		Fork forkid.ID
		Tail []rlp.RawValue `rlp:"tail"`
	}
	err := n.Load(enr.WithEntry("eth", &entry))
	if err != nil {
		return forkid.ID{}, errors.New("missing eth fork ID")
	}
	if err := executionForkFilter(entry.Fork); err != nil {
		return forkid.ID{}, fmt.Errorf("Popcateum fork %x (next %d): %w", entry.Fork.Hash, entry.Fork.Next, err)
	}
	if !publicIP(n.IP()) || n.TCP() == 0 {
		return forkid.ID{}, errors.New("no public TCP endpoint")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	fd, err := new(net.Dialer).DialContext(ctx, "tcp", (&net.TCPAddr{IP: n.IP(), Port: n.TCP()}).String())
	if err != nil {
		return forkid.ID{}, err
	}
	defer fd.Close()
	until, _ := ctx.Deadline()
	if err = fd.SetDeadline(until); err != nil {
		return forkid.ID{}, err
	}
	conn := rlpx.NewConn(fd, n.Pubkey())
	if _, err = conn.Handshake(key); err != nil {
		return forkid.ID{}, err
	}
	me := hello{Version: 5, Name: "Popdisco", ID: crypto.FromECDSAPub(&key.PublicKey)[1:]}
	for _, v := range eth.ProtocolVersions {
		me.Caps = append(me.Caps, p2p.Cap{Name: "eth", Version: v})
	}
	if err = writePacket(conn, 0, &me); err != nil {
		return forkid.ID{}, err
	}
	var remote hello
	if err = readPacket(conn, 0, &remote); err != nil {
		return forkid.ID{}, err
	}
	if !bytes.Equal(remote.ID, crypto.FromECDSAPub(n.Pubkey())[1:]) {
		return forkid.ID{}, errors.New("Hello identity differs from ENR")
	}
	var version uint
	for _, v := range me.Caps {
		for _, c := range remote.Caps {
			if c == v && v.Version > version {
				version = v.Version
			}
		}
	}
	if version == 0 {
		return forkid.ID{}, errors.New("no shared eth protocol")
	}
	conn.SetSnappy(remote.Version >= 5)
	// The crawler has no chain database and advertises only Popcateum genesis.
	genesis := executionGenesis.Hash()
	ours := eth.StatusPacket{
		ProtocolVersion: uint32(version), NetworkID: params.PopcateumChainConfig.ChainID.Uint64(),
		Genesis: genesis, LatestBlockHash: genesis,
		ForkID: forkid.NewID(params.PopcateumChainConfig, executionGenesis, 0, executionGenesis.Time()),
	}
	// eth is the only advertised subprotocol, starting at devp2p offset 0x10.
	if err = writePacket(conn, 0x10, &ours); err != nil {
		return forkid.ID{}, err
	}
	var status eth.StatusPacket
	if err = readPacket(conn, 0x10, &status); err != nil {
		return forkid.ID{}, err
	}
	if status.ProtocolVersion != ours.ProtocolVersion || status.NetworkID != ours.NetworkID || status.Genesis != genesis || status.ForkID != entry.Fork {
		return forkid.ID{}, errors.New("eth Status differs from Popcateum network, genesis, negotiated version or signed fork ID")
	}
	blockRange := eth.BlockRangeUpdatePacket{EarliestBlock: status.EarliestBlock, LatestBlock: status.LatestBlock, LatestBlockHash: status.LatestBlockHash}
	if err := blockRange.Validate(); err != nil {
		return forkid.ID{}, fmt.Errorf("invalid peer block range: %w", err)
	}
	return entry.Fork, nil
}
