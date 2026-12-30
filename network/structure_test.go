package network

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/network/protocol/handshake"
)

// requireOnlyCompleteDelivered sends, for every message type, the malformed messages and then the complete one from out to the receiver:
// only the complete one arrives.
func requireOnlyCompleteDelivered(t *testing.T, cases []messagecases.Case, out *LibP2PNetwork, to peer.ID, received <-chan any) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			require.NoError(t, CheckStructure(c.Complete))
			require.NotEmpty(t, c.Malformed)
			for _, m := range c.Malformed {
				require.Error(t, CheckStructure(m.Msg), m.Why)
				require.NoError(t, out.Send(t.Context(), m.Msg, to), m.Why)
			}
			require.NoError(t, out.Send(t.Context(), c.Complete, to))
			want, err := messagecases.OverTheWire(c.Complete)
			require.NoError(t, err)
			select {
			case got := <-received:
				require.Equal(t, want, got, "only the complete message is delivered")
			case <-time.After(30 * time.Second):
				t.Fatal("the complete message was not delivered")
			}
			expectNone(t, received, 500*time.Millisecond, "a malformed message was delivered")
		})
	}
	expectNone(t, received, time.Second, "a malformed message was delivered late")
}

func expectNone(t *testing.T, ch <-chan any, wait time.Duration, why string) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("%s: %T", why, m)
	case <-time.After(wait):
	}
}

// connectedPeers are a sender and a receiver, the sender knows the address of the receiver.
func connectedPeers(t *testing.T) (sender, receiver *Peer) {
	t.Helper()
	sender, receiver = createPeer(t), createPeer(t)
	sender.Network().Peerstore().AddAddrs(receiver.ID(), receiver.MultiAddresses(), peerstore.PermanentAddrTTL)
	return sender, receiver
}

// A received message that lacks a part every message of its type has, or that carries an oversized identifier, is refused right after
// decoding: it is not queued and its stream is reset. The complete message that follows is delivered.
func TestMalformedRootConsensusMessagesAreRefusedAfterDecoding(t *testing.T) {
	obs := observability.Default(t)
	sender, receiver := connectedPeers(t)
	out, err := NewLibP2RootConsensusNetwork(sender, 100, 5*time.Second, obs)
	require.NoError(t, err)
	in, err := NewLibP2RootConsensusNetwork(receiver, 100, 5*time.Second, obs)
	require.NoError(t, err)
	requireOnlyCompleteDelivered(t, messagecases.RootConsensus(), out, receiver.ID(), in.ReceivedChannel())
}

// The same for what a root receives from shard validators.
func TestMalformedPartitionMessagesAreRefusedAfterDecoding(t *testing.T) {
	obs := observability.Default(t)
	sender, receiver := connectedPeers(t)
	out, err := NewLibP2PNetwork(sender, 100, obs)
	require.NoError(t, err)
	require.NoError(t, out.RegisterSendProtocols([]SendProtocolDescription{
		{ProtocolID: ProtocolBlockCertification, Timeout: 5 * time.Second, MsgType: certification.BlockCertificationRequest{}},
		{ProtocolID: ProtocolHandshake, Timeout: 5 * time.Second, MsgType: handshake.Handshake{}},
	}))
	in, err := NewLibP2PRootChainNetwork(receiver, 100, 5*time.Second, obs)
	require.NoError(t, err)
	requireOnlyCompleteDelivered(t, messagecases.RootPartition(), out, receiver.ID(), in.ReceivedChannel())
}

// The longest handshake the structure check accepts fits into the frame limit of its protocol.
func TestLongestHandshakeFitsTheFrameLimit(t *testing.T) {
	msg := &handshake.Handshake{PartitionID: math.MaxUint32, ShardID: messagecases.ShardOfBits(certification.MaxShardIDBits), NodeID: strings.Repeat("n", certification.MaxNodeIDLength)}
	require.NoError(t, msg.CheckStructure())
	frame, err := types.Cbor.Marshal(msg)
	require.NoError(t, err)
	require.LessOrEqual(t, len(frame), handshake.MaxHandshakeFrame)
}

// Every message type of the root consensus network, and every one a root and a shard node receive from each other, checks its own
// structure.
func TestReceivedMessageTypesCheckTheirStructure(t *testing.T) {
	consensus, err := NewLibP2RootConsensusNetwork(createPeer(t), 8, time.Second, observability.Default(t))
	require.NoError(t, err)
	// the roots send to each other what they receive: the registered send types are the received ones
	require.NotEmpty(t, consensus.sendProtocols)
	received := []reflect.Type{
		reflect.TypeFor[*certification.BlockCertificationRequest](), reflect.TypeFor[*handshake.Handshake](),
		reflect.TypeFor[*certification.CertificationResponse](), reflect.TypeFor[*certification.CertificationResponseV2](),
	}
	for typ := range consensus.sendProtocols {
		if typ.Kind() == reflect.Pointer {
			received = append(received, typ)
		}
	}
	for _, typ := range received {
		require.True(t, typ.Implements(reflect.TypeFor[StructureChecker]()), "%s has no CheckStructure", typ)
	}
}
