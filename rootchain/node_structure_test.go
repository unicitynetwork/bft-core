package rootchain

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	p2peer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
)

// A node whose network does not check the structure of what it delivers drops a malformed message of a shard validator itself, before
// anything reads it, and goes on: the handshake that follows is answered.
func TestMalformedPartitionMessagesAreDroppedByTheLoop(t *testing.T) {
	nodeID := generateNodeID(t)
	certResp := validCertificationResponse(t)
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	publicKey, err := verifier.MarshalPublicKey()
	require.NoError(t, err)

	var lookups, answers atomic.Int32
	received := make(chan any)
	partNet := mockPartitionNet{
		recCh: func() <-chan any { return received },
		send: func(context.Context, any, ...p2peer.ID) error {
			answers.Add(1)
			return nil
		},
	}
	cm := mockConsensusManager{
		run: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		},
		shardInfo: func(types.PartitionID, types.ShardID) (*storage.ShardInfo, error) {
			lookups.Add(1)
			return newMockShardInfo(t, nodeID.String(), publicKey, certResp), nil
		},
	}
	node, err := New(peer.CreatePeer(t, peer.CreatePeerConfiguration(t)), partNet, cm, testobservability.NOPObservability())
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- node.Run(ctx) }()

	deliver := func(msg any) {
		t.Helper()
		select {
		case received <- msg:
		case err := <-done:
			t.Fatalf("the node stopped: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the node does not take messages")
		}
	}
	for _, c := range messagecases.RootPartition() {
		for _, m := range c.Malformed {
			msg, err := messagecases.OverTheWire(m.Msg)
			require.NoError(t, err)
			deliver(msg)
		}
	}
	deliver(&handshake.Handshake{PartitionID: certResp.Partition, ShardID: certResp.Shard, NodeID: nodeID.String()})
	require.Eventually(t, func() bool { return answers.Load() == 1 }, 10*time.Second, 5*time.Millisecond, "the handshake after the malformed messages is answered")
	require.EqualValues(t, 1, lookups.Load(), "no malformed message reached a handler")

	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(10 * time.Second):
		t.Fatal("the node did not stop")
	}
}
