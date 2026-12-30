package consensus

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-core/network"
	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/rootchain/testutils"
)

// A manager whose network does not check the structure of what it delivers drops a malformed message itself, before anything reads it,
// and goes on: after every such message it still answers a state request.
func TestMalformedMessagesAreDroppedByTheLoop(t *testing.T) {
	mockNet := testnetwork.NewRootMockNetwork()
	cm, rootNode, _ := initConsensusManager(t, mockNet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cm.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(10 * time.Second):
			t.Error("the manager did not stop")
		}
	}()

	answers := 0
	requireAnswer := func(after string) {
		t.Helper()
		answers++
		mockNet.Receive(&abdrc.StateRequestMsg{NodeId: rootNode.PeerConf.ID.String()})
		require.Eventually(t, func() bool { return len(mockNet.SentMessages(network.ProtocolRootStateResp)) == answers }, 10*time.Second, 5*time.Millisecond,
			"no answer to a state request after %s", after)
	}
	requireAnswer("the start")
	for _, c := range messagecases.RootConsensus() {
		for _, m := range c.Malformed {
			received, err := messagecases.OverTheWire(m.Msg)
			require.NoError(t, err)
			mockNet.Receive(received)
			requireAnswer(fmt.Sprintf("a %s %s", c.Name, m.Why))
		}
	}
	// a nil message of each type, which no decoder produces, is dropped the same way
	for _, m := range []any{(*abdrc.ProposalMsg)(nil), (*abdrc.VoteMsg)(nil), (*abdrc.TimeoutMsg)(nil), (*abdrc.IrChangeReqMsg)(nil), (*abdrc.StateMsg)(nil),
		(*abdrc.StateRequestMsg)(nil)} {
		mockNet.Receive(m)
		requireAnswer(fmt.Sprintf("a nil %T", m))
	}
	select {
	case err := <-done:
		t.Fatalf("the manager stopped: %v", err)
	default:
	}
}

// The same over the production path: a root on a libp2p network is sent malformed messages by another root of its committee, and answers
// the request that follows.
func TestMalformedMessagesOverTheNetworkAreDropped(t *testing.T) {
	obs := testobservability.Default(t)
	rootNode, otherNode := testutils.NewTestNode(t), testutils.NewTestNode(t)
	rootPeer, otherPeer := testpeer.CreatePeer(t, rootNode.PeerConf), testpeer.CreatePeer(t, otherNode.PeerConf)
	rootNet, err := network.NewLibP2RootConsensusNetwork(rootPeer, 100, 5*time.Second, obs)
	require.NoError(t, err)
	otherNet, err := network.NewLibP2RootConsensusNetwork(otherPeer, 100, 5*time.Second, obs)
	require.NoError(t, err)
	otherPeer.Network().Peerstore().AddAddrs(rootPeer.ID(), rootPeer.MultiAddresses(), peerstore.PermanentAddrTTL)

	cm, _ := initConsensusManagerFor(t, rootNode, []*testutils.TestNode{otherNode}, rootNet)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cm.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(10 * time.Second):
			t.Error("the manager did not stop")
		}
	}()

	requireAnswer := func(after string) {
		t.Helper()
		require.NoError(t, otherNet.Send(ctx, &abdrc.StateRequestMsg{NodeId: otherPeer.ID().String()}, rootPeer.ID()))
		select {
		case m := <-otherNet.ReceivedChannel():
			require.IsType(t, &abdrc.StateMsg{}, m)
		case err := <-done:
			t.Fatalf("the manager stopped after %s: %v", after, err)
		case <-time.After(30 * time.Second):
			t.Fatalf("no answer to a state request after %s", after)
		}
	}
	requireAnswer("the start")
	for _, c := range messagecases.RootConsensus() {
		for _, m := range c.Malformed {
			require.NoError(t, otherNet.Send(ctx, m.Msg, rootPeer.ID()), "a %s %s", c.Name, m.Why)
		}
		requireAnswer("the malformed messages of type " + c.Name)
	}
}

// ---- real messages ----

type wireMessage struct {
	name string
	typ  reflect.Type
	data []byte
}

// capturedMessages runs three roots of four and returns what they sent the fourth, which was never told: a proposal on a QC, a proposal
// after a timeout, a vote, and timeout votes with and without the previous round's certificate. The fourth root's manager is returned
// started but not running, so that its handlers can be called with the messages one by one.
func capturedMessages(t *testing.T) (*ConsensusManager, []wireMessage) {
	t.Helper()
	cms, rootNet := createConsensusManagers(t, 4, nil)
	held := cms[3]
	wanted := []string{"proposal", "proposal after a timeout", "vote", "timeout vote", "timeout vote with the last round's certificate"}
	var mu sync.Mutex
	got := map[string]wireMessage{}
	rootNet.SetFirewall(func(_, to peer.ID, msg any) bool {
		if to != held.id {
			return false
		}
		var name string
		switch m := msg.(type) {
		case *abdrc.ProposalMsg:
			name = wanted[0]
			if m.LastRoundTc != nil {
				name = wanted[1]
			}
		case *abdrc.VoteMsg:
			name = wanted[2]
		case *abdrc.TimeoutMsg:
			name = wanted[3]
			if m.LastTC != nil {
				name = wanted[4]
			}
		default:
			return true
		}
		mu.Lock()
		defer mu.Unlock()
		if _, have := got[name]; !have {
			if raw, err := types.Cbor.Marshal(msg); err == nil {
				got[name] = wireMessage{name: name, typ: reflect.TypeOf(msg).Elem(), data: raw}
			}
		}
		return true
	})

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, cm := range cms[:3] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = cm.Run(ctx)
		}()
		go func() { // nobody else takes the certificates
			for {
				select {
				case <-ctx.Done():
					return
				case <-cm.certResultCh:
				}
			}
		}()
	}
	complete := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == len(wanted)
	}
	ok := untilTrue(complete, 2*time.Minute, 20*time.Millisecond)
	cancel()
	wg.Wait()
	rootNet.SetFirewall(func(peer.ID, peer.ID, any) bool { return true }) // what the fourth root sends from here on goes nowhere
	mu.Lock()
	defer mu.Unlock()
	require.True(t, ok, "captured only %d of %d kinds of message", len(got), len(wanted))
	out := make([]wireMessage, 0, len(wanted))
	for _, name := range wanted {
		out = append(out, got[name])
	}
	held.pacemaker.Reset(context.Background(), held.blockStore.GetHighQc().GetRound(), nil, nil) // as Run does before its loop
	t.Cleanup(held.pacemaker.Stop)
	held.updateTrustBase()
	require.NoError(t, held.leaderSelector.UpdateWithTrustBase(held.trustBase.Load(), held.pacemaker.GetCurrentRound()))
	// nothing runs the fourth root's loops: the certificates a handled message makes it issue are taken here
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-held.ucSink:
			}
		}
	}()
	return held, out
}

func untilTrue(cond func() bool, wait, tick time.Duration) bool {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(tick)
	}
	return cond()
}

// The messages that roots send each other pass the structure check as they are, and the root they were sent to handles them.
func TestSentMessagesPassTheStructureCheck(t *testing.T) {
	held, msgs := capturedMessages(t)
	require.NotEmpty(t, msgs)
	for _, m := range msgs {
		msg := reflect.New(m.typ).Interface()
		require.NoError(t, types.Cbor.Unmarshal(m.data, msg), m.name)
		require.NoError(t, network.CheckStructure(msg), m.name)
		_ = held.handleRootNetMsg(context.Background(), msg) // the order of the messages is not the one of a round
	}
}
