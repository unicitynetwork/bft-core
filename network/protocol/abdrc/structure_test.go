package abdrc_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
	"github.com/unicitynetwork/bft-core/network"
	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
)

// A message with every part passes; the same message with one part missing or one identifier oversized is refused, built in memory and
// as a receiver decodes it.
func TestCheckStructure(t *testing.T) {
	for _, c := range slices.Concat(messagecases.RootConsensus(), messagecases.RootPartition(), messagecases.Shard()) {
		t.Run(c.Name, func(t *testing.T) {
			require.NoError(t, network.CheckStructure(c.Complete))
			received, err := messagecases.OverTheWire(c.Complete)
			require.NoError(t, err)
			require.NoError(t, network.CheckStructure(received))
			require.NotEmpty(t, c.Malformed)
			for _, m := range c.Malformed {
				require.ErrorIs(t, network.CheckStructure(m.Msg), rctypes.ErrStructure, m.Why)
				received, err := messagecases.OverTheWire(m.Msg)
				require.NoError(t, err, m.Why)
				require.ErrorIs(t, network.CheckStructure(received), rctypes.ErrStructure, "received %s", m.Why)
			}
		})
	}
}

// The parts that some valid messages do not have are not required (a round entered by a QC carries no timeout certificate, the genesis
// block carries no QC), nor are the ones whose presence the validation of a message decides, as the high QC of a vote or a timeout.
func TestCheckStructureLeavesOptionalPartsAlone(t *testing.T) {
	for _, c := range messagecases.RootConsensus() {
		switch m := c.Complete.(type) {
		case *abdrc.ProposalMsg:
			m.Block.Qc, m.LastRoundTc = nil, nil
			m.Block.Payload.Requests = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.VoteMsg:
			m.HighQc = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.TimeoutMsg:
			m.Timeout.HighQc, m.LastTC = nil, nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.IrChangeReqMsg:
			m.IrChangeReq.Requests = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.StateMsg:
			m.Pending, m.CommittedHead.Qc, m.CommittedHead.CommitQc, m.CommittedHead.ShardInfo = nil, nil, nil, nil
			m.CommittedHead.Block.Payload = nil
			require.NoError(t, m.CheckStructure())
		}
	}
}

// A nil message of every type is refused, and a value that has no structure check passes.
func TestCheckStructureOfNilMessages(t *testing.T) {
	for _, m := range []any{(*abdrc.ProposalMsg)(nil), (*abdrc.VoteMsg)(nil), (*abdrc.TimeoutMsg)(nil), (*abdrc.IrChangeReqMsg)(nil), (*abdrc.StateRequestMsg)(nil),
		(*abdrc.StateMsg)(nil)} {
		require.ErrorIs(t, network.CheckStructure(m), rctypes.ErrStructure, "%T", m)
	}
	require.NoError(t, network.CheckStructure(&abdrc.StateRequestMsg{}))
	require.NoError(t, network.CheckStructure("not a message"))
	require.NoError(t, network.CheckStructure(nil))
}
