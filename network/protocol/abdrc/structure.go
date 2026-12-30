package abdrc

import (
	"fmt"

	"github.com/unicitynetwork/bft-core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
)

// The structure of the root consensus messages (rctypes.ErrStructure): every message type of the root consensus network has a
// CheckStructure, which the network calls right after decoding (network.StructureChecker) and the consensus manager calls again before it
// reads a message. A message that fails it is neither handled nor logged in full.
//
// Each check requires only the parts that every valid message of the type has. A part that some valid messages do not have (the last
// round's timeout certificate, the QC of the genesis block) is checked only when present, and so is the high QC of a vote or a timeout:
// whether it has to be there is decided by the validation of the message.

func missing(what string) error { return fmt.Errorf("%w: %s is missing", rctypes.ErrStructure, what) }

func (x *ProposalMsg) CheckStructure() error {
	if x == nil {
		return missing("proposal")
	}
	if err := x.Block.CheckStructure(); err != nil {
		return fmt.Errorf("proposal: %w", err)
	}
	if x.LastRoundTc != nil {
		if err := x.LastRoundTc.CheckStructure(); err != nil {
			return fmt.Errorf("proposal: %w", err)
		}
	}
	return nil
}

func (x *VoteMsg) CheckStructure() error {
	switch {
	case x == nil:
		return missing("vote")
	case x.VoteInfo == nil:
		return missing("vote info of a vote")
	case x.LedgerCommitInfo == nil:
		return missing("commit info of a vote")
	}
	if x.HighQc != nil {
		if err := x.HighQc.CheckStructure(); err != nil {
			return fmt.Errorf("high QC of a vote: %w", err)
		}
	}
	return nil
}

func (x *TimeoutMsg) CheckStructure() error {
	if x == nil {
		return missing("timeout vote")
	}
	if err := x.Timeout.CheckStructure(); err != nil {
		return fmt.Errorf("timeout vote: %w", err)
	}
	if x.LastTC != nil {
		if err := x.LastTC.CheckStructure(); err != nil {
			return fmt.Errorf("timeout vote: %w", err)
		}
	}
	return nil
}

func (x *IrChangeReqMsg) CheckStructure() error {
	if x == nil {
		return missing("change request message")
	}
	return x.IrChangeReq.CheckStructure()
}

func (x *StateRequestMsg) CheckStructure() error {
	if x == nil {
		return missing("state request")
	}
	return nil
}

// CheckStructure reports a state without its committed head or head block, with a missing pending block, or with an oversized shard
// identifier or an incomplete change request in any of its parts. The certificates of the head and the payload
// of each block are judged by IsValid and Verify.
func (x *StateMsg) CheckStructure() error {
	if x == nil {
		return missing("state")
	}
	if err := x.CommittedHead.CheckStructure(); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	for i, b := range x.Pending {
		if b == nil {
			return missing(fmt.Sprintf("pending block %d of a state", i))
		}
		if err := blockEntries(b); err != nil {
			return fmt.Errorf("pending block %d of a state: %w", i, err)
		}
	}
	return nil
}

// CheckStructure reports a committed head without its block, or with an oversized shard identifier or an incomplete change request.
func (r *CommittedBlock) CheckStructure() error {
	switch {
	case r == nil:
		return missing("committed head")
	case r.Block == nil:
		return missing("block of the committed head")
	}
	for i := range r.ShardInfo {
		si := &r.ShardInfo[i]
		if err := certification.CheckShardID(si.Shard); err != nil {
			return fmt.Errorf("shard info %d of the committed head: %w", i, err)
		}
		if err := certification.CheckCertificateStructure(si.UC); err != nil {
			return fmt.Errorf("certificate of shard info %d of the committed head: %w", i, err)
		}
	}
	if err := blockEntries(r.Block); err != nil {
		return fmt.Errorf("committed head: %w", err)
	}
	return nil
}

// blockEntries checks the payload entries of a block of a state, when it has a payload.
func blockEntries(b *rctypes.BlockData) error {
	if b.Payload == nil {
		return nil
	}
	return b.Payload.CheckStructure()
}
