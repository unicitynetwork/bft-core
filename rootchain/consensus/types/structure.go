package types

import (
	"fmt"

	"github.com/unicitynetwork/bft-core/network/protocol/certification"
)

// ErrStructure refuses a value read from the network that lacks a part every value of its type has, or that carries an oversized
// identifier (certification.ErrStructure). The structure is checked once, right after decoding and before anything else reads the value
// (network.StructureChecker); the checks require only what holds of every valid value.
var ErrStructure = certification.ErrStructure

func missing(what string) error { return fmt.Errorf("%w: %s is missing", ErrStructure, what) }

// CheckStructure reports a certificate without its vote info or commit info.
func (x *QuorumCert) CheckStructure() error {
	switch {
	case x == nil:
		return missing("quorum certificate")
	case x.VoteInfo == nil:
		return missing("vote info of a quorum certificate")
	case x.LedgerCommitInfo == nil:
		return missing("commit info of a quorum certificate")
	}
	return nil
}

// CheckStructure reports a missing timeout, or a high QC that is present and incomplete. Whether the
// high QC has to be there is decided by IsValid.
func (x *Timeout) CheckStructure() error {
	if x == nil {
		return missing("timeout")
	}
	if x.HighQc != nil {
		if err := x.HighQc.CheckStructure(); err != nil {
			return fmt.Errorf("high QC of a timeout: %w", err)
		}
	}
	return nil
}

// CheckStructure reports a timeout certificate without its timeout or with a missing vote.
func (x *TimeoutCert) CheckStructure() error {
	if x == nil {
		return missing("timeout certificate")
	}
	if err := x.Timeout.CheckStructure(); err != nil {
		return fmt.Errorf("timeout certificate: %w", err)
	}
	for _, vote := range x.Signatures {
		if vote == nil { // the author's name is the sender's text: it is not repeated in the error
			return missing("a timeout vote of a timeout certificate")
		}
	}
	return nil
}

// CheckStructure reports a change request with an oversized shard identifier or with a missing or incomplete certification request.
func (x *IRChangeReq) CheckStructure() error {
	if x == nil {
		return missing("change request")
	}
	if err := certification.CheckShardID(x.Shard); err != nil {
		return fmt.Errorf("change request: %w", err)
	}
	for i, req := range x.Requests {
		if err := req.CheckStructure(); err != nil {
			return fmt.Errorf("certification request %d of a change request: %w", i, err)
		}
	}
	return nil
}

// CheckStructure reports a missing payload or a payload with a missing or incomplete change request.
func (x *Payload) CheckStructure() error {
	if x == nil {
		return missing("payload")
	}
	for i, req := range x.Requests {
		if err := req.CheckStructure(); err != nil {
			return fmt.Errorf("payload entry %d: %w", i, err)
		}
	}
	return nil
}

// CheckStructure reports a block without its payload, with an incomplete payload, or with a QC that is present and incomplete. The
// genesis block has no QC.
func (x *BlockData) CheckStructure() error {
	if x == nil {
		return missing("block")
	}
	if err := x.Payload.CheckStructure(); err != nil {
		return fmt.Errorf("block: %w", err)
	}
	if x.Qc != nil {
		if err := x.Qc.CheckStructure(); err != nil {
			return fmt.Errorf("block: %w", err)
		}
	}
	return nil
}
