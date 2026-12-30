package handshake

import (
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/network/protocol/certification"
)

// MaxHandshakeFrame bounds the CBOR payload of a received handshake: a partition, a shard identifier of at most
// certification.MaxShardIDBits and a node identifier of at most certification.MaxNodeIDLength.
const MaxHandshakeFrame = 1024

var (
	ErrHandshakeIsNil     = errors.New("handshake is nil")
	ErrInvalidPartitionID = errors.New("invalid partition identifier")
	ErrMissingNodeID      = errors.New("missing node identifier")
)

type Handshake struct {
	_           struct{} `cbor:",toarray"`
	PartitionID types.PartitionID
	ShardID     types.ShardID
	NodeID      string
}

func (h *Handshake) IsValid() error {
	if h == nil {
		return ErrHandshakeIsNil
	}
	if h.PartitionID == 0 {
		return ErrInvalidPartitionID
	}
	if len(h.NodeID) == 0 {
		return ErrMissingNodeID
	}
	return nil
}

// CheckStructure reports a missing handshake or one with an oversized identifier (certification.ErrStructure).
func (h *Handshake) CheckStructure() error {
	if h == nil {
		return fmt.Errorf("%w: handshake is missing", certification.ErrStructure)
	}
	if err := certification.CheckShardID(h.ShardID); err != nil {
		return err
	}
	return certification.CheckNodeID(h.NodeID)
}
