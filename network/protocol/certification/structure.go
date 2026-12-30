package certification

import (
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrStructure refuses a value read from the network that lacks a part every value of its type has (a missing body, a missing nested
// part, a missing entry of a list) or that carries an identifier far beyond any real one. It says nothing about the content, which the
// validity and signature checks judge.
//
// A decoder turns an absent part into a nil pointer or a nil entry, and takes an identifier of any length. The structure is therefore
// checked once, right after decoding and before anything else reads the value (network.StructureChecker). The checks require only what
// holds of every valid value, so they refuse nothing the validity checks accept.
var ErrStructure = errors.New("malformed message")

const (
	// MaxShardIDBits bounds a shard identifier read from the network. No sharding scheme comes near it; without a bound the identifier
	// is as long as the frame allows, and it is formatted and compared in many places before the message is validated.
	MaxShardIDBits = 4096
	// MaxNodeIDLength bounds a node identifier read from the network: a peer ID in text form is about fifty characters.
	MaxNodeIDLength = 128
)

// CheckShardID reports a shard identifier longer than MaxShardIDBits.
func CheckShardID(id types.ShardID) error {
	if id.Length() > MaxShardIDBits {
		return fmt.Errorf("%w: shard identifier of %d bits", ErrStructure, id.Length())
	}
	return nil
}

// CheckNodeID reports a node identifier longer than MaxNodeIDLength.
func CheckNodeID(id string) error {
	if len(id) > MaxNodeIDLength {
		return fmt.Errorf("%w: node identifier of %d bytes", ErrStructure, len(id))
	}
	return nil
}

// CheckCertificateStructure reports a unicity certificate whose shard tree certificate names an oversized shard. The parts of a
// certificate are judged by its own validity check; an absent certificate passes here.
func CheckCertificateStructure(uc *types.UnicityCertificate) error {
	if uc == nil {
		return nil
	}
	return CheckShardID(uc.ShardTreeCertificate.Shard)
}

// CheckStructure reports a request without its input record or with an oversized identifier.
func (x *BlockCertificationRequest) CheckStructure() error {
	switch {
	case x == nil:
		return fmt.Errorf("%w: certification request is missing", ErrStructure)
	case x.InputRecord == nil:
		return fmt.Errorf("%w: input record of a certification request is missing", ErrStructure)
	}
	if err := CheckShardID(x.ShardID); err != nil {
		return err
	}
	return CheckNodeID(x.NodeID)
}

// CheckStructure reports a response with an oversized shard identifier, its own or the certificate's.
func (cr *CertificationResponse) CheckStructure() error {
	if cr == nil {
		return fmt.Errorf("%w: certification response is missing", ErrStructure)
	}
	if err := CheckShardID(cr.Shard); err != nil {
		return err
	}
	return CheckCertificateStructure(&cr.UC)
}

func (v2 *CertificationResponseV2) CheckStructure() error {
	if v2 == nil {
		return fmt.Errorf("%w: certification response is missing", ErrStructure)
	}
	return v2.Response.CheckStructure()
}
