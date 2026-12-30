// Package messagecases builds network messages for tests of the receive path: for each message type one message that has every part,
// and copies of it that are malformed in one way each (a part is missing, or an identifier is far too long). The messages are complete
// in structure only; nothing in them is signed.
package messagecases

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/network/protocol/handshake"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
)

// Malformed is a message and what is wrong with it, worded to follow the name of its type ("without the block").
type Malformed struct {
	Why string
	Msg any
}

// Case is one message type: a complete message and the malformed ones.
type Case struct {
	Name      string
	Complete  any
	Malformed []Malformed
}

// ShardOfBits is a shard identifier of the given length, all zeros.
func ShardOfBits(bits int) types.ShardID {
	// a bit string is its bits, a one and zero padding to the byte
	raw, err := types.Cbor.Marshal(append(make([]byte, bits/8), byte(0x80)>>(bits%8)))
	if err != nil {
		panic(err)
	}
	var id types.ShardID
	if err := types.Cbor.Unmarshal(raw, &id); err != nil {
		panic(err)
	}
	return id
}

func oversizedShard() types.ShardID { return ShardOfBits(certification.MaxShardIDBits + 1) }

func oversizedNodeID() string { return strings.Repeat("n", certification.MaxNodeIDLength+1) }

func qc() *rctypes.QuorumCert {
	return &rctypes.QuorumCert{
		VoteInfo:         &rctypes.RoundInfo{Version: 1, RoundNumber: 5, Epoch: 1, Timestamp: 1, ParentRoundNumber: 4, CurrentRootHash: make([]byte, 32)},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: []byte{1}},
		Signatures:       map[string]hex.Bytes{"a": {1}},
	}
}

func tc() *rctypes.TimeoutCert {
	return &rctypes.TimeoutCert{
		Timeout:    &rctypes.Timeout{Epoch: 1, Round: 6, HighQc: qc()},
		Signatures: map[string]*rctypes.TimeoutVote{"a": {HqcRound: 5, Signature: []byte{1}}},
	}
}

func certificationRequest() *certification.BlockCertificationRequest {
	return &certification.BlockCertificationRequest{PartitionID: 1, ShardID: ShardOfBits(3), NodeID: "n", InputRecord: &types.InputRecord{Version: 1}, Signature: []byte{1}}
}

func changeRequest() *rctypes.IRChangeReq {
	return &rctypes.IRChangeReq{Partition: 1, Shard: ShardOfBits(3), CertReason: rctypes.Quorum,
		Requests: []*certification.BlockCertificationRequest{certificationRequest()}}
}

func proposal() *abdrc.ProposalMsg {
	return &abdrc.ProposalMsg{
		Block: &rctypes.BlockData{Version: 1, Author: "a", Round: 7, Epoch: 1, Timestamp: 1,
			Payload: &rctypes.Payload{Requests: []*rctypes.IRChangeReq{changeRequest()}}, Qc: qc()},
		LastRoundTc: tc(),
		Signature:   []byte{1},
	}
}

func vote() *abdrc.VoteMsg {
	return &abdrc.VoteMsg{
		VoteInfo:         &rctypes.RoundInfo{Version: 1, RoundNumber: 7, Epoch: 1, Timestamp: 1, ParentRoundNumber: 5, CurrentRootHash: make([]byte, 32)},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: []byte{1}},
		HighQc:           qc(),
		Author:           "a",
		Signature:        []byte{1},
	}
}

func timeout() *abdrc.TimeoutMsg {
	return &abdrc.TimeoutMsg{Timeout: &rctypes.Timeout{Epoch: 1, Round: 7, HighQc: qc()}, Author: "a", Signature: []byte{1}, LastTC: tc()}
}

func changeRequestMsg() *abdrc.IrChangeReqMsg {
	return &abdrc.IrChangeReqMsg{Author: "a", IrChangeReq: changeRequest(), Signature: []byte{1}}
}

func state() *abdrc.StateMsg {
	block := func(round uint64) *rctypes.BlockData {
		return &rctypes.BlockData{Version: 1, Author: "a", Round: round, Epoch: 1, Timestamp: 1,
			Payload: &rctypes.Payload{Requests: []*rctypes.IRChangeReq{changeRequest()}}, Qc: qc()}
	}
	return &abdrc.StateMsg{
		CommittedHead: &abdrc.CommittedBlock{Block: block(6), Qc: qc(), CommitQc: qc(), ShardInfo: []abdrc.ShardInfo{{
			Partition: 1, Shard: ShardOfBits(3), PrevEpochStat: []byte{1}, PrevEpochFees: []byte{1}, Fees: map[string]uint64{"n": 0},
			UC: &types.UnicityCertificate{Version: 1, ShardTreeCertificate: types.ShardTreeCertificate{Version: 1, Shard: ShardOfBits(3)}},
			IR: &types.InputRecord{Version: 1},
		}}},
		Pending: []*rctypes.BlockData{block(7)},
	}
}

func certificationResponse() *certification.CertificationResponse {
	return &certification.CertificationResponse{Partition: 1, Shard: ShardOfBits(3),
		UC: types.UnicityCertificate{Version: 1, InputRecord: &types.InputRecord{Version: 1},
			ShardTreeCertificate:   types.ShardTreeCertificate{Version: 1, Shard: ShardOfBits(3)},
			UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: 1},
			UnicitySeal:            &types.UnicitySeal{Version: 1}}}
}

// malformed is a fresh message from build, changed by change.
func malformed[T any](why string, build func() *T, change func(*T)) Malformed {
	m := build()
	change(m)
	return Malformed{Why: why, Msg: m}
}

// RootConsensus are the message types of the root consensus network that carry nested parts.
func RootConsensus() []Case {
	return []Case{
		{Name: "proposal", Complete: proposal(), Malformed: []Malformed{
			malformed("without the block", proposal, func(m *abdrc.ProposalMsg) { m.Block = nil }),
			malformed("without the payload", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload = nil }),
			malformed("without a payload entry", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload.Requests[0] = nil }),
			malformed("without a certification request of a payload entry", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload.Requests[0].Requests[0] = nil }),
			malformed("without the input record of a certification request", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload.Requests[0].Requests[0].InputRecord = nil }),
			malformed("with an oversized shard identifier in a payload entry", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload.Requests[0].Shard = oversizedShard() }),
			malformed("with an oversized shard identifier in a certification request", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload.Requests[0].Requests[0].ShardID = oversizedShard() }),
			malformed("with an oversized node identifier in a certification request", proposal, func(m *abdrc.ProposalMsg) { m.Block.Payload.Requests[0].Requests[0].NodeID = oversizedNodeID() }),
			malformed("without the vote info of the QC", proposal, func(m *abdrc.ProposalMsg) { m.Block.Qc.VoteInfo = nil }),
			malformed("without the commit info of the QC", proposal, func(m *abdrc.ProposalMsg) { m.Block.Qc.LedgerCommitInfo = nil }),
			malformed("without the timeout of the last round's TC", proposal, func(m *abdrc.ProposalMsg) { m.LastRoundTc.Timeout = nil }),
			malformed("without a vote of the last round's TC", proposal, func(m *abdrc.ProposalMsg) { m.LastRoundTc.Signatures["a"] = nil }),
			malformed("without the vote info of the high QC of the last round's TC", proposal, func(m *abdrc.ProposalMsg) { m.LastRoundTc.Timeout.HighQc.VoteInfo = nil }),
		}},
		{Name: "vote", Complete: vote(), Malformed: []Malformed{
			malformed("without the vote info", vote, func(m *abdrc.VoteMsg) { m.VoteInfo = nil }),
			malformed("without the commit info", vote, func(m *abdrc.VoteMsg) { m.LedgerCommitInfo = nil }),
			malformed("without the vote info of the high QC", vote, func(m *abdrc.VoteMsg) { m.HighQc.VoteInfo = nil }),
			malformed("without the commit info of the high QC", vote, func(m *abdrc.VoteMsg) { m.HighQc.LedgerCommitInfo = nil }),
		}},
		{Name: "timeout vote", Complete: timeout(), Malformed: []Malformed{
			malformed("without the timeout", timeout, func(m *abdrc.TimeoutMsg) { m.Timeout = nil }),
			malformed("without the vote info of the high QC", timeout, func(m *abdrc.TimeoutMsg) { m.Timeout.HighQc.VoteInfo = nil }),
			malformed("without the commit info of the high QC", timeout, func(m *abdrc.TimeoutMsg) { m.Timeout.HighQc.LedgerCommitInfo = nil }),
			malformed("without the timeout of the last TC", timeout, func(m *abdrc.TimeoutMsg) { m.LastTC.Timeout = nil }),
			malformed("without a vote of the last TC", timeout, func(m *abdrc.TimeoutMsg) { m.LastTC.Signatures["a"] = nil }),
			malformed("without the commit info of the high QC of the last TC", timeout, func(m *abdrc.TimeoutMsg) { m.LastTC.Timeout.HighQc.LedgerCommitInfo = nil }),
		}},
		{Name: "change request", Complete: changeRequestMsg(), Malformed: []Malformed{
			malformed("without the request", changeRequestMsg, func(m *abdrc.IrChangeReqMsg) { m.IrChangeReq = nil }),
			malformed("without a certification request", changeRequestMsg, func(m *abdrc.IrChangeReqMsg) { m.IrChangeReq.Requests[0] = nil }),
			malformed("without the input record of a certification request", changeRequestMsg, func(m *abdrc.IrChangeReqMsg) { m.IrChangeReq.Requests[0].InputRecord = nil }),
			malformed("with an oversized shard identifier", changeRequestMsg, func(m *abdrc.IrChangeReqMsg) { m.IrChangeReq.Shard = oversizedShard() }),
		}},
		{Name: "state", Complete: state(), Malformed: []Malformed{
			malformed("without the committed head", state, func(m *abdrc.StateMsg) { m.CommittedHead = nil }),
			malformed("without the block of the committed head", state, func(m *abdrc.StateMsg) { m.CommittedHead.Block = nil }),
			malformed("without a pending block", state, func(m *abdrc.StateMsg) { m.Pending[0] = nil }),
			malformed("without a payload entry of a pending block", state, func(m *abdrc.StateMsg) { m.Pending[0].Payload.Requests[0] = nil }),
			malformed("with an oversized shard identifier in a shard's state", state, func(m *abdrc.StateMsg) { m.CommittedHead.ShardInfo[0].Shard = oversizedShard() }),
			malformed("with an oversized shard identifier in a shard's certificate", state, func(m *abdrc.StateMsg) {
				m.CommittedHead.ShardInfo[0].UC.ShardTreeCertificate.Shard = oversizedShard()
			}),
			malformed("with an oversized shard identifier in a payload entry of the head", state, func(m *abdrc.StateMsg) {
				m.CommittedHead.Block.Payload.Requests[0].Shard = oversizedShard()
			}),
		}},
	}
}

// RootPartition are the message types a root receives from shard validators.
func RootPartition() []Case {
	hello := func() *handshake.Handshake {
		return &handshake.Handshake{PartitionID: 1, ShardID: ShardOfBits(3), NodeID: "n"}
	}
	return []Case{
		{Name: "certification request", Complete: certificationRequest(), Malformed: []Malformed{
			malformed("without the input record", certificationRequest, func(m *certification.BlockCertificationRequest) { m.InputRecord = nil }),
			malformed("with an oversized shard identifier", certificationRequest, func(m *certification.BlockCertificationRequest) { m.ShardID = oversizedShard() }),
			malformed("with an oversized node identifier", certificationRequest, func(m *certification.BlockCertificationRequest) { m.NodeID = oversizedNodeID() }),
		}},
		{Name: "handshake", Complete: hello(), Malformed: []Malformed{
			malformed("with an oversized shard identifier", hello, func(m *handshake.Handshake) { m.ShardID = oversizedShard() }),
			malformed("with an oversized node identifier", hello, func(m *handshake.Handshake) { m.NodeID = oversizedNodeID() }),
		}},
	}
}

// Shard is the message type a shard node receives from a root, in its first wire form.
func Shard() []Case {
	return []Case{
		{Name: "certification response", Complete: certificationResponse(), Malformed: []Malformed{
			malformed("with an oversized shard identifier", certificationResponse, func(m *certification.CertificationResponse) { m.Shard = oversizedShard() }),
			malformed("with an oversized shard identifier in the certificate", certificationResponse, func(m *certification.CertificationResponse) {
				m.UC.ShardTreeCertificate.Shard = oversizedShard()
			}),
		}},
	}
}

// OverTheWire is msg as a receiver decodes it: encoded and decoded into a new value of its type.
func OverTheWire(msg any) (any, error) {
	raw, err := types.Cbor.Marshal(msg)
	if err != nil {
		return nil, fmt.Errorf("encoding %T: %w", msg, err)
	}
	out := reflect.New(reflect.TypeOf(msg).Elem()).Interface()
	if err := types.Cbor.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("decoding %T: %w", msg, err)
	}
	return out, nil
}
