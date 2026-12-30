package certification

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func shardOfBits(t *testing.T, bits int) types.ShardID {
	t.Helper()
	// a bit string is its bits, a one and zero padding to the byte: this one has bits zeros
	raw := append(make([]byte, bits/8), byte(0x80)>>(bits%8))
	var id types.ShardID
	enc, err := types.Cbor.Marshal(raw)
	require.NoError(t, err)
	require.NoError(t, types.Cbor.Unmarshal(enc, &id))
	require.EqualValues(t, bits, id.Length())
	return id
}

// Identifiers as long as any real one pass; longer ones are refused, in a request, a response and the certificate inside it.
func TestStructureBoundsIdentifiers(t *testing.T) {
	longest, tooLong := shardOfBits(t, MaxShardIDBits), shardOfBits(t, MaxShardIDBits+1)
	require.NoError(t, CheckShardID(types.ShardID{}))
	require.NoError(t, CheckShardID(longest))
	require.ErrorIs(t, CheckShardID(tooLong), ErrStructure)
	require.NoError(t, CheckNodeID(strings.Repeat("n", MaxNodeIDLength)))
	require.ErrorIs(t, CheckNodeID(strings.Repeat("n", MaxNodeIDLength+1)), ErrStructure)

	request := func() *BlockCertificationRequest {
		return &BlockCertificationRequest{PartitionID: 1, ShardID: longest, NodeID: "node", InputRecord: &types.InputRecord{Version: 1}}
	}
	require.NoError(t, request().CheckStructure())
	var none *BlockCertificationRequest
	require.ErrorIs(t, none.CheckStructure(), ErrStructure)
	r := request()
	r.InputRecord = nil
	require.ErrorIs(t, r.CheckStructure(), ErrStructure)
	r = request()
	r.ShardID = tooLong
	require.ErrorIs(t, r.CheckStructure(), ErrStructure)
	r = request()
	r.NodeID = strings.Repeat("n", MaxNodeIDLength+1)
	require.ErrorIs(t, r.CheckStructure(), ErrStructure)

	response := func() *CertificationResponse {
		return &CertificationResponse{Partition: 1, Shard: longest, UC: types.UnicityCertificate{Version: 1, ShardTreeCertificate: types.ShardTreeCertificate{Shard: longest}}}
	}
	require.NoError(t, response().CheckStructure())
	require.NoError(t, (&CertificationResponse{}).CheckStructure(), "the parts of the certificate are judged by its validity check")
	var noResponse *CertificationResponse
	require.ErrorIs(t, noResponse.CheckStructure(), ErrStructure)
	cr := response()
	cr.Shard = tooLong
	require.ErrorIs(t, cr.CheckStructure(), ErrStructure)
	cr = response()
	cr.UC.ShardTreeCertificate.Shard = tooLong
	require.ErrorIs(t, cr.CheckStructure(), ErrStructure)
	require.ErrorIs(t, (&CertificationResponseV2{Response: *cr}).CheckStructure(), ErrStructure)
	require.NoError(t, (&CertificationResponseV2{Response: *response()}).CheckStructure())
	var v2 *CertificationResponseV2
	require.ErrorIs(t, v2.CheckStructure(), ErrStructure)
}
