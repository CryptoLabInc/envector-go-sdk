package envector

import (
	"context"
	"fmt"

	es2pb "github.com/CryptoLabInc/envector-go-sdk/internal/transport/pb/es2"
	es2epb "github.com/CryptoLabInc/envector-go-sdk/internal/transport/pb/es2e"
)

const insertChunkSize = 1 * 1024 * 1024

// Marker when request_id collides with previously committed operation
const alreadyExistsPrefix = "ALREADY_EXISTS:"

// InsertRequest carries plaintext vectors and one parallel metadata string
// per vector. Metadata is stored verbatim — the SDK never interprets it
// (callers commonly pass a JSON envelope; opaque blobs work equally well).
type InsertRequest struct {
	Vectors   [][]float32
	Metadata  []string
	RequestID string // server side idempotency key
}

// InsertResult reports the server-assigned item IDs in insertion order.
type InsertResult struct {
	ItemIDs []int64
}

// Insert FHE-encrypts the request vectors through the bound Keys and
// streams the ciphertexts through BatchInsertData. Frames are split at
// ~1 MiB of payload. Returns ErrKeysRequired when the Index was opened
// without WithIndexKeys.
//
// Idempotency: every call carrires a RequestID and retrying with the same RequestID
// makes server reject with ErrAlreadyExists
func (i *Index) Insert(ctx context.Context, req InsertRequest) (*InsertResult, error) {
	if i.client.conn == nil {
		return nil, ErrClientClosed
	}
	if i.keys == nil {
		return nil, ErrKeysRequired
	}
	if len(req.Vectors) == 0 {
		return &InsertResult{}, nil
	}
	if len(req.RequestID) > MaxRequestIDLength {
		return nil, ErrRequestIDTooLong
	}
	if d := i.keys.Dim(); d > 0 {
		for j, v := range req.Vectors {
			if len(v) != d {
				return nil, fmt.Errorf("envector: insert vector %d has dim %d, keys expect %d", j, len(v), d)
			}
		}
	}

	requestID := req.RequestID
	if requestID == "" {
		requestID = newRequestID()
	}

	ciphers, innerCounts, err := i.keys.Encrypt(req.Vectors)
	if err != nil {
		return nil, fmt.Errorf("envector: batch_insert_data encrypt: %w", err)
	}

	stream, err := i.client.stub.BatchInsertData(i.client.authCtx(ctx))
	if err != nil {
		return nil, fmt.Errorf("envector: batch_insert_data: %w", err)
	}

	packed := make([]*es2pb.PackedVectors, 0, len(ciphers))
	cur := 0
	mdCursor := 0
	for idx, blob := range ciphers {
		count := innerCounts[idx]
		if cur > 0 && cur+len(blob) > insertChunkSize {
			if err := sendInsertFrame(stream, i.name, requestID, packed); err != nil {
				return nil, err
			}
			packed = packed[:0]
			cur = 0
		}
		// NumVector carries libevi's inner item count (how many logical
		// vectors are packed into this ciphertext) so the server can allocate
		// item IDs per logical vector. Metadata is sliced to the same count,
		// padded with "" when the caller's flat metadata array runs out —
		// matches pyenvector _prepare_metadata_for_chunk semantics.
		pv := &es2pb.PackedVectors{
			Vector: &es2pb.DataType{
				CipherVector: &es2pb.PackedCiphertexts{
					Id:   fmt.Sprintf("item-%d", idx),
					Data: blob,
				},
			},
			NumVector: uint64(count),
		}
		md := make([]string, count)
		for j := 0; j < count; j++ {
			if mdCursor < len(req.Metadata) {
				md[j] = req.Metadata[mdCursor]
				mdCursor++
			}
		}
		pv.Metadata = md
		packed = append(packed, pv)
		cur += len(blob)
	}
	if len(packed) > 0 {
		if err := sendInsertFrame(stream, i.name, requestID, packed); err != nil {
			return nil, err
		}
	}

	resp, err := stream.CloseAndRecv()
	if err != nil {
		return nil, fmt.Errorf("envector: batch_insert_data recv: %w", err)
	}
	if err := checkHeader("batch_insert_data", resp.GetHeader()); err != nil {
		return nil, err
	}
	return &InsertResult{ItemIDs: resp.GetItemIds()}, nil
}

func sendInsertFrame(stream es2epb.ES2EService_BatchInsertDataClient, indexName, requestID string, packed []*es2pb.PackedVectors) error {
	msg := &es2epb.BatchInsertDataRequest{
		Header:        &es2pb.RequestHeader{Type: es2pb.MessageType_BatchInsertData, Id: requestID},
		IndexName:     indexName,
		PackedVectors: packed,
	}
	if err := stream.Send(msg); err != nil {
		return fmt.Errorf("envector: batch_insert_data send: %w", err)
	}
	return nil
}
