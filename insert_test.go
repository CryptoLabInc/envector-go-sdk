package envector

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestIndex_Insert_RequiresKeys(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}

	idx, _ := c.Index(context.Background(), WithIndexName("demo"))
	_, err := idx.Insert(context.Background(), InsertRequest{Vectors: [][]float32{{1, 2}}})
	if !errors.Is(err, ErrKeysRequired) {
		t.Errorf("got %v, want ErrKeysRequired", err)
	}
}

func TestIndex_Insert_EmptyVectorsShortCircuit(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)
	res, err := idx.Insert(context.Background(), InsertRequest{})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if len(res.ItemIDs) != 0 {
		t.Errorf("ItemIDs = %v", res.ItemIDs)
	}
	if len(fake.batchInsertPackets) != 0 {
		t.Error("no RPC should have been sent")
	}
}

func TestIndex_Insert_StreamsPackedVectorsAndPassesMetadata(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	fake.itemIDs = []int64{101, 102}
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)
	vec1 := make([]float32, 128)
	vec2 := make([]float32, 128)
	for i := range vec1 {
		vec1[i] = float32(i)
		vec2[i] = float32(2 * i)
	}
	req := InsertRequest{
		Vectors:  [][]float32{vec1, vec2},
		Metadata: []string{`{"a":"x"}`, `{"a":"y"}`},
	}
	res, err := idx.Insert(context.Background(), req)
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if !reflect.DeepEqual(res.ItemIDs, []int64{101, 102}) {
		t.Errorf("ItemIDs = %v", res.ItemIDs)
	}
	if fake.batchInsertIndex != "demo" {
		t.Errorf("IndexName = %q", fake.batchInsertIndex)
	}

	// Flatten metadata across all packed ciphers — when libevi slot-packs
	// multiple input vectors into one ciphertext, SDK emits one metadata
	// entry per logical vector (count = innerItemCount, padded with ""
	// beyond the caller's flat array). Comparing the flattened head to the
	// caller's input preserves order regardless of packing decisions.
	var allPacked []string
	for _, frame := range fake.batchInsertPackets {
		for _, pv := range frame {
			if pv.GetVector().GetCipherVector() == nil {
				t.Error("PackedVectors missing cipher_vector")
			}
			allPacked = append(allPacked, pv.GetMetadata()...)
		}
	}
	want := []string{`{"a":"x"}`, `{"a":"y"}`}
	if len(allPacked) < len(want) {
		t.Fatalf("flattened metadata len %d < want %d", len(allPacked), len(want))
	}
	if !reflect.DeepEqual(allPacked[:len(want)], want) {
		t.Errorf("metadata order = %v, want leading %v", allPacked, want)
	}
}

func TestIndex_Insert_PopulatesRequestHeaderID(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	fake.itemIDs = []int64{1}
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)
	if _, err := idx.Insert(context.Background(), InsertRequest{Vectors: [][]float32{make([]float32, 128)}}); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	if len(fake.batchInsertHeaders) == 0 {
		t.Fatal("expected at least one frame with a populated header")
	}
	for i, h := range fake.batchInsertHeaders {
		if h.GetId() == "" {
			t.Errorf("frame %d: RequestHeader.Id is empty — server-side dedup will not engage", i)
		}
		if len(h.GetId()) > MaxRequestIDLength {
			t.Errorf("frame %d: RequestHeader.Id %q exceeds MaxRequestIDLength=%d", i, h.GetId(), MaxRequestIDLength)
		}
	}

	first := fake.batchInsertHeaders[0].GetId()
	for i, h := range fake.batchInsertHeaders[1:] {
		if h.GetId() != first {
			t.Errorf("frame %d Id=%q, want %q (all frames must share the same request id)", i+1, h.GetId(), first)
		}
	}
}

func TestIndex_Insert_PropagatesCallerSuppliedRequestID(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	fake.itemIDs = []int64{1}
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)
	const supplied = "caller-supplied-id-0808"
	_, err := idx.Insert(context.Background(), InsertRequest{
		Vectors:   [][]float32{make([]float32, 128)},
		RequestID: supplied,
	})
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}

	if len(fake.batchInsertHeaders) == 0 || fake.batchInsertHeaders[0].GetId() != supplied {
		t.Errorf("RequestHeader.Id = %q, want %q", fake.batchInsertHeaders[0].GetId(), supplied)
	}
}

func TestIndex_Insert_RejectsOverlongRequestID(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)

	_, err := idx.Insert(context.Background(), InsertRequest{
		Vectors:   [][]float32{make([]float32, 128)},
		RequestID: strings.Repeat("x", MaxRequestIDLength+1),
	})
	if !errors.Is(err, ErrRequestIDTooLong) {
		t.Errorf("got %v, want ErrRequestIDTooLong", err)
	}
	if len(fake.batchInsertPackets) != 0 {
		t.Error("no RPC should have been sent for an invalid RequestID")
	}
}

func TestIndex_Insert_AlreadyExistsMapsToTypedError(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	fake.batchInsertRespErr = "ALREADY_EXISTS: request_id already exists"
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)

	_, err := idx.Insert(context.Background(), InsertRequest{
		Vectors:   [][]float32{make([]float32, 128)},
		RequestID: "retry-id-001",
	})
	if !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("got %v, want ErrAlreadyExists", err)
	}
}

func TestIndex_Insert_GenericFailDoesNotMatchAlreadyExists(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	fake.batchInsertRespErr = "internal error: disk full"
	keys := openTestKeys(t)

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)

	_, err := idx.Insert(context.Background(), InsertRequest{Vectors: [][]float32{make([]float32, 128)}})
	if err == nil {
		t.Fatal("expected error")
	}
	if errors.Is(err, ErrAlreadyExists) {
		t.Errorf("non-ALREADY_EXISTS failure should not match ErrAlreadyExists: %v", err)
	}
}

func TestIndex_Insert_ChunksAboveThreshold(t *testing.T) {
	c, fake := newFakeClient(t)
	fake.indexList = []string{"demo"}
	keys := openTestKeys(t)
	// Real libevi ciphertexts at preset IP / dim 128 are several hundred KB
	// each; 16 vectors comfortably crosses the 1 MiB frame cutoff and the
	// stream must split into >=2 BatchInsertData frames.
	n := 16
	dim := 128
	vecs := make([][]float32, n)
	for i := range vecs {
		vecs[i] = make([]float32, dim)
		for j := range vecs[i] {
			vecs[i][j] = float32(i*dim+j) / float32(n*dim)
		}
	}

	idx, _ := c.Index(context.Background(),
		WithIndexName("demo"),
		WithIndexKeys(keys),
	)
	if _, err := idx.Insert(context.Background(), InsertRequest{Vectors: vecs}); err != nil {
		t.Fatalf("Insert: %v", err)
	}

	if len(fake.batchInsertPackets) < 2 {
		t.Errorf("expected >=2 stream frames to cross 1 MiB, got %d", len(fake.batchInsertPackets))
	}
}
