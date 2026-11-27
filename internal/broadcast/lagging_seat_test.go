package broadcast

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/sha3"
)

func TestBroadcast_EVM_RetriesLaggingSeatErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// First 2 attempts hit a lagging validator seat; 3rd lands on quorum seat.
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": 1,
				"error": map[string]any{"code": -32000, "message": "insufficient funds for gas * price + value"},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": 2,
				"error": map[string]any{"code": -32000, "message": "nonce too low"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 3,
			"result": "0xquorumtxhash",
		})
	}))
	t.Cleanup(srv.Close)

	c := &Client{
		Timeout:         time.Second,
		RPCURLOverrides: map[string]string{"HANZO_TESTNET": srv.URL},
	}
	res, err := c.Broadcast(context.Background(), "HANZO_TESTNET", "0xf86d808501020304")
	if err != nil {
		t.Fatalf("Broadcast failed: %v", err)
	}
	if res.TxHash != "0xquorumtxhash" {
		t.Errorf("TxHash = %q, want 0xquorumtxhash", res.TxHash)
	}
	if calls.Load() != 3 {
		t.Errorf("calls = %d, want 3", calls.Load())
	}
}

func TestBroadcast_EVM_AlreadyKnownIdempotentSuccess(t *testing.T) {
	rawHex := "0xf86d80850102030405060708"
	rawBytes, _ := hex.DecodeString(rawHex[2:])
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(rawBytes)
	wantHash := "0x" + hex.EncodeToString(h.Sum(nil))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1,
			"error": map[string]any{"code": -32000, "message": "already known"},
		})
	}))
	t.Cleanup(srv.Close)

	c := &Client{
		Timeout:         time.Second,
		RPCURLOverrides: map[string]string{"HANZO_TESTNET": srv.URL},
	}
	res, err := c.Broadcast(context.Background(), "HANZO_TESTNET", rawHex)
	if err != nil {
		t.Fatalf("Broadcast already-known failed: %v", err)
	}
	if res.TxHash != wantHash {
		t.Errorf("TxHash = %q, want keccak256 %q", res.TxHash, wantHash)
	}
}
