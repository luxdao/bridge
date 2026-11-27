package txassembler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRPCProvider_PendingNonce_ReturnsMaxAcrossSamples(t *testing.T) {
	nonces := []string{"0x5", "0x2", "0x9", "0x9"} // seat 2 lags at 2; quorum seats report 9
	var idx atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(idx.Add(1) - 1)
		if i >= len(nonces) {
			i = len(nonces) - 1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": 1, "result": nonces[i],
		})
	}))
	t.Cleanup(srv.Close)

	p := NewRPCProvider(map[string]string{"HANZO_TESTNET": srv.URL}, time.Second)
	got, err := p.PendingNonce(context.Background(), "HANZO_TESTNET", "0x4444444444444444444444444444444444444444")
	if err != nil {
		t.Fatalf("PendingNonce: %v", err)
	}
	if got != 9 {
		t.Errorf("PendingNonce = %d, want max 9", got)
	}
	if idx.Load() != 4 {
		t.Errorf("HANZO_TESTNET sample count = %d, want 4", idx.Load())
	}
}
