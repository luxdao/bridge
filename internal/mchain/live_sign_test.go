package mchain

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAddressTypeFor_HanzoNetworks(t *testing.T) {
	for _, net := range []string{"HANZO_MAINNET", "HANZO_TESTNET", "HANZO_DEVNET"} {
		got, known := AddressTypeFor(net)
		if !known {
			t.Fatalf("AddressTypeFor(%q) reported unknown", net)
		}
		if got != AddressTypeETH {
			t.Errorf("AddressTypeFor(%q) = %q, want %q", net, got, AddressTypeETH)
		}
	}
}

func TestSignForWallet_LiveMPCDWireAndSignedStatus(t *testing.T) {
	sigHex := strings.Repeat("11", 32) + strings.Repeat("22", 32) + "01"
	var bodies []map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sign" || r.Method != http.MethodPost {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var parsed map[string]string
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Errorf("unmarshal sign body: %v", err)
		}
		bodies = append(bodies, parsed)

		w.Header().Set("Content-Type", "application/json")
		// Live 3-node mpcd returns status="signed" with result_type omitted.
		_ = json.NewEncoder(w).Encode(map[string]string{
			"session_id": "mpcd-sess-001",
			"signature":  sigHex,
			"status":     "signed",
		})
	}))
	t.Cleanup(srv.Close)

	c := NewAuthed(srv.URL, "secret-token", "bridge", 2*time.Second)
	msg := "0xdeadbeef00000000000000000000000000000000000000000000000000000001"
	walletID := "bridge-hanzo_testnet-1718000000"

	res1, err := c.SignForWallet(context.Background(), walletID, msg)
	if err != nil {
		t.Fatalf("SignForWallet 1: %v", err)
	}
	res2, err := c.SignForWallet(context.Background(), walletID, msg)
	if err != nil {
		t.Fatalf("SignForWallet 2: %v", err)
	}

	if res1.Signature != sigHex || res1.SessionID != "mpcd-sess-001" {
		t.Fatalf("unexpected SignResult: %+v", res1)
	}
	if res2.Signature != sigHex {
		t.Fatalf("unexpected SignResult 2: %+v", res2)
	}
	if len(bodies) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(bodies))
	}

	got := bodies[0]
	if got["org_id"] != "bridge" {
		t.Errorf("org_id = %q, want bridge", got["org_id"])
	}
	if got["wallet_id"] != walletID {
		t.Errorf("wallet_id = %q, want %q", got["wallet_id"], walletID)
	}
	if got["network"] != "ethereum" {
		t.Errorf("network = %q, want ethereum", got["network"])
	}
	wantPayloadHash := strings.TrimPrefix(msg, "0x")
	if got["payload_hash"] != wantPayloadHash {
		t.Errorf("payload_hash = %q, want %q", got["payload_hash"], wantPayloadHash)
	}
	if got["message"] != msg {
		t.Errorf("message = %q, want %q (kept for mock compatibility)", got["message"], msg)
	}

	sum := sha256.Sum256([]byte("bridge|" + walletID + "|" + msg))
	wantIdem := hex.EncodeToString(sum[:16])
	if got["idempotency_key"] != wantIdem {
		t.Errorf("idempotency_key = %q, want %q", got["idempotency_key"], wantIdem)
	}
	if bodies[1]["idempotency_key"] != wantIdem {
		t.Errorf("retry idempotency_key = %q, want deterministic %q", bodies[1]["idempotency_key"], wantIdem)
	}
}

func TestSignForWallet_NetworkByFamily(t *testing.T) {
	cases := []struct {
		walletID string
		curve    Curve
		wantNet  string
	}{
		{"bridge-hanzo_testnet-100", CurveSecp256k1, "ethereum"},
		{"bridge-lux_testnet-100", CurveSecp256k1, "ethereum"},
		{"bridge-bitcoin_testnet-100", CurveSecp256k1, "bitcoin"},
		{"bridge-solana_devnet-100", CurveEd25519, "solana"},
		{"bridge-ton_testnet-100", CurveEd25519, "ton"},
		{"bridge-xrp_testnet-100", CurveSecp256k1, "xrp"},
	}

	for _, tc := range cases {
		t.Run(tc.walletID, func(t *testing.T) {
			var gotNet string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var parsed map[string]string
				_ = json.Unmarshal(raw, &parsed)
				gotNet = parsed["network"]
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"session_id": "s1",
					"signature":  "0xabcd",
					"status":     "signed",
				})
			}))
			t.Cleanup(srv.Close)

			c := NewAuthed(srv.URL, "tok", "bridge", time.Second)
			if _, err := c.SignForWalletOnCurve(context.Background(), tc.walletID, "0x0102", tc.curve); err != nil {
				t.Fatalf("SignForWalletOnCurve: %v", err)
			}
			if gotNet != tc.wantNet {
				t.Errorf("network = %q, want %q", gotNet, tc.wantNet)
			}
		})
	}
}

func TestSignForWallet_StatusRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"session_id": "s-err",
			"status":     "failed",
			"error":      "threshold timeout",
		})
	}))
	t.Cleanup(srv.Close)

	c := NewAuthed(srv.URL, "tok", "bridge", time.Second)
	_, err := c.SignForWallet(context.Background(), "bridge-lux_testnet-1", "0x01")
	if err == nil || !strings.Contains(err.Error(), "threshold timeout") {
		t.Fatalf("expected threshold timeout error, got %v", err)
	}
}
