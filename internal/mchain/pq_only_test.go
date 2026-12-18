// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mchain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClient_CheckPQCapability_PassAndFailClosed(t *testing.T) {
	t.Run("supported", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/healthz" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":       "healthy",
				"pq_threshold": true,
				"strict_pq":    true,
				"pq_schemes":   []string{"corona", "pulsar", "magnetar"},
				"protocols":    []string{"cggmp21", "lss", "frost", "tfhe", "corona", "pulsar", "magnetar"},
			})
		}))
		defer srv.Close()

		c := &Client{APIURL: srv.URL, OrgID: "org-pq", RequirePQ: true}
		for _, proto := range []Protocol{ProtocolPulsarM65, ProtocolPulsar, ProtocolCorona, ProtocolMagnetar} {
			if err := c.CheckPQCapability(context.Background(), proto); err != nil {
				t.Errorf("CheckPQCapability(%s) failed: %v", proto, err)
			}
		}
	})

	t.Run("missing_pq_support_fails_closed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":       "healthy",
				"pq_threshold": false,
				"protocols":    []string{"cggmp21", "frost"},
			})
		}))
		defer srv.Close()

		c := &Client{APIURL: srv.URL, OrgID: "org-pq", RequirePQ: true}
		err := c.CheckPQCapability(context.Background(), ProtocolPulsarM65)
		if !errors.Is(err, ErrMPCPQUnsupported) {
			t.Fatalf("CheckPQCapability = %v, want ErrMPCPQUnsupported", err)
		}
	})
}

func TestClient_PQOnly_KeygenAndSign(t *testing.T) {
	var lastKeygenBody map[string]string
	var lastSignBody map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keygen":
			_ = json.NewDecoder(r.Body).Decode(&lastKeygenBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"wallet_id":      lastKeygenBody["wallet_id"],
				"result_type":    "success",
				"protocol":       "pulsar",
				"pq_threshold":   true,
				"pulsar_pub_key": "50554c47deadbeef",
				"pq_address":     "0x1111111111111111111111111111111111111111",
				"evm_address":    "0x1111111111111111111111111111111111111111",
			})
		case "/sign":
			_ = json.NewDecoder(r.Body).Decode(&lastSignBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id": "sign-pq-001",
				"signature":  "50554c53cafebabe",
				"status":     "signed",
				"protocol":   "pulsar",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &Client{
		APIURL:     srv.URL,
		OrgID:      "org-lux",
		RequirePQ:  true,
		PQProtocol: ProtocolPulsarM65,
	}

	// Native Lux / Hanzo / Zoo keygen calls mpcd with PQ curve & protocol.
	w, err := c.KeygenForDeposit(context.Background(), "HANZO_MAINNET")
	if err != nil {
		t.Fatalf("KeygenForDeposit(HANZO_MAINNET) under pq-only failed: %v", err)
	}
	if lastKeygenBody["curve"] != "pulsar" || lastKeygenBody["protocol"] != "pulsar-m-65" {
		t.Fatalf("keygen body = %+v, want curve=pulsar protocol=pulsar-m-65", lastKeygenBody)
	}
	if w.PQPubKeyHex != "50554c47deadbeef" || w.PQProtocol != "pulsar" {
		t.Fatalf("wallet PQ fields = (%q, %q), want (50554c47deadbeef, pulsar)", w.PQPubKeyHex, w.PQProtocol)
	}

	// External classical chain keygen MUST fail closed under pq-only.
	if _, err := c.KeygenForDeposit(context.Background(), "ETHEREUM_MAINNET"); !errors.Is(err, ErrClassicalFallbackForbidden) {
		t.Fatalf("KeygenForDeposit(ETHEREUM_MAINNET) under pq-only = %v, want ErrClassicalFallbackForbidden", err)
	}

	// PQ signing succeeds with explicit PQ protocol.
	res, err := c.SignForWalletOnProtocol(context.Background(), w.Name, "0xdeadbeef", CurvePulsar, ProtocolPulsarM65)
	if err != nil {
		t.Fatalf("SignForWalletOnProtocol(pulsar-m-65) failed: %v", err)
	}
	if lastSignBody["protocol"] != "pulsar-m-65" || lastSignBody["curve"] != "pulsar" || lastSignBody["network"] != "pulsar" {
		t.Fatalf("sign body = %+v, want protocol=pulsar-m-65 curve=pulsar network=pulsar", lastSignBody)
	}
	if res.Signature != "50554c53cafebabe" {
		t.Fatalf("signature = %q, want 50554c53cafebabe", res.Signature)
	}

	// Classical signing fallback MUST fail closed under pq-only.
	if _, err := c.SignForWallet(context.Background(), w.Name, "0xdeadbeef"); !errors.Is(err, ErrClassicalFallbackForbidden) {
		t.Fatalf("SignForWallet under pq-only = %v, want ErrClassicalFallbackForbidden", err)
	}
	if _, err := c.SignForWalletOnProtocol(context.Background(), w.Name, "0xdeadbeef", CurveSecp256k1, ProtocolCGGMP21); !errors.Is(err, ErrClassicalFallbackForbidden) {
		t.Fatalf("SignForWalletOnProtocol(cggmp21) under pq-only = %v, want ErrClassicalFallbackForbidden", err)
	}
}

func TestClient_PQOnly_RejectsClassicalKeygenResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Older mpcd that ignored curve=pulsar and returned only classical ECDSA.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"wallet_id":     "w-legacy",
			"result_type":   "success",
			"ecdsa_pub_key": "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"evm_address":   "0x2222222222222222222222222222222222222222",
		})
	}))
	defer srv.Close()

	c := &Client{APIURL: srv.URL, OrgID: "org-lux", RequirePQ: true, PQProtocol: ProtocolCorona}
	_, err := c.KeygenForDeposit(context.Background(), "LUX_MAINNET")
	if !errors.Is(err, ErrMPCPQUnsupported) {
		t.Fatalf("legacy classical response under pq-only = %v, want ErrMPCPQUnsupported", err)
	}
}

func TestClient_PQHybrid_RoutesNativePQAndExternalClassical(t *testing.T) {
	var seenCurves []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenCurves = append(seenCurves, body["curve"])
		if body["curve"] == "corona" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"wallet_id":      body["wallet_id"],
				"result_type":    "success",
				"protocol":       "corona",
				"corona_pub_key": "434f5247abcd",
				"pq_address":     "0x3333333333333333333333333333333333333333",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"wallet_id":     body["wallet_id"],
			"result_type":   "success",
			"ecdsa_pub_key": "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"evm_address":   "0x4444444444444444444444444444444444444444",
		})
	}))
	defer srv.Close()

	c := &Client{APIURL: srv.URL, OrgID: "org-lux", PQHybrid: true, PQProtocol: ProtocolCorona}
	if _, err := c.KeygenForDeposit(context.Background(), "ZOO_MAINNET"); err != nil {
		t.Fatalf("pq-hybrid ZOO_MAINNET keygen failed: %v", err)
	}
	if _, err := c.KeygenForDeposit(context.Background(), "ETHEREUM_MAINNET"); err != nil {
		t.Fatalf("pq-hybrid ETHEREUM_MAINNET keygen failed: %v", err)
	}
	if len(seenCurves) != 2 || seenCurves[0] != "corona" || seenCurves[1] != "secp256k1" {
		t.Fatalf("seenCurves = %v, want [corona secp256k1]", seenCurves)
	}
}
