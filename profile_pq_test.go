// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package bridge

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestBridgePQOnlyProfile_FieldsAndGates(t *testing.T) {
	p := BridgePQOnlyProfile
	if p.ProfileID != uint32(BridgeProfileIDPQOnly) {
		t.Fatalf("ProfileID = 0x%x, want 0x%x", p.ProfileID, uint32(BridgeProfileIDPQOnly))
	}
	if !p.IsPostQuantumEndToEnd() {
		t.Fatalf("pq-only IsPostQuantumEndToEnd() = false, want true")
	}
	if p.ClassicalECAllowed() {
		t.Fatalf("pq-only ClassicalECAllowed() = true, want false")
	}
	if p.BridgeAdminScheme != AuthMLDSA65 {
		t.Fatalf("BridgeAdminScheme = %q, want %q", p.BridgeAdminScheme, AuthMLDSA65)
	}
	if err := p.RefuseClassicalAdmin(); !errors.Is(err, ErrBridgeProfileForbidden) {
		t.Fatalf("RefuseClassicalAdmin() = %v, want ErrBridgeProfileForbidden", err)
	}

	// Native Lux <-> Hanzo <-> Zoo crossings are allowed under pq-only.
	for _, pair := range [][2]string{
		{"LUX_MAINNET", "HANZO_MAINNET"},
		{"HANZO_MAINNET", "ZOO_MAINNET"},
		{"ZOO_TESTNET", "LUX_TESTNET"},
	} {
		if err := p.ValidateRoute(pair[0], pair[1]); err != nil {
			t.Errorf("ValidateRoute(%q, %q) failed under pq-only: %v", pair[0], pair[1], err)
		}
	}

	// External classical chains MUST be refused fail-closed under pq-only.
	for _, pair := range [][2]string{
		{"ETHEREUM_MAINNET", "LUX_MAINNET"},
		{"LUX_MAINNET", "BASE_MAINNET"},
		{"HANZO_MAINNET", "BSC_MAINNET"},
		{"POLYGON_MAINNET", "ZOO_MAINNET"},
		{"BITCOIN_MAINNET", "LUX_MAINNET"},
		{"SOLANA_MAINNET", "HANZO_MAINNET"},
	} {
		if err := p.ValidateRoute(pair[0], pair[1]); !errors.Is(err, ErrBridgeProfileForbidden) {
			t.Errorf("ValidateRoute(%q, %q) = %v, want ErrBridgeProfileForbidden", pair[0], pair[1], err)
		}
	}

	raw, err := json.Marshal(p.Metadata())
	if err != nil {
		t.Fatalf("Marshal Metadata: %v", err)
	}
	got := string(raw)
	for _, want := range []string{
		`"name":"BRIDGE_PQ_ONLY"`,
		`"post_quantum_end_to_end":true`,
		`"classical_ec_allowed":false`,
		`"source_finality_scheme":"PULSAR_M_65"`,
		`"bridge_admin_scheme":"ml-dsa-65"`,
	} {
		if !contains(got, want) {
			t.Errorf("pq-only Metadata JSON missing %q\nfull: %s", want, got)
		}
	}
}

func TestBridgePQHybridProfile_IsolatesExternalClassicalEdges(t *testing.T) {
	p := BridgePQHybridProfile
	if p.IsPostQuantumEndToEnd() {
		t.Fatalf("pq-hybrid IsPostQuantumEndToEnd() = true, want false (external classical edges)")
	}
	if !p.ClassicalECAllowed() {
		t.Fatalf("pq-hybrid ClassicalECAllowed() = false, want true")
	}
	if err := p.ValidateRoute("ETHEREUM_MAINNET", "LUX_MAINNET"); err != nil {
		t.Errorf("pq-hybrid refused external classical edge: %v", err)
	}
	if err := p.ValidateRoute("LUX_MAINNET", "HANZO_MAINNET"); err != nil {
		t.Errorf("pq-hybrid refused native PQ crossing: %v", err)
	}
	if err := p.RefuseBLSAggregate(); !errors.Is(err, ErrBridgeProfileForbidden) {
		t.Errorf("pq-hybrid should still forbid BLS aggregate, got %v", err)
	}
}

func TestIsNativePQNetwork(t *testing.T) {
	for _, net := range []string{"LUX_MAINNET", "LUX_TESTNET", "HANZO_MAINNET", "HANZO_TESTNET", "ZOO_MAINNET", "ZOO_DEVNET", "CORONA", "PULSAR", "MAGNETAR"} {
		if !IsNativePQNetwork(net) {
			t.Errorf("IsNativePQNetwork(%q) = false, want true", net)
		}
	}
	for _, net := range []string{"ETHEREUM_MAINNET", "BASE_MAINNET", "BSC_MAINNET", "POLYGON_MAINNET", "BITCOIN_MAINNET", "SOLANA_MAINNET", ""} {
		if IsNativePQNetwork(net) {
			t.Errorf("IsNativePQNetwork(%q) = true, want false", net)
		}
	}
}
