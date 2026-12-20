// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mchain

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"lux.network/bridge/internal/pqbtc"
)

// enforced is a chain that validates P2MR and PQ signature leaves.
var enforced = pqbtc.Rules{P2MR: true, PQLeaf: true}

func TestDerivePQBTCAddress_PulsarAndMagnetar(t *testing.T) {
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	p65, err := pqbtc.PulsarSignerFromSeed(pqbtc.SchemePulsarMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	p87, err := pqbtc.PulsarSignerFromSeed(pqbtc.SchemePulsarMLDSA87, seed)
	if err != nil {
		t.Fatal(err)
	}
	mSeed := make([]byte, 96)
	for i := range mSeed {
		mSeed[i] = byte(i + 5)
	}
	m192s, err := pqbtc.MagnetarSignerFromSeed(pqbtc.SchemeMagnetarSLHDSA192s, mSeed)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		proto      Protocol
		pkHex      string
		network    string
		wantPrefix string
	}{
		{"mainnet_pulsar65", ProtocolPulsarM65, hex.EncodeToString(p65.PublicKey()), "BITCOIN_MAINNET", "bc1z"},
		{"testnet_pulsar65", ProtocolPulsarM65, "0x" + hex.EncodeToString(p65.PublicKey()), "BITCOIN_TESTNET", "tb1z"},
		{"regtest_pulsar87", ProtocolPulsarM87, hex.EncodeToString(p87.PublicKey()), "BITCOIN_REGTEST", "bcrt1z"},
		{"mainnet_magnetar", ProtocolMagnetar, hex.EncodeToString(m192s.PublicKey()), "PQBTC_MAINNET", "bc1z"},
		{"testnet_magnetar", ProtocolMagnetar, hex.EncodeToString(m192s.PublicKey()), "PQBTC_TESTNET", "tb1z"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := DerivePQBTCAddressFromProtocol(enforced, tc.proto, tc.pkHex, tc.network)
			if err != nil {
				t.Fatalf("DerivePQBTCAddressFromProtocol: %v", err)
			}
			if !strings.HasPrefix(addr, tc.wantPrefix) {
				t.Fatalf("got %q, want prefix %q", addr, tc.wantPrefix)
			}
			if _, err := pqbtc.DecodeAddress(addr); err != nil {
				t.Fatalf("derived address failed strict BIP-360 decode: %v", err)
			}
			// No custody address is issued for a chain that would let
			// anyone spend it.
			for _, rules := range []pqbtc.Rules{{}, {P2MR: true}} {
				if _, err := DerivePQBTCAddressFromProtocol(rules, tc.proto, tc.pkHex, tc.network); !errors.Is(err, pqbtc.ErrNotEnforced) {
					t.Fatalf("rules %+v: got %v, want ErrNotEnforced", rules, err)
				}
			}
		})
	}
}

func TestDerivePQBTCAddressFromProtocol_RejectsClassicalProtocols(t *testing.T) {
	for _, proto := range []Protocol{ProtocolDefault, ProtocolCGGMP21, ProtocolFROST, ProtocolBLS, ProtocolDoerner} {
		if _, err := DerivePQBTCAddressFromProtocol(enforced, proto, "deadbeef", "BITCOIN_MAINNET"); !errors.Is(err, pqbtc.ErrForbiddenScheme) {
			t.Errorf("classical protocol %q should fail with ErrForbiddenScheme, got %v", proto, err)
		}
	}
}

func TestDerivePQBTCRecoveryAddress_DualLeaf(t *testing.T) {
	var seed [32]byte
	seed[0] = 0x42
	p65, err := pqbtc.PulsarSignerFromSeed(pqbtc.SchemePulsarMLDSA65, seed)
	if err != nil {
		t.Fatal(err)
	}
	mSeed := make([]byte, 96)
	mSeed[0] = 0x24
	m192s, err := pqbtc.MagnetarSignerFromSeed(pqbtc.SchemeMagnetarSLHDSA192s, mSeed)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := DerivePQBTCRecoveryAddress(
		pqbtc.Rules{P2MR: true},
		pqbtc.SchemePulsarMLDSA65, hex.EncodeToString(p65.PublicKey()),
		pqbtc.SchemeMagnetarSLHDSA192s, hex.EncodeToString(m192s.PublicKey()),
		"BITCOIN_MAINNET",
	); !errors.Is(err, pqbtc.ErrNotEnforced) {
		t.Fatalf("recovery address without PQ leaf enforcement: got %v, want ErrNotEnforced", err)
	}
	addr, tree, err := DerivePQBTCRecoveryAddress(
		enforced,
		pqbtc.SchemePulsarMLDSA65, hex.EncodeToString(p65.PublicKey()),
		pqbtc.SchemeMagnetarSLHDSA192s, hex.EncodeToString(m192s.PublicKey()),
		"BITCOIN_MAINNET",
	)
	if err != nil {
		t.Fatalf("DerivePQBTCRecoveryAddress: %v", err)
	}
	if !strings.HasPrefix(addr, "bc1z") {
		t.Fatalf("expected bc1z prefix, got %q", addr)
	}
	if len(tree.Leaves()) != 2 {
		t.Fatalf("expected 2 leaves, got %d", len(tree.Leaves()))
	}
	decoded, err := pqbtc.DecodeAddressForNetwork(addr, pqbtc.NetworkMainnet)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Program != tree.Root() {
		t.Errorf("decoded program != tree root")
	}
}
