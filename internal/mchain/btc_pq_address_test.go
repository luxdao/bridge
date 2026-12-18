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
		{"mainnet_pulsar65", ProtocolPulsarM65, hex.EncodeToString(p65.PublicKey()), "BITCOIN_MAINNET", "bc1r"},
		{"testnet_pulsar65", ProtocolPulsarM65, "0x" + hex.EncodeToString(p65.PublicKey()), "BITCOIN_TESTNET", "tb1r"},
		{"regtest_pulsar87", ProtocolPulsarM87, hex.EncodeToString(p87.PublicKey()), "BITCOIN_REGTEST", "bcrt1r"},
		{"mainnet_magnetar", ProtocolMagnetar, hex.EncodeToString(m192s.PublicKey()), "PQBTC_MAINNET", "bc1r"},
		{"testnet_magnetar", ProtocolMagnetar, hex.EncodeToString(m192s.PublicKey()), "PQBTC_TESTNET", "tb1r"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := DerivePQBTCAddressFromProtocol(tc.proto, tc.pkHex, tc.network)
			if err != nil {
				t.Fatalf("DerivePQBTCAddressFromProtocol: %v", err)
			}
			if !strings.HasPrefix(addr, tc.wantPrefix) {
				t.Fatalf("got %q, want prefix %q", addr, tc.wantPrefix)
			}
			if _, err := pqbtc.DecodeAddress(addr); err != nil {
				t.Fatalf("derived address failed strict BIP-360 decode: %v", err)
			}
		})
	}
}

func TestDerivePQBTCAddressFromProtocol_RejectsClassicalProtocols(t *testing.T) {
	for _, proto := range []Protocol{ProtocolDefault, ProtocolCGGMP21, ProtocolFROST, ProtocolBLS, ProtocolDoerner} {
		if _, err := DerivePQBTCAddressFromProtocol(proto, "deadbeef", "BITCOIN_MAINNET"); !errors.Is(err, pqbtc.ErrForbiddenScheme) {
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

	addr, tree, err := DerivePQBTCRecoveryAddress(
		pqbtc.SchemePulsarMLDSA65, hex.EncodeToString(p65.PublicKey()),
		pqbtc.SchemeMagnetarSLHDSA192s, hex.EncodeToString(m192s.PublicKey()),
		"BITCOIN_MAINNET",
	)
	if err != nil {
		t.Fatalf("DerivePQBTCRecoveryAddress: %v", err)
	}
	if !strings.HasPrefix(addr, "bc1r") {
		t.Fatalf("expected bc1r prefix, got %q", addr)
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
