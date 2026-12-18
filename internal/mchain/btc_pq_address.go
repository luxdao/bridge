// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package mchain

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"lux.network/bridge/internal/pqbtc"
)

// btc_pq_address.go: BIP-360 P2QRH Bech32m witness v3 address derivation
// (`bc1r...` / `tb1r...` / `bcrt1r...`) from post-quantum MPC custody keys
// (Pulsar FIPS 204 ML-DSA-65 / ML-DSA-87 and Magnetar FIPS 205 SLH-DSA).
//
// Strictly isolated from btc_address.go (legacy external Bitcoin L1 P2WPKH).
// Under strict-PQ profiles (LP-4970 / LP-4975 / HIP-0103), classical secp256k1
// and hybrid X-Wing keys are explicitly rejected.

// PQBTCSchemeForProtocol maps a canonical strict-PQ mchain Protocol to its
// BIP-360 P2QRH signature scheme. Classical protocols (cggmp21, frost, bls,
// doerner, default) are explicitly rejected.
func PQBTCSchemeForProtocol(proto Protocol) (pqbtc.Scheme, error) {
	switch proto {
	case ProtocolPulsarM65:
		return pqbtc.SchemePulsarMLDSA65, nil
	case ProtocolPulsarM87:
		return pqbtc.SchemePulsarMLDSA87, nil
	case ProtocolMagnetar:
		return pqbtc.SchemeMagnetarSLHDSA192s, nil
	default:
		return pqbtc.SchemeUnspecified, fmt.Errorf("mchain: %w: protocol %q cannot derive BIP-360 P2QRH address",
			pqbtc.ErrForbiddenScheme, proto)
	}
}

// DerivePQBTCAddress derives a canonical BIP-360 P2QRH Bech32m witness v3
// address (`bc1r...` mainnet, `tb1r...` testnet/signet, `bcrt1r...` regtest)
// from a hex-encoded Pulsar ML-DSA or Magnetar SLH-DSA public key.
func DerivePQBTCAddress(scheme pqbtc.Scheme, pubKeyHex, networkInternalName string) (string, error) {
	if err := scheme.Validate(); err != nil {
		return "", fmt.Errorf("mchain: %w", err)
	}
	trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(pubKeyHex), "0x"), "0X")
	if trimmed == "" {
		return "", errors.New("mchain: empty PQ public key")
	}
	raw, err := hex.DecodeString(trimmed)
	if err != nil {
		return "", fmt.Errorf("mchain: decode PQ pubkey hex: %w", err)
	}
	net := pqbtc.NetworkFromInternalName(networkInternalName)
	addr, err := pqbtc.AddressFromPubKey(net, scheme, raw)
	if err != nil {
		return "", fmt.Errorf("mchain: derive P2QRH address: %w", err)
	}
	return addr.Encode()
}

// DerivePQBTCAddressFromProtocol maps a strict-PQ mchain Protocol to its
// BIP-360 P2QRH scheme and derives the matching Bech32m witness v3 address.
func DerivePQBTCAddressFromProtocol(proto Protocol, pubKeyHex, networkInternalName string) (string, error) {
	scheme, err := PQBTCSchemeForProtocol(proto)
	if err != nil {
		return "", err
	}
	return DerivePQBTCAddress(scheme, pubKeyHex, networkInternalName)
}

// DerivePQBTCRecoveryAddress derives a dual-leaf BIP-360 P2QRH address whose
// Merkle tree commits to a primary Pulsar ML-DSA-65 (or 87) custody key AND a
// hash-based Magnetar SLH-DSA cold-storage recovery key (ZERO classical
// secp256k1 key-path spend).
func DerivePQBTCRecoveryAddress(
	primaryScheme pqbtc.Scheme,
	primaryPubKeyHex string,
	recoveryScheme pqbtc.Scheme,
	recoveryPubKeyHex string,
	networkInternalName string,
) (string, *pqbtc.MerkleTree, error) {
	pRaw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(primaryPubKeyHex), "0x"), "0X"))
	if err != nil {
		return "", nil, fmt.Errorf("mchain: decode primary PQ pubkey: %w", err)
	}
	rRaw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(recoveryPubKeyHex), "0x"), "0X"))
	if err != nil {
		return "", nil, fmt.Errorf("mchain: decode recovery PQ pubkey: %w", err)
	}
	primaryLeaf, err := pqbtc.NewLeaf(primaryScheme, pRaw)
	if err != nil {
		return "", nil, fmt.Errorf("mchain: primary leaf: %w", err)
	}
	recoveryLeaf, err := pqbtc.NewLeaf(recoveryScheme, rRaw)
	if err != nil {
		return "", nil, fmt.Errorf("mchain: recovery leaf: %w", err)
	}
	tree, err := pqbtc.BuildMerkleTree(primaryLeaf, recoveryLeaf)
	if err != nil {
		return "", nil, fmt.Errorf("mchain: build P2QRH tree: %w", err)
	}
	net := pqbtc.NetworkFromInternalName(networkInternalName)
	addr, err := pqbtc.AddressFromTree(net, tree)
	if err != nil {
		return "", nil, err
	}
	encoded, err := addr.Encode()
	if err != nil {
		return "", nil, err
	}
	return encoded, tree, nil
}
