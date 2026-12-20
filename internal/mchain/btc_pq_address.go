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

// btc_pq_address.go: BIP-360 P2MR address derivation (`bc1z...` / `tb1z...` /
// `bcrt1z...`) from post-quantum MPC custody keys (Pulsar FIPS 204 ML-DSA-65 /
// ML-DSA-87 and Magnetar FIPS 205 SLH-DSA).
//
// The addresses commit to PQ signature leaves, which a chain enforces only if
// it has adopted them. Every derivation takes the chain's pqbtc.Rules and
// fails with pqbtc.ErrNotEnforced otherwise, so no custody address is ever
// issued for an output the chain would let anyone spend. btc_address.go
// derives the P2WPKH addresses used on Bitcoin L1.

// PQBTCSchemeForProtocol maps a canonical strict-PQ mchain Protocol to its PQ
// signature leaf scheme. Classical protocols (cggmp21, frost, bls,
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
		return pqbtc.SchemeUnspecified, fmt.Errorf("mchain: %w: protocol %q cannot derive a P2MR address",
			pqbtc.ErrForbiddenScheme, proto)
	}
}

// DerivePQBTCAddress derives the P2MR address (`bc1z...` mainnet, `tb1z...`
// testnet/signet, `bcrt1z...` regtest) whose script tree is the single PQ
// signature leaf of a hex-encoded Pulsar ML-DSA or Magnetar SLH-DSA key.
func DerivePQBTCAddress(rules pqbtc.Rules, scheme pqbtc.Scheme, pubKeyHex, networkInternalName string) (string, error) {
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
	leaf, err := pqbtc.NewLeaf(scheme, raw)
	if err != nil {
		return "", fmt.Errorf("mchain: derive P2MR address: %w", err)
	}
	tree, err := pqbtc.BuildMerkleTree(leaf)
	if err != nil {
		return "", fmt.Errorf("mchain: derive P2MR address: %w", err)
	}
	if err := rules.CheckTree(tree); err != nil {
		return "", fmt.Errorf("mchain: derive P2MR address: %w", err)
	}
	addr, err := pqbtc.AddressFromTree(pqbtc.NetworkFromInternalName(networkInternalName), tree)
	if err != nil {
		return "", fmt.Errorf("mchain: derive P2MR address: %w", err)
	}
	return addr.Encode()
}

// DerivePQBTCAddressFromProtocol maps a strict-PQ mchain Protocol to its
// scheme and derives the matching P2MR address.
func DerivePQBTCAddressFromProtocol(rules pqbtc.Rules, proto Protocol, pubKeyHex, networkInternalName string) (string, error) {
	scheme, err := PQBTCSchemeForProtocol(proto)
	if err != nil {
		return "", err
	}
	return DerivePQBTCAddress(rules, scheme, pubKeyHex, networkInternalName)
}

// DerivePQBTCRecoveryAddress derives a two-leaf P2MR address whose script
// tree commits to a primary Pulsar ML-DSA custody key and a hash-based
// Magnetar SLH-DSA cold-storage recovery key. P2MR has no key path.
func DerivePQBTCRecoveryAddress(
	rules pqbtc.Rules,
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
		return "", nil, fmt.Errorf("mchain: build P2MR tree: %w", err)
	}
	if err := rules.CheckTree(tree); err != nil {
		return "", nil, fmt.Errorf("mchain: derive P2MR address: %w", err)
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
