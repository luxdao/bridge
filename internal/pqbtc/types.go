// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package pqbtc implements BIP-360 Pay-to-Merkle-Root (P2MR) outputs and the
// post-quantum custody rules Lux, Hanzo and Zoo bridge flows apply to Bitcoin.
//
// Spec: BIP-360 v0.13.0 (Draft). A P2MR output is a SegWit version 2 program
// whose 32 bytes are the Merkle root of a BIP-341 script tree. There is no
// internal key and no key path, so no public key is on chain until a leaf is
// spent. BIP-360 defines no post-quantum signature scheme.
//
// What this package provides:
//   - P2MR addresses, scriptPubKeys, script trees and control blocks, checked
//     against the BIP-360 reference vectors.
//   - The BIP-342 signature message for a P2MR script-path spend.
//   - PQ signature leaves (leaf version PQLeafVersion) carrying FIPS 204
//     ML-DSA via lux.network/pulsar or FIPS 205 SLH-DSA via lux.network/magnetar.
//   - Rules, the record of what the target chain's consensus enforces, and
//     classification of every standard output type by quantum exposure.
//
// Consensus boundary. Bitcoin treats a witness program it does not enforce as
// anyone-can-spend (BIP-141), and BIP-360 executes an unknown leaf version as
// success. P2MR is not active on Bitcoin mainnet, and PQLeafVersion is defined
// by no BIP. Rules therefore defaults to enforcing nothing, and every custody
// or release decision in this package refuses an output Rules does not mark
// enforced.
package pqbtc

import (
	"errors"
	"fmt"
	"strings"
)

// Network identifies a Bitcoin network and its Bech32m HRP.
type Network string

const (
	NetworkMainnet Network = "mainnet"
	NetworkTestnet Network = "testnet"
	NetworkRegtest Network = "regtest"
)

// HRP returns the BIP-173 / BIP-350 Bech32m human-readable prefix.
func (n Network) HRP() (string, error) {
	switch n {
	case NetworkMainnet:
		return "bc", nil
	case NetworkTestnet:
		return "tb", nil
	case NetworkRegtest:
		return "bcrt", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedNetwork, n)
	}
}

// NetworkFromHRP maps a Bech32m HRP back to its Network.
func NetworkFromHRP(hrp string) (Network, error) {
	switch strings.ToLower(hrp) {
	case "bc":
		return NetworkMainnet, nil
	case "tb":
		return NetworkTestnet, nil
	case "bcrt":
		return NetworkRegtest, nil
	default:
		return "", fmt.Errorf("%w: hrp %q", ErrUnsupportedNetwork, hrp)
	}
}

// NetworkFromInternalName maps bridge network internal_name values to Network.
func NetworkFromInternalName(internalName string) Network {
	switch strings.ToUpper(strings.TrimSpace(internalName)) {
	case "BITCOIN_REGTEST", "PQBTC_REGTEST":
		return NetworkRegtest
	case "BITCOIN_TESTNET", "BITCOIN_TESTNET3", "BITCOIN_TESTNET4", "BITCOIN_SIGNET", "PQBTC_TESTNET":
		return NetworkTestnet
	default:
		return NetworkMainnet
	}
}

// Scheme identifies a strict post-quantum signature scheme permitted in a PQ
// signature leaf. Identifiers align with LP-4970 / LP-4975 scheme registries.
type Scheme uint8

const (
	SchemeUnspecified Scheme = 0x00

	// SchemePulsarMLDSA65 is NIST FIPS 204 ML-DSA-65 (Category 3, 192-bit).
	// Produced by single-party ML-DSA-65 or t-of-n Pulsar-65 threshold ceremonies
	// (Class N1 FIPS 204 output interchangeability). Aligns with LP-4970 0x42.
	SchemePulsarMLDSA65 Scheme = 0x42

	// SchemePulsarMLDSA87 is NIST FIPS 204 ML-DSA-87 (Category 5, 256-bit).
	// Used for high-value treasury and governance-authorized PQ-BTC custody.
	// Aligns with LP-4970 0x53.
	SchemePulsarMLDSA87 Scheme = 0x53

	// SchemeMagnetarSLHDSA192s is NIST FIPS 205 SLH-DSA-SHAKE-192s (Category 3,
	// compact hash-based signature, zero lattice assumptions).
	SchemeMagnetarSLHDSA192s Scheme = 0x61

	// SchemeMagnetarSLHDSA192f is NIST FIPS 205 SLH-DSA-SHAKE-192f (Category 3,
	// fast-signing hash-based signature).
	SchemeMagnetarSLHDSA192f Scheme = 0x62

	// SchemeMagnetarSLHDSA256s is NIST FIPS 205 SLH-DSA-SHAKE-256s (Category 5,
	// 256-bit hash-based signature).
	SchemeMagnetarSLHDSA256s Scheme = 0x63
)

// String returns the canonical human-readable scheme name.
func (s Scheme) String() string {
	switch s {
	case SchemePulsarMLDSA65:
		return "pulsar-ml-dsa-65"
	case SchemePulsarMLDSA87:
		return "pulsar-ml-dsa-87"
	case SchemeMagnetarSLHDSA192s:
		return "magnetar-slh-dsa-shake-192s"
	case SchemeMagnetarSLHDSA192f:
		return "magnetar-slh-dsa-shake-192f"
	case SchemeMagnetarSLHDSA256s:
		return "magnetar-slh-dsa-shake-256s"
	default:
		return fmt.Sprintf("unknown-scheme(0x%02x)", uint8(s))
	}
}

// Validate reports whether s is an approved strict-PQ Bitcoin signature scheme.
func (s Scheme) Validate() error {
	switch s {
	case SchemePulsarMLDSA65, SchemePulsarMLDSA87,
		SchemeMagnetarSLHDSA192s, SchemeMagnetarSLHDSA192f, SchemeMagnetarSLHDSA256s:
		return nil
	default:
		return fmt.Errorf("%w: 0x%02x", ErrForbiddenScheme, uint8(s))
	}
}

// IsPulsar reports whether s is a Pulsar (FIPS 204 ML-DSA) scheme.
func (s Scheme) IsPulsar() bool {
	return s == SchemePulsarMLDSA65 || s == SchemePulsarMLDSA87
}

// IsMagnetar reports whether s is a Magnetar (FIPS 205 SLH-DSA) scheme.
func (s Scheme) IsMagnetar() bool {
	return s == SchemeMagnetarSLHDSA192s || s == SchemeMagnetarSLHDSA192f || s == SchemeMagnetarSLHDSA256s
}

// PublicKeySize returns the exact FIPS 204 / FIPS 205 packed public key length.
func (s Scheme) PublicKeySize() int {
	switch s {
	case SchemePulsarMLDSA65:
		return 1952
	case SchemePulsarMLDSA87:
		return 2592
	case SchemeMagnetarSLHDSA192s, SchemeMagnetarSLHDSA192f:
		return 48
	case SchemeMagnetarSLHDSA256s:
		return 64
	default:
		return 0
	}
}

// SignatureSize returns the exact FIPS 204 / FIPS 205 packed signature length.
func (s Scheme) SignatureSize() int {
	switch s {
	case SchemePulsarMLDSA65:
		return 3309
	case SchemePulsarMLDSA87:
		return 4627
	case SchemeMagnetarSLHDSA192s:
		return 16224
	case SchemeMagnetarSLHDSA192f:
		return 35664
	case SchemeMagnetarSLHDSA256s:
		return 29792
	default:
		return 0
	}
}

// ValidateStrictPQProtocolName enforces that a named protocol/algorithm string
// is strictly post-quantum (Pulsar ML-DSA, Magnetar SLH-DSA, or Corona RLWE)
// and rejects classical (secp256k1, ECDSA, Schnorr, Ed25519, CGGMP21, FROST,
// BLS) and hybrid classical+PQ (X-Wing / X25519) identifiers.
func ValidateStrictPQProtocolName(name string) error {
	norm := strings.ToLower(strings.TrimSpace(name))
	switch norm {
	case "pulsar-m-65", "pulsar-ml-dsa-65", "ml-dsa-65", "mldsa65",
		"pulsar-m-87", "pulsar-ml-dsa-87", "ml-dsa-87", "mldsa87",
		"magnetar", "magnetar-slh-dsa-shake-192s", "magnetar-slh-dsa-shake-192f", "magnetar-slh-dsa-shake-256s",
		"slh-dsa-shake-192s", "slh-dsa-shake-192f", "slh-dsa-shake-256s",
		"corona":
		return nil
	case "x-wing", "xwing", "x25519", "mlkem768-x25519":
		return fmt.Errorf("%w: hybrid classical+PQ scheme %q excluded from strict-PQ", ErrForbiddenScheme, name)
	case "secp256k1", "ecdsa", "schnorr", "taproot", "p2tr", "p2wpkh", "p2pkh",
		"cggmp21", "frost", "ed25519", "bls", "doerner":
		return fmt.Errorf("%w: classical scheme %q forbidden in strict-PQ mode", ErrForbiddenScheme, name)
	default:
		return fmt.Errorf("%w: unrecognized protocol %q", ErrForbiddenScheme, name)
	}
}

// BIP-360 P2MR script encoding (§Address Format, §ScriptPubKey).
const (
	// P2MRWitnessVersion is SegWit witness version 2. Bech32m maps it to `z`,
	// so addresses start `bc1z` / `tb1z` / `bcrt1z`.
	P2MRWitnessVersion byte = 2

	// P2MROpVersion is OP_2 (0x52), the version opcode of the scriptPubKey.
	P2MROpVersion byte = 0x52

	// P2MRProgramSize is the 32-byte script tree Merkle root.
	P2MRProgramSize = 32

	// P2MRScriptPubKeySize is len(OP_2 || OP_PUSHBYTES_32 || root) = 34.
	P2MRScriptPubKeySize = 34

	// TapscriptLeafVersion is the BIP-342 tapscript leaf version.
	TapscriptLeafVersion byte = 0xC0

	// PQLeafVersion is the leaf version of a PQ signature leaf, whose script is
	// scheme_id || public_key. No BIP assigns it: on Bitcoin an unknown leaf
	// version executes as success, so Rules.PQLeaf gates every use.
	PQLeafVersion byte = 0xC4

	// AnnexTag is the first byte of a BIP-341 annex. A leaf version may not
	// equal it, or a control block could be read as an annex.
	AnnexTag byte = 0x50

	// MaxMerkleDepth is the deepest script path a control block can carry
	// (§Script Validation: m between 0 and 128).
	MaxMerkleDepth = 128

	// DomainContextPrefix is the FIPS 204 / FIPS 205 context prefix bound into
	// every PQ Bitcoin signature to prevent cross-protocol replay.
	DomainContextPrefix = "LUX-PQBTC-BIP360-V1"
)

// Tagged hash domain separators. The first three are the BIP-341 tags that
// BIP-360 reuses unchanged.
const (
	TagTapLeaf           = "TapLeaf"
	TagTapBranch         = "TapBranch"
	TagTapSighash        = "TapSighash"
	TagBridgeMint        = "LUX/PQBTC/Mint/v1"
	TagBridgeBurn        = "LUX/PQBTC/Burn/v1"
	TagExternalL1Ingress = "LUX/PQBTC/ExternalL1Ingress/v1"
)

// Typed sentinel errors.
var (
	ErrUnsupportedNetwork        = errors.New("pqbtc: unsupported bitcoin network")
	ErrForbiddenScheme           = errors.New("pqbtc: forbidden or non-PQ signature scheme")
	ErrInvalidBech32Encoding     = errors.New("pqbtc: invalid bech32m encoding")
	ErrInvalidWitnessVersion     = errors.New("pqbtc: invalid witness version (expected v2 P2MR)")
	ErrInvalidProgramLength      = errors.New("pqbtc: invalid witness program length (expected 32 bytes)")
	ErrClassicalScriptRejected   = errors.New("pqbtc: classical bitcoin script rejected in strict-PQ mode")
	ErrClassicalKeyPathForbidden = errors.New("pqbtc: classical secp256k1/Schnorr key-path spend forbidden in BIP-360 P2MR")
	ErrNetworkMismatch           = errors.New("pqbtc: address network mismatch")
	ErrInvalidPublicKey          = errors.New("pqbtc: invalid PQ public key")
	ErrInvalidSignature          = errors.New("pqbtc: PQ signature verification failed")
	ErrInvalidSignatureLength    = errors.New("pqbtc: invalid PQ signature length")
	ErrInvalidLeaf               = errors.New("pqbtc: invalid P2MR leaf")
	ErrInvalidControlBlock       = errors.New("pqbtc: invalid P2MR control block")
	ErrMerkleProofMismatch       = errors.New("pqbtc: P2MR Merkle proof does not match witness program")
	ErrInvalidWitnessStack       = errors.New("pqbtc: invalid P2MR witness stack")
	ErrInvalidSighashType        = errors.New("pqbtc: sighash type forbidden in strict-PQ mode")
	ErrInvalidTx                 = errors.New("pqbtc: invalid transaction")
	ErrStrictPQPolicyViolation   = errors.New("pqbtc: strict-PQ custody policy violation")
	ErrNotEnforced               = errors.New("pqbtc: output type not enforced by consensus on this network")
	ErrInvalidAddress            = errors.New("pqbtc: invalid bitcoin address")
)
