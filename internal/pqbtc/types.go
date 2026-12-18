// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package pqbtc implements BIP-360 Pay-to-Quantum-Resistant-Hash (P2QRH)
// post-quantum native Bitcoin support for Lux, Hanzo, and Zoo custody and
// bridge flows.
//
// Cryptographic surface (strict-PQ only):
//   - FIPS 204 ML-DSA-65 / ML-DSA-87 via github.com/luxfi/pulsar (threshold-compatible Class N1)
//   - FIPS 205 SLH-DSA-SHAKE-192s / 192f / 256s via github.com/luxfi/magnetar
//
// Classical secp256k1 / Schnorr key-path spends (P2TR), classical SegWit v0
// (P2WPKH/P2WSH), legacy P2PKH/P2SH, and hybrid classical+PQ combiners (such as
// X-Wing / X25519) are explicitly rejected under strict-PQ validation.
//
// Boundary note:
//   - Strict PQ (BIP-360 P2QRH + Pulsar ML-DSA-65/87 + Magnetar SLH-DSA) is
//     the unconditional default for native PQ-BTC (qBTC, LBTC, ZBTC) across
//     Lux, Hanzo, and Zoo (devnet, testnet, mainnet).
//   - Classical Bitcoin L1 Taproot/SegWit MPC custody (mpcd CGGMP21/FROST) is
//     preserved strictly as an explicit opt-in external-L1 ingress adapter for
//     legacy Bitcoin L1 deposits until Bitcoin activates BIP-360, settling
//     into 100% PQ native qBTC / LBTC / ZBTC on Lux / Hanzo / Zoo.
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

// Scheme identifies a strict post-quantum signature scheme permitted in BIP-360
// P2QRH leaves. Identifiers align with LP-4970 / LP-4975 scheme registries.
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

// BIP-360 / P2QRH consensus and script encoding constants.
const (
	// P2QRHWitnessVersion is SegWit witness version 3 (OP_3 = 0x53), encoding
	// as Bech32m `bc1r...` / `tb1r...` / `bcrt1r...` per BIP-360 P2QRH.
	P2QRHWitnessVersion byte = 3

	// P2QRHOpVersion is Bitcoin Script OP_3 (0x53).
	P2QRHOpVersion byte = 0x53

	// P2QRHProgramSize is the 32-byte P2QRH Merkle commitment witness program.
	P2QRHProgramSize = 32

	// P2QRHScriptPubKeySize is len(OP_3 || OP_DATA_32 || program[32]) = 34.
	P2QRHScriptPubKeySize = 34

	// P2QRHLeafVersion is the BIP-360 P2QRH script leaf version byte (0xC4),
	// distinct from BIP-342 TapScript (0xC0) so P2QRH leaves can never collide
	// with Taproot script leaves.
	P2QRHLeafVersion byte = 0xC4

	// MaxMerkleDepth caps P2QRH Merkle tree height (matching BIP-341 128-level cap).
	MaxMerkleDepth = 128

	// DomainContextPrefix is the FIPS 204 / FIPS 205 context prefix bound into
	// every PQ Bitcoin signature to prevent cross-protocol replay.
	DomainContextPrefix = "LUX-PQBTC-BIP360-V1"
)

// Tagged hash domain separators (BIP-340 / BIP-341 tagged SHA-256 style).
const (
	TagP2QRHLeaf         = "BIP360/P2QRHLeaf"
	TagP2QRHBranch       = "BIP360/P2QRHBranch"
	TagPQSigHash         = "BIP360/PQSigHash"
	TagBridgeMint        = "LUX/PQBTC/Mint/v1"
	TagBridgeBurn        = "LUX/PQBTC/Burn/v1"
	TagExternalL1Ingress = "LUX/PQBTC/ExternalL1Ingress/v1"
)

// Typed sentinel errors.
var (
	ErrUnsupportedNetwork       = errors.New("pqbtc: unsupported bitcoin network")
	ErrForbiddenScheme          = errors.New("pqbtc: forbidden or non-PQ signature scheme")
	ErrInvalidBech32Encoding    = errors.New("pqbtc: invalid bech32m encoding")
	ErrInvalidWitnessVersion    = errors.New("pqbtc: invalid witness version (expected v3 P2QRH)")
	ErrInvalidProgramLength     = errors.New("pqbtc: invalid witness program length (expected 32 bytes)")
	ErrClassicalScriptRejected  = errors.New("pqbtc: classical bitcoin script rejected in strict-PQ mode")
	ErrClassicalKeyPathForbidden = errors.New("pqbtc: classical secp256k1/Schnorr key-path spend forbidden in BIP-360 P2QRH")
	ErrNetworkMismatch          = errors.New("pqbtc: address network mismatch")
	ErrInvalidPublicKey         = errors.New("pqbtc: invalid PQ public key")
	ErrInvalidSignature         = errors.New("pqbtc: PQ signature verification failed")
	ErrInvalidSignatureLength   = errors.New("pqbtc: invalid PQ signature length")
	ErrInvalidLeaf              = errors.New("pqbtc: invalid P2QRH leaf")
	ErrInvalidControlBlock      = errors.New("pqbtc: invalid P2QRH control block")
	ErrMerkleProofMismatch      = errors.New("pqbtc: P2QRH Merkle proof does not match witness program")
	ErrInvalidWitnessStack      = errors.New("pqbtc: invalid P2QRH witness stack")
	ErrInvalidSighashType       = errors.New("pqbtc: sighash type forbidden in strict-PQ mode")
	ErrInvalidTx                = errors.New("pqbtc: invalid transaction")
	ErrStrictPQPolicyViolation  = errors.New("pqbtc: strict-PQ custody policy violation")
)
