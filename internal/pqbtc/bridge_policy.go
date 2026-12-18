// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/wire"
)

// DefaultHighValueCapSat is the default satoshi threshold (10 BTC = 1e9 sat)
// above which mint/burn custody attestations REQUIRE Category 5 Pulsar-87 or
// Magnetar SLH-DSA-256s.
const DefaultHighValueCapSat int64 = 1_000_000_000

// BridgeValidator unconditionally enforces strict post-quantum BIP-360 P2QRH
// deposit, mint, and burn validation for Lux (LBTC/qBTC), Hanzo (qBTC), and
// Zoo (ZBTC/qBTC).
//
// Strict PQ (BIP-360 P2QRH + Pulsar ML-DSA-65/87 + Magnetar SLH-DSA) is the
// unconditional default across devnet, testnet, and mainnet — there is no
// "permissive profile" or classical downgrade mode. Legacy external Bitcoin L1
// swap-ins (prior to Bitcoin L1 activating BIP-360) enter strictly through the
// explicit opt-in ExternalL1IngressSettlement adapter and settle into 100% PQ
// native qBTC / LBTC / ZBTC attested by Pulsar / Magnetar.
type BridgeValidator struct {
	Network          Network
	HighValueCapSat  int64
	AllowedAssets    map[string]struct{}
	PinnedCustodyKey []byte
	PinnedScheme     Scheme
}

// NewBridgeValidator constructs a strict-PQ bridge validator pinned to a
// Pulsar ML-DSA or Magnetar SLH-DSA custody committee key.
func NewBridgeValidator(net Network, pinnedScheme Scheme, pinnedPubKey []byte, highValueCapSat int64) (*BridgeValidator, error) {
	if _, err := net.HRP(); err != nil {
		return nil, err
	}
	if err := pinnedScheme.Validate(); err != nil {
		return nil, err
	}
	if len(pinnedPubKey) != pinnedScheme.PublicKeySize() {
		return nil, fmt.Errorf("%w: pinned custody key len=%d, want %d",
			ErrInvalidPublicKey, len(pinnedPubKey), pinnedScheme.PublicKeySize())
	}
	if highValueCapSat <= 0 {
		highValueCapSat = DefaultHighValueCapSat
	}
	pkCopy := make([]byte, len(pinnedPubKey))
	copy(pkCopy, pinnedPubKey)
	return &BridgeValidator{
		Network:         net,
		HighValueCapSat: highValueCapSat,
		AllowedAssets: map[string]struct{}{
			"QBTC": {},
			"LBTC": {},
			"ZBTC": {},
		},
		PinnedCustodyKey: pkCopy,
		PinnedScheme:     pinnedScheme,
	}, nil
}

// DepositValidationRequest represents an inbound native PQ-BTC deposit to be
// minted as qBTC / LBTC / ZBTC on Lux, Hanzo, or Zoo.
type DepositValidationRequest struct {
	Asset          string // qBTC, LBTC, ZBTC
	DepositAddress string // MUST be BIP-360 P2QRH (`bc1r...`/`tb1r...`/`bcrt1r...`)
	AmountSat      int64
	ProtocolName   string // MUST pass ValidateStrictPQProtocolName
	Tx             *wire.MsgTx
	PrevOuts       []PrevOutput
}

// ValidateDeposit unconditionally validates an inbound PQ-BTC deposit under
// strict BIP-360 P2QRH + Pulsar/Magnetar rules. Classical addresses, classical
// scripts, and X-Wing are rejected.
func (v *BridgeValidator) ValidateDeposit(req DepositValidationRequest) error {
	if v == nil {
		return fmt.Errorf("%w: nil bridge validator", ErrStrictPQPolicyViolation)
	}
	asset := strings.ToUpper(strings.TrimSpace(req.Asset))
	if _, ok := v.AllowedAssets[asset]; !ok {
		return fmt.Errorf("%w: unsupported PQ-BTC asset %q", ErrStrictPQPolicyViolation, req.Asset)
	}
	if req.AmountSat <= 0 {
		return fmt.Errorf("%w: deposit amount must be positive", ErrInvalidTx)
	}
	if err := ValidateStrictPQProtocolName(req.ProtocolName); err != nil {
		return err
	}
	depAddr, err := DecodeAddressForNetwork(req.DepositAddress, v.Network)
	if err != nil {
		return fmt.Errorf("deposit address: %w", err)
	}

	if req.Tx != nil {
		if err := VerifyStrictPQTx(req.Tx, req.PrevOuts, v.Network); err != nil {
			return fmt.Errorf("deposit tx: %w", err)
		}
		wantScript := depAddr.ScriptPubKey()
		var paid int64
		for _, out := range req.Tx.TxOut {
			if string(out.PkScript) == string(wantScript) {
				paid += out.Value
			}
		}
		if paid < req.AmountSat {
			return fmt.Errorf("%w: deposit tx paid %d sat to %s, required %d sat",
				ErrInvalidTx, paid, req.DepositAddress, req.AmountSat)
		}
	}
	return nil
}

// MintAttestation is the threshold PQ custody attestation authorizing minting
// of qBTC / LBTC / ZBTC after a confirmed native PQ-BTC deposit.
type MintAttestation struct {
	Asset          string
	SourceTxID     string
	SourceVout     uint32
	DepositAddress string
	DestChainID    uint64
	DestRecipient  string
	AmountSat      int64
	Scheme         Scheme
	CustodyPubKey  []byte
	Signature      []byte
}

// Digest computes the canonical 32-byte tagged digest signed by the Pulsar or
// Magnetar custody quorum for this mint attestation.
func (a MintAttestation) Digest() [32]byte {
	var voutBuf [4]byte
	binary.BigEndian.PutUint32(voutBuf[:], a.SourceVout)
	var chainBuf [8]byte
	binary.BigEndian.PutUint64(chainBuf[:], a.DestChainID)
	var amtBuf [8]byte
	binary.BigEndian.PutUint64(amtBuf[:], uint64(a.AmountSat))
	return TaggedHash(
		TagBridgeMint,
		[]byte(strings.ToUpper(strings.TrimSpace(a.Asset))),
		[]byte(strings.ToLower(strings.TrimSpace(a.SourceTxID))),
		voutBuf[:],
		[]byte(strings.TrimSpace(a.DepositAddress)),
		chainBuf[:],
		[]byte(strings.TrimSpace(a.DestRecipient)),
		amtBuf[:],
		[]byte{byte(a.Scheme)},
	)
}

// ValidateMintAttestation enforces BIP-360 P2QRH address binding, high-value
// Category 5 scheme floor, pinned custody committee key, and real FIPS 204
// (Pulsar) or FIPS 205 (Magnetar) signature verification.
func (v *BridgeValidator) ValidateMintAttestation(att MintAttestation) error {
	if v == nil {
		return fmt.Errorf("%w: nil bridge validator", ErrStrictPQPolicyViolation)
	}
	asset := strings.ToUpper(strings.TrimSpace(att.Asset))
	if _, ok := v.AllowedAssets[asset]; !ok {
		return fmt.Errorf("%w: unsupported PQ-BTC asset %q", ErrStrictPQPolicyViolation, att.Asset)
	}
	if att.AmountSat <= 0 || strings.TrimSpace(att.SourceTxID) == "" || strings.TrimSpace(att.DestRecipient) == "" {
		return fmt.Errorf("%w: incomplete mint attestation fields", ErrInvalidTx)
	}
	if _, err := DecodeAddressForNetwork(att.DepositAddress, v.Network); err != nil {
		return fmt.Errorf("mint attestation deposit address: %w", err)
	}
	if err := att.Scheme.Validate(); err != nil {
		return err
	}
	if att.AmountSat > v.HighValueCapSat &&
		att.Scheme != SchemePulsarMLDSA87 && att.Scheme != SchemeMagnetarSLHDSA256s {
		return fmt.Errorf("%w: amount %d sat exceeds high-value cap %d sat; requires Pulsar-87 or Magnetar-256s, got %s",
			ErrStrictPQPolicyViolation, att.AmountSat, v.HighValueCapSat, att.Scheme)
	}
	if att.Scheme == v.PinnedScheme && string(att.CustodyPubKey) != string(v.PinnedCustodyKey) {
		return fmt.Errorf("%w: custody pubkey does not match pinned committee key", ErrStrictPQPolicyViolation)
	}
	return VerifySignature(att.Scheme, att.CustodyPubKey, att.Digest(), v.Network, att.Signature)
}

// BurnReleaseRequest validates an outbound qBTC / LBTC / ZBTC burn releasing
// native PQ-BTC to a BIP-360 P2QRH recipient address.
type BurnReleaseRequest struct {
	Asset            string
	RecipientAddress string
	AmountSat        int64
	ReleaseTx        *wire.MsgTx
	PrevOuts         []PrevOutput
}

// ValidateBurnRelease unconditionally rejects classical recipient addresses
// (P2TR/P2WPKH/P2PKH), verifies every PQ witness on the release transaction,
// and confirms the recipient receives at least AmountSat.
func (v *BridgeValidator) ValidateBurnRelease(req BurnReleaseRequest) error {
	if v == nil {
		return fmt.Errorf("%w: nil bridge validator", ErrStrictPQPolicyViolation)
	}
	asset := strings.ToUpper(strings.TrimSpace(req.Asset))
	if _, ok := v.AllowedAssets[asset]; !ok {
		return fmt.Errorf("%w: unsupported PQ-BTC asset %q", ErrStrictPQPolicyViolation, req.Asset)
	}
	if req.AmountSat <= 0 {
		return fmt.Errorf("%w: burn amount must be positive", ErrInvalidTx)
	}
	recipAddr, err := DecodeAddressForNetwork(req.RecipientAddress, v.Network)
	if err != nil {
		return fmt.Errorf("recipient address: %w", err)
	}
	if req.ReleaseTx == nil {
		return fmt.Errorf("%w: release transaction required", ErrInvalidTx)
	}
	if err := VerifyStrictPQTx(req.ReleaseTx, req.PrevOuts, v.Network); err != nil {
		return fmt.Errorf("release tx: %w", err)
	}
	wantScript := recipAddr.ScriptPubKey()
	var paid int64
	for _, out := range req.ReleaseTx.TxOut {
		if string(out.PkScript) == string(wantScript) {
			paid += out.Value
		}
	}
	if paid < req.AmountSat {
		return fmt.Errorf("%w: release tx paid %d sat to %s, required %d sat",
			ErrInvalidTx, paid, req.RecipientAddress, req.AmountSat)
	}
	return nil
}

// ExternalL1IngressSettlement is the explicit opt-in external-L1 ingress
// adapter for classical Bitcoin L1 deposits (P2WPKH / Taproot via mpcd
// CGGMP21/FROST at the external Bitcoin L1 edge, prior to Bitcoin L1
// activating BIP-360).
//
// External legacy Bitcoin L1 BTC enters strictly through this adapter and
// settles immediately into 100% post-quantum native qBTC / LBTC / ZBTC on
// Lux, Hanzo, or Zoo under a Pulsar ML-DSA-65/87 or Magnetar SLH-DSA custody
// attestation. Classical signatures are NEVER accepted on the Lux / Hanzo /
// Zoo settlement side.
type ExternalL1IngressSettlement struct {
	AllowLegacyExternalL1 bool   // Explicit opt-in required for pre-BIP-360 external Bitcoin L1 ingress
	ExternalL1TxID        string
	ExternalL1Vout        uint32
	ExternalL1DepositAddr string // Classical external Bitcoin L1 P2WPKH / P2TR deposit address
	Asset                 string // qBTC, LBTC, ZBTC
	DestChainID           uint64
	DestRecipient         string
	AmountSat             int64
	Scheme                Scheme // MUST be strict-PQ (Pulsar ML-DSA / Magnetar SLH-DSA)
	CustodyPubKey         []byte
	Signature             []byte
}

// Digest computes the canonical 32-byte tagged digest signed by the Pulsar or
// Magnetar custody quorum when settling an external legacy Bitcoin L1 swap-in
// into 100% PQ native qBTC / LBTC / ZBTC on Lux / Hanzo / Zoo.
func (s ExternalL1IngressSettlement) Digest() [32]byte {
	var voutBuf [4]byte
	binary.BigEndian.PutUint32(voutBuf[:], s.ExternalL1Vout)
	var chainBuf [8]byte
	binary.BigEndian.PutUint64(chainBuf[:], s.DestChainID)
	var amtBuf [8]byte
	binary.BigEndian.PutUint64(amtBuf[:], uint64(s.AmountSat))
	return TaggedHash(
		TagExternalL1Ingress,
		[]byte(strings.ToUpper(strings.TrimSpace(s.Asset))),
		[]byte(strings.ToLower(strings.TrimSpace(s.ExternalL1TxID))),
		voutBuf[:],
		[]byte(strings.TrimSpace(s.ExternalL1DepositAddr)),
		chainBuf[:],
		[]byte(strings.TrimSpace(s.DestRecipient)),
		amtBuf[:],
		[]byte{byte(s.Scheme)},
	)
}

// ValidateExternalL1IngressSettlement verifies an explicit opt-in external
// Bitcoin L1 swap-in and ensures its settlement into Lux / Hanzo / Zoo native
// qBTC / LBTC / ZBTC is signed exclusively by Pulsar ML-DSA or Magnetar
// SLH-DSA.
func (v *BridgeValidator) ValidateExternalL1IngressSettlement(s ExternalL1IngressSettlement) error {
	if v == nil {
		return fmt.Errorf("%w: nil bridge validator", ErrStrictPQPolicyViolation)
	}
	if !s.AllowLegacyExternalL1 {
		return fmt.Errorf("%w: legacy external Bitcoin L1 ingress requires explicit opt-in", ErrStrictPQPolicyViolation)
	}
	asset := strings.ToUpper(strings.TrimSpace(s.Asset))
	if _, ok := v.AllowedAssets[asset]; !ok {
		return fmt.Errorf("%w: unsupported PQ-BTC asset %q", ErrStrictPQPolicyViolation, s.Asset)
	}
	if s.AmountSat <= 0 || strings.TrimSpace(s.ExternalL1TxID) == "" ||
		strings.TrimSpace(s.ExternalL1DepositAddr) == "" || strings.TrimSpace(s.DestRecipient) == "" {
		return fmt.Errorf("%w: incomplete external L1 ingress settlement fields", ErrInvalidTx)
	}
	if err := s.Scheme.Validate(); err != nil {
		return err
	}
	if s.AmountSat > v.HighValueCapSat &&
		s.Scheme != SchemePulsarMLDSA87 && s.Scheme != SchemeMagnetarSLHDSA256s {
		return fmt.Errorf("%w: external L1 ingress amount %d sat exceeds high-value cap %d sat; requires Pulsar-87 or Magnetar-256s, got %s",
			ErrStrictPQPolicyViolation, s.AmountSat, v.HighValueCapSat, s.Scheme)
	}
	if s.Scheme == v.PinnedScheme && string(s.CustodyPubKey) != string(v.PinnedCustodyKey) {
		return fmt.Errorf("%w: custody pubkey does not match pinned committee key", ErrStrictPQPolicyViolation)
	}
	return VerifySignature(s.Scheme, s.CustodyPubKey, s.Digest(), v.Network, s.Signature)
}
