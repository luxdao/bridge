// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/wire"
)

// DefaultHighValueCapSat is the default satoshi threshold (10 BTC = 1e9 sat)
// above which mint/burn custody attestations REQUIRE Category 5 Pulsar-87 or
// Magnetar SLH-DSA-256s.
const DefaultHighValueCapSat int64 = 1_000_000_000

// BridgeValidator validates PQ-BTC deposits, mint attestations and burn
// releases for Lux (LBTC/qBTC), Hanzo (qBTC) and Zoo (ZBTC/qBTC).
//
// Custody is a P2MR output whose script tree is one PQ signature leaf of a
// pinned committee key. Rules decides whether the chain enforces that leaf:
// where it does not, deposit and release validation fail with ErrNotEnforced
// and Bitcoin L1 BTC enters only through ExternalL1IngressSettlement.
//
// Every attestation is checked against the key pinned for its own scheme. A
// scheme with no pinned key is refused, so presenting a different scheme
// never substitutes a different key.
type BridgeValidator struct {
	Network         Network
	Rules           Rules
	HighValueCapSat int64
	AllowedAssets   map[string]struct{}

	pinned map[Scheme][]byte
}

// NewBridgeValidator constructs a validator with one pinned custody committee
// key. Pin adds further schemes, such as the Category 5 key high-value
// attestations require.
func NewBridgeValidator(net Network, rules Rules, pinnedScheme Scheme, pinnedPubKey []byte, highValueCapSat int64) (*BridgeValidator, error) {
	if _, err := net.HRP(); err != nil {
		return nil, err
	}
	if highValueCapSat <= 0 {
		highValueCapSat = DefaultHighValueCapSat
	}
	v := &BridgeValidator{
		Network:         net,
		Rules:           rules,
		HighValueCapSat: highValueCapSat,
		AllowedAssets: map[string]struct{}{
			"QBTC": {},
			"LBTC": {},
			"ZBTC": {},
		},
		pinned: map[Scheme][]byte{},
	}
	if err := v.Pin(pinnedScheme, pinnedPubKey); err != nil {
		return nil, err
	}
	return v, nil
}

// Pin sets the custody committee key for scheme.
func (v *BridgeValidator) Pin(scheme Scheme, pubKey []byte) error {
	if err := scheme.Validate(); err != nil {
		return err
	}
	if len(pubKey) != scheme.PublicKeySize() {
		return fmt.Errorf("%w: pinned custody key len=%d, want %d",
			ErrInvalidPublicKey, len(pubKey), scheme.PublicKeySize())
	}
	v.pinned[scheme] = append([]byte(nil), pubKey...)
	return nil
}

// checkPinned reports whether pubKey is the committee key pinned for scheme.
func (v *BridgeValidator) checkPinned(scheme Scheme, pubKey []byte) error {
	want, ok := v.pinned[scheme]
	if !ok {
		return fmt.Errorf("%w: no custody key pinned for scheme %s", ErrStrictPQPolicyViolation, scheme)
	}
	if !bytes.Equal(pubKey, want) {
		return fmt.Errorf("%w: custody pubkey does not match pinned committee key", ErrStrictPQPolicyViolation)
	}
	return nil
}

// checkCustodyAddress reports whether addr is the P2MR address of a pinned
// custody key and the chain enforces its leaf.
func (v *BridgeValidator) checkCustodyAddress(addr *Address) error {
	for scheme, key := range v.pinned {
		leaf, err := NewLeaf(scheme, key)
		if err != nil {
			return err
		}
		tree, err := BuildMerkleTree(leaf)
		if err != nil {
			return err
		}
		if tree.Root() == addr.Program {
			return v.Rules.CheckTree(tree)
		}
	}
	return fmt.Errorf("%w: address is not a pinned custody address", ErrStrictPQPolicyViolation)
}

// DepositValidationRequest represents an inbound native PQ-BTC deposit to be
// minted as qBTC / LBTC / ZBTC on Lux, Hanzo, or Zoo.
type DepositValidationRequest struct {
	Asset          string // qBTC, LBTC, ZBTC
	DepositAddress string // the P2MR custody address (`bc1z...`/`tb1z...`/`bcrt1z...`)
	AmountSat      int64
	ProtocolName   string // MUST pass ValidateStrictPQProtocolName
	Tx             *wire.MsgTx
	PrevOuts       []PrevOutput
}

// ValidateDeposit validates an inbound PQ-BTC deposit: the deposit address is
// a pinned custody address the chain enforces, and the deposit transaction,
// when supplied, is a valid strict-PQ transaction paying it at least
// AmountSat. Classical addresses and scripts are rejected.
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
	if err := v.checkCustodyAddress(depAddr); err != nil {
		return fmt.Errorf("deposit address: %w", err)
	}

	if req.Tx != nil {
		if err := VerifyStrictPQTx(req.Tx, req.PrevOuts, v.Network); err != nil {
			return fmt.Errorf("deposit tx: %w", err)
		}
		wantScript := depAddr.ScriptPubKey()
		var paid int64
		for _, out := range req.Tx.TxOut {
			if bytes.Equal(out.PkScript, wantScript) {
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

// ValidateMintAttestation enforces P2MR deposit address form, the Category 5
// scheme floor for high-value mints, the committee key pinned for the
// attestation's scheme, and the FIPS 204 (Pulsar) or FIPS 205 (Magnetar)
// signature.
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
	if err := v.checkPinned(att.Scheme, att.CustodyPubKey); err != nil {
		return err
	}
	return VerifySignature(att.Scheme, att.CustodyPubKey, att.Digest(), v.Network, att.Signature)
}

// BurnReleaseRequest validates an outbound qBTC / LBTC / ZBTC burn releasing
// native PQ-BTC to a P2MR recipient address.
type BurnReleaseRequest struct {
	Asset            string
	RecipientAddress string
	AmountSat        int64
	ReleaseTx        *wire.MsgTx
	PrevOuts         []PrevOutput
}

// ValidateBurnRelease rejects classical recipient addresses
// (P2TR/P2WPKH/P2PKH), requires the chain to enforce P2MR and PQ signature
// leaves, verifies every PQ witness on the release transaction, and confirms
// the recipient receives at least AmountSat.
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
	if err := v.Rules.CheckDestination(recipAddr.ScriptPubKey()); err != nil {
		return fmt.Errorf("recipient address: %w", err)
	}
	if !v.Rules.PQLeaf {
		return fmt.Errorf("%w: PQ signature leaves", ErrNotEnforced)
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
		if bytes.Equal(out.PkScript, wantScript) {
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
	AllowLegacyExternalL1 bool // Explicit opt-in required for pre-BIP-360 external Bitcoin L1 ingress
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
	if err := v.checkPinned(s.Scheme, s.CustodyPubKey); err != nil {
		return err
	}
	return VerifySignature(s.Scheme, s.CustodyPubKey, s.Digest(), v.Network, s.Signature)
}
