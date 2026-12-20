// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txassembler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"

	"lux.network/bridge/internal/pqbtc"
)

// btc_pq.go: assembler for strict-PQ Bitcoin transactions over BIP-360 P2MR.
//
// Scope:
//   - Every input spends a P2MR output (`OP_2 OP_PUSHBYTES_32 <root>`) through
//     a PQ signature leaf, and every output pays a P2MR address (`bc1z...` /
//     `tb1z...` / `bcrt1z...`).
//   - PreSign refuses unless spec.Rules marks both P2MR and PQ signature
//     leaves as consensus-enforced. Bitcoin mainnet enforces neither, so this
//     assembler serves Lux/Hanzo/Zoo PQ-BTC networks; btc.go is the release
//     path for Bitcoin L1.
//   - Finalize attaches Pulsar ML-DSA-65/87 or Magnetar SLH-DSA witnesses and
//     runs pqbtc.VerifyStrictPQTx before returning raw wire bytes and txid.

const (
	// pqBTCDustLimitSat is the conservative dust floor for P2MR outputs.
	pqBTCDustLimitSat int64 = 546

	// pqBTCDefaultFeeRateSatPerVB is the fallback feerate when no fee estimator
	// is supplied.
	pqBTCDefaultFeeRateSatPerVB int64 = 10
)

// PQBTCUTXO represents one unspent P2MR output available for spending.
type PQBTCUTXO struct {
	TxID     string
	Vout     uint32
	Value    int64
	PKScript []byte
}

// PQBTCReleaseSpec describes a strict-PQ Bitcoin release transaction.
type PQBTCReleaseSpec struct {
	Network        pqbtc.Network
	Rules          pqbtc.Rules // what the chain enforces; the zero value refuses every release
	FromAddress    string      // P2MR (`bc1z...`/`tb1z...`/`bcrt1z...`)
	ToAddress      string      // P2MR (`bc1z...`/`tb1z...`/`bcrt1z...`)
	ValueSat       int64
	Scheme         pqbtc.Scheme
	FromPubKey     []byte // Exact FIPS 204 (Pulsar) or FIPS 205 (Magnetar) pubkey
	ControlBlock   []byte // Optional Merkle control block; defaults to the single-leaf block
	UTXOs          []PQBTCUTXO
	FeeRateSatPerV int64 // Optional; defaults to pqBTCDefaultFeeRateSatPerVB
	HashType       pqbtc.SigHashType
}

// UnsignedPQBTCTx holds the unsigned wire transaction and per-input BIP-342
// sighashes ready for threshold Pulsar (ML-DSA-65/87) or Magnetar (SLH-DSA)
// signing.
type UnsignedPQBTCTx struct {
	Network         pqbtc.Network
	MsgTx           *wire.MsgTx
	PrevOuts        []pqbtc.PrevOutput
	Leaf            pqbtc.Leaf
	ControlBlock    []byte
	HashType        pqbtc.SigHashType
	Sighashes       [][32]byte
	FeeSat          int64
	FeeRateSatPerVB int64
	ChangeSat       int64
}

// PQBTCAssembler builds, pre-signs, and finalizes strict-PQ P2MR Bitcoin
// transactions.
type PQBTCAssembler struct{}

// NewPQBTCAssembler returns a stateless, concurrency-safe PQBTCAssembler.
func NewPQBTCAssembler() *PQBTCAssembler {
	return &PQBTCAssembler{}
}

// PreSign validates all inputs and outputs as P2MR (rejecting classical
// P2TR/P2WPKH/P2PKH addresses and scripts), requires spec.Rules to enforce
// P2MR and PQ signature leaves, selects UTXOs, computes witness-discounted
// fees sized for the PQ signature scheme, and returns the unsigned
// transaction plus one BIP-342 sighash per input.
func (a *PQBTCAssembler) PreSign(_ context.Context, spec PQBTCReleaseSpec) (*UnsignedPQBTCTx, [][32]byte, error) {
	if _, err := spec.Network.HRP(); err != nil {
		return nil, nil, err
	}
	if spec.ValueSat < pqBTCDustLimitSat {
		return nil, nil, fmt.Errorf("pqbtc assembler: output value %d sat below dust limit %d",
			spec.ValueSat, pqBTCDustLimitSat)
	}
	fromAddr, err := pqbtc.DecodeAddressForNetwork(spec.FromAddress, spec.Network)
	if err != nil {
		return nil, nil, fmt.Errorf("pqbtc assembler: from address: %w", err)
	}
	toAddr, err := pqbtc.DecodeAddressForNetwork(spec.ToAddress, spec.Network)
	if err != nil {
		return nil, nil, fmt.Errorf("pqbtc assembler: to address: %w", err)
	}
	if err := spec.Rules.CheckSpend(fromAddr.ScriptPubKey()); err != nil {
		return nil, nil, fmt.Errorf("pqbtc assembler: from address: %w", err)
	}
	if !spec.Rules.PQLeaf {
		return nil, nil, fmt.Errorf("pqbtc assembler: %w: PQ signature leaves", pqbtc.ErrNotEnforced)
	}
	if err := spec.Rules.CheckDestination(toAddr.ScriptPubKey()); err != nil {
		return nil, nil, fmt.Errorf("pqbtc assembler: to address: %w", err)
	}
	leaf, err := pqbtc.NewLeaf(spec.Scheme, spec.FromPubKey)
	if err != nil {
		return nil, nil, fmt.Errorf("pqbtc assembler: signing leaf: %w", err)
	}
	cb := spec.ControlBlock
	if len(cb) == 0 {
		cb = pqbtc.SingleLeafControlBlock(leaf)
	}
	leafHash, err := leaf.Hash()
	if err != nil {
		return nil, nil, err
	}
	if err := pqbtc.VerifyControlBlock(leaf, cb, fromAddr.Program); err != nil {
		return nil, nil, fmt.Errorf("pqbtc assembler: from pubkey/control block does not match from address: %w", err)
	}
	hashType := spec.HashType
	if err := hashType.ValidateStrictPQ(); err != nil {
		return nil, nil, err
	}
	if len(spec.UTXOs) == 0 {
		return nil, nil, errors.New("pqbtc assembler: no UTXOs supplied")
	}

	feeRate := spec.FeeRateSatPerV
	if feeRate <= 0 {
		feeRate = pqBTCDefaultFeeRateSatPerVB
	}

	fromScript := fromAddr.ScriptPubKey()
	toScript := toAddr.ScriptPubKey()

	// Validate every candidate UTXO is P2MR and sort largest-first.
	candidates := make([]PQBTCUTXO, 0, len(spec.UTXOs))
	for i, u := range spec.UTXOs {
		if u.Value <= 0 {
			continue
		}
		pkScript := u.PKScript
		if len(pkScript) == 0 {
			pkScript = fromScript
		}
		if _, err := pqbtc.ParseP2MRScriptPubKey(pkScript); err != nil {
			return nil, nil, fmt.Errorf("pqbtc assembler: utxo[%d]: %w", i, err)
		}
		if !bytes.Equal(pkScript, fromScript) {
			return nil, nil, fmt.Errorf("pqbtc assembler: utxo[%d] scriptPubKey does not belong to %s", i, spec.FromAddress)
		}
		uCopy := u
		uCopy.PKScript = append([]byte(nil), pkScript...)
		candidates = append(candidates, uCopy)
	}
	if len(candidates) == 0 {
		return nil, nil, errors.New("pqbtc assembler: no spendable positive P2MR UTXOs")
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Value > candidates[j].Value
	})

	// Estimate per-input witness weight (SegWit 1/4 witness discount: 1 vB per 4 witness bytes).
	// Base input = 41 bytes (164 WU). Witness = sig (+ hash type) + leaf script
	// (scheme id + pubkey) + control block + length prefixes.
	witnessBytesPerInput := spec.Scheme.SignatureSize() + 1 + 1 + spec.Scheme.PublicKeySize() + len(cb) + 16
	vbytesPerInput := int64(41 + (witnessBytesPerInput+3)/4)
	// Base tx overhead (~11 vB) + each P2MR output (8B value + 1B len + 34B script = 43 vB).
	baseVBytes := int64(11)
	vbytesPerOutput := int64(43)

	var selected []PQBTCUTXO
	var totalIn int64
	var feeSat int64
	var changeSat int64
	for _, u := range candidates {
		selected = append(selected, u)
		totalIn += u.Value
		// Estimate fee with 2 outputs (recipient + change).
		estVBytes := baseVBytes + int64(len(selected))*vbytesPerInput + 2*vbytesPerOutput
		feeTwoOut := estVBytes * feeRate
		if totalIn >= spec.ValueSat+feeTwoOut {
			rem := totalIn - spec.ValueSat - feeTwoOut
			if rem >= pqBTCDustLimitSat {
				feeSat = feeTwoOut
				changeSat = rem
				break
			}
			// Fold sub-dust remainder into fee (single-output tx).
			feeOneOut := (baseVBytes + int64(len(selected))*vbytesPerInput + vbytesPerOutput) * feeRate
			if totalIn >= spec.ValueSat+feeOneOut {
				feeSat = totalIn - spec.ValueSat
				changeSat = 0
				break
			}
		}
	}
	if feeSat == 0 {
		return nil, nil, fmt.Errorf("pqbtc assembler: insufficient confirmed P2MR balance (%d sat) for %d sat + fee",
			totalIn, spec.ValueSat)
	}

	msgTx := wire.NewMsgTx(2)
	prevOuts := make([]pqbtc.PrevOutput, len(selected))
	for i, u := range selected {
		txHash, err := chainhash.NewHashFromStr(u.TxID)
		if err != nil {
			return nil, nil, fmt.Errorf("pqbtc assembler: utxo[%d] txid %q: %w", i, u.TxID, err)
		}
		txIn := wire.NewTxIn(wire.NewOutPoint(txHash, u.Vout), nil, nil)
		txIn.Sequence = 0xfffffffd // opt-in RBF
		msgTx.AddTxIn(txIn)
		prevOuts[i] = pqbtc.PrevOutput{
			Value:        u.Value,
			ScriptPubKey: u.PKScript,
		}
	}
	msgTx.AddTxOut(wire.NewTxOut(spec.ValueSat, toScript))
	if changeSat >= pqBTCDustLimitSat {
		msgTx.AddTxOut(wire.NewTxOut(changeSat, fromScript))
	}

	sighashes := make([][32]byte, len(selected))
	for i := range selected {
		sh, err := pqbtc.SigHash(msgTx, i, prevOuts, leafHash, hashType, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("pqbtc assembler: sighash input %d: %w", i, err)
		}
		sighashes[i] = sh
	}

	unsigned := &UnsignedPQBTCTx{
		Network:         spec.Network,
		MsgTx:           msgTx,
		PrevOuts:        prevOuts,
		Leaf:            leaf,
		ControlBlock:    append([]byte(nil), cb...),
		HashType:        hashType,
		Sighashes:       sighashes,
		FeeSat:          feeSat,
		FeeRateSatPerVB: feeRate,
		ChangeSat:       changeSat,
	}
	return unsigned, sighashes, nil
}

// Finalize attaches one Pulsar ML-DSA or Magnetar SLH-DSA signature per input,
// performs full cryptographic verification via pqbtc.VerifyStrictPQTx (ensuring
// no invalid or tampered transaction can ever be emitted), and returns the
// serialized wire transaction bytes alongside its canonical big-endian txid.
func (a *PQBTCAssembler) Finalize(unsigned *UnsignedPQBTCTx, signatures [][]byte) ([]byte, string, error) {
	if unsigned == nil || unsigned.MsgTx == nil {
		return nil, "", errors.New("pqbtc assembler: nil unsigned tx")
	}
	if len(signatures) != len(unsigned.MsgTx.TxIn) {
		return nil, "", fmt.Errorf("pqbtc assembler: got %d signatures for %d inputs",
			len(signatures), len(unsigned.MsgTx.TxIn))
	}

	txCopy := unsigned.MsgTx.Copy()
	for i, sig := range signatures {
		wit, err := pqbtc.BuildWitness(sig, unsigned.Leaf, unsigned.ControlBlock, unsigned.HashType)
		if err != nil {
			return nil, "", fmt.Errorf("pqbtc assembler: witness input %d: %w", i, err)
		}
		txCopy.TxIn[i].SignatureScript = nil
		txCopy.TxIn[i].Witness = wit
	}

	// Self-verify every input witness + strict-PQ outputs before serialization.
	if err := pqbtc.VerifyStrictPQTx(txCopy, unsigned.PrevOuts, unsigned.Network); err != nil {
		return nil, "", fmt.Errorf("pqbtc assembler: self-verify failed: %w", err)
	}

	var buf bytes.Buffer
	if err := txCopy.Serialize(&buf); err != nil {
		return nil, "", fmt.Errorf("pqbtc assembler: serialize tx: %w", err)
	}
	return buf.Bytes(), txCopy.TxHash().String(), nil
}
