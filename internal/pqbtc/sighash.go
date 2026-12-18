// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/btcsuite/btcd/wire"
)

// SigHashType selects which transaction fields a BIP-360 PQ signature commits to.
type SigHashType byte

const (
	// SigHashDefault commits to all inputs (outpoints, amounts, scriptPubKeys,
	// sequences) and all outputs, matching BIP-341 SIGHASH_DEFAULT semantics.
	SigHashDefault SigHashType = 0x00

	// SigHashAll commits to all inputs and all outputs explicitly.
	SigHashAll SigHashType = 0x01
)

// ValidateStrictPQ reports whether h is permitted under strict-PQ bridge rules.
// Malleable modes (SIGHASH_NONE, SIGHASH_SINGLE, ANYONECANPAY) are refused.
func (h SigHashType) ValidateStrictPQ() error {
	if h == SigHashDefault || h == SigHashAll {
		return nil
	}
	return fmt.Errorf("%w: 0x%02x (only SigHashDefault=0x00 and SigHashAll=0x01 allowed)", ErrInvalidSighashType, byte(h))
}

// PrevOutput describes the spent UTXO for one transaction input. Every prevout's
// amount and ScriptPubKey are committed into the BIP-360 PQ sighash so signers
// cannot be tricked about input fees or script types.
type PrevOutput struct {
	Value        int64
	ScriptPubKey []byte
}

// CalcPQSigHash computes the deterministic BIP-341-style tagged PQ sighash for
// spending input inputIdx of tx under BIP-360 P2QRH.
//
// Preimage layout (all integers little-endian):
//
//	epoch(0x00)
//	|| hash_type(1B)
//	|| nVersion(4B)
//	|| nLockTime(4B)
//	|| sha_prevouts(32B)
//	|| sha_amounts(32B)
//	|| sha_scriptpubkeys(32B)
//	|| sha_sequences(32B)
//	|| sha_outputs(32B)
//	|| spend_type(1B = 0x02, P2QRH script-commitment only — never key-path 0x00)
//	|| input_index(4B)
//	|| leaf_hash(32B)
//	|| key_version(1B = 0x00)
//	|| codesep_pos(4B = 0xFFFFFFFF)
//
// The final digest is TaggedHash("BIP360/PQSigHash", preimage).
func CalcPQSigHash(
	tx *wire.MsgTx,
	inputIdx int,
	prevOuts []PrevOutput,
	leafHash [32]byte,
	hashType SigHashType,
) ([32]byte, error) {
	var zero [32]byte
	if tx == nil {
		return zero, fmt.Errorf("%w: nil transaction", ErrInvalidTx)
	}
	if len(tx.TxIn) == 0 {
		return zero, fmt.Errorf("%w: transaction has no inputs", ErrInvalidTx)
	}
	if len(tx.TxOut) == 0 {
		return zero, fmt.Errorf("%w: transaction has no outputs", ErrInvalidTx)
	}
	if len(prevOuts) != len(tx.TxIn) {
		return zero, fmt.Errorf("%w: prevOuts count %d != inputs count %d",
			ErrInvalidTx, len(prevOuts), len(tx.TxIn))
	}
	if inputIdx < 0 || inputIdx >= len(tx.TxIn) {
		return zero, fmt.Errorf("%w: input index %d out of range [0,%d)", ErrInvalidTx, inputIdx, len(tx.TxIn))
	}
	if err := hashType.ValidateStrictPQ(); err != nil {
		return zero, err
	}
	// Require the spent input's prevout to be a strict BIP-360 P2QRH script.
	if _, err := ParseP2QRHScriptPubKey(prevOuts[inputIdx].ScriptPubKey); err != nil {
		return zero, fmt.Errorf("input %d prevout: %w", inputIdx, err)
	}
	for i, po := range prevOuts {
		if po.Value < 0 {
			return zero, fmt.Errorf("%w: negative prevout value at input %d", ErrInvalidTx, i)
		}
		if len(po.ScriptPubKey) == 0 {
			return zero, fmt.Errorf("%w: empty prevout scriptPubKey at input %d", ErrInvalidTx, i)
		}
	}

	// 1. sha_prevouts
	hPrevouts := sha256.New()
	var buf4 [4]byte
	for _, in := range tx.TxIn {
		hPrevouts.Write(in.PreviousOutPoint.Hash[:])
		binary.LittleEndian.PutUint32(buf4[:], in.PreviousOutPoint.Index)
		hPrevouts.Write(buf4[:])
	}
	shaPrevouts := hPrevouts.Sum(nil)

	// 2. sha_amounts
	hAmounts := sha256.New()
	var buf8 [8]byte
	for _, po := range prevOuts {
		binary.LittleEndian.PutUint64(buf8[:], uint64(po.Value))
		hAmounts.Write(buf8[:])
	}
	shaAmounts := hAmounts.Sum(nil)

	// 3. sha_scriptpubkeys
	hScripts := sha256.New()
	var cs [9]byte
	for _, po := range prevOuts {
		n := encodeCompactSize(cs[:], uint64(len(po.ScriptPubKey)))
		hScripts.Write(cs[:n])
		hScripts.Write(po.ScriptPubKey)
	}
	shaScripts := hScripts.Sum(nil)

	// 4. sha_sequences
	hSeq := sha256.New()
	for _, in := range tx.TxIn {
		binary.LittleEndian.PutUint32(buf4[:], in.Sequence)
		hSeq.Write(buf4[:])
	}
	shaSeq := hSeq.Sum(nil)

	// 5. sha_outputs
	hOuts := sha256.New()
	for _, out := range tx.TxOut {
		if out.Value < 0 {
			return zero, fmt.Errorf("%w: negative output value", ErrInvalidTx)
		}
		binary.LittleEndian.PutUint64(buf8[:], uint64(out.Value))
		hOuts.Write(buf8[:])
		n := encodeCompactSize(cs[:], uint64(len(out.PkScript)))
		hOuts.Write(cs[:n])
		hOuts.Write(out.PkScript)
	}
	shaOuts := hOuts.Sum(nil)

	// Assemble preimage:
	//   epoch(1) + hashType(1) + version(4) + lockTime(4)
	//   + 5*32 (160) + spendType(1) + inputIdx(4)
	//   + leafHash(32) + keyVersion(1) + codesepPos(4) = 212 bytes
	var preimage [212]byte
	off := 0
	preimage[off] = 0x00 // epoch
	off++
	preimage[off] = byte(hashType)
	off++
	binary.LittleEndian.PutUint32(preimage[off:off+4], uint32(tx.Version))
	off += 4
	binary.LittleEndian.PutUint32(preimage[off:off+4], tx.LockTime)
	off += 4
	copy(preimage[off:off+32], shaPrevouts)
	off += 32
	copy(preimage[off:off+32], shaAmounts)
	off += 32
	copy(preimage[off:off+32], shaScripts)
	off += 32
	copy(preimage[off:off+32], shaSeq)
	off += 32
	copy(preimage[off:off+32], shaOuts)
	off += 32
	preimage[off] = 0x02 // spend_type: P2QRH script-commitment path only (bit 1 set, no classical key-path)
	off++
	binary.LittleEndian.PutUint32(preimage[off:off+4], uint32(inputIdx))
	off += 4
	copy(preimage[off:off+32], leafHash[:])
	off += 32
	preimage[off] = 0x00 // key_version
	off++
	binary.LittleEndian.PutUint32(preimage[off:off+4], 0xffffffff) // codesep_pos

	return TaggedHash(TagPQSigHash, preimage[:]), nil
}
