// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/btcsuite/btcd/wire"
)

// SigHashType selects which transaction fields a signature commits to
// (BIP-341 §Common signature message).
type SigHashType byte

const (
	SigHashDefault      SigHashType = 0x00
	SigHashAll          SigHashType = 0x01
	SigHashNone         SigHashType = 0x02
	SigHashSingle       SigHashType = 0x03
	SigHashAnyOneCanPay SigHashType = 0x80
)

// Validate reports whether h is one of the hash types BIP-341 defines:
// 0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83.
func (h SigHashType) Validate() error {
	switch h {
	case SigHashDefault, SigHashAll, SigHashNone, SigHashSingle,
		SigHashAnyOneCanPay | SigHashAll, SigHashAnyOneCanPay | SigHashNone, SigHashAnyOneCanPay | SigHashSingle:
		return nil
	}
	return fmt.Errorf("%w: 0x%02x is not a defined hash type", ErrInvalidSighashType, byte(h))
}

// ValidateStrictPQ reports whether h is permitted for bridge custody. Only
// the modes that commit to every input and every output are: SIGHASH_NONE,
// SIGHASH_SINGLE and ANYONECANPAY let a third party rewrite the release.
func (h SigHashType) ValidateStrictPQ() error {
	if h == SigHashDefault || h == SigHashAll {
		return nil
	}
	return fmt.Errorf("%w: 0x%02x (only SigHashDefault=0x00 and SigHashAll=0x01 allowed)", ErrInvalidSighashType, byte(h))
}

// PrevOutput is the UTXO spent by one transaction input. Every prevout's
// amount and scriptPubKey are committed into the signature message, so a
// signer cannot be misled about fees or script types.
type PrevOutput struct {
	Value        int64
	ScriptPubKey []byte
}

// SigMsg builds the message a P2MR script-path signature commits to. BIP-360
// §Common Signature Message Construction makes it exactly the BIP-342
// message:
//
//	0x00 || SigMsg(hash_type, ext_flag=1) || tapleaf_hash || key_version(0x00) || codesep_pos(0xffffffff)
//
// annex is the witness annex including its 0x50 tag, or nil.
func SigMsg(
	tx *wire.MsgTx,
	inputIdx int,
	prevOuts []PrevOutput,
	leafHash [32]byte,
	hashType SigHashType,
	annex []byte,
) ([]byte, error) {
	if tx == nil {
		return nil, fmt.Errorf("%w: nil transaction", ErrInvalidTx)
	}
	if len(tx.TxIn) == 0 {
		return nil, fmt.Errorf("%w: transaction has no inputs", ErrInvalidTx)
	}
	if len(tx.TxOut) == 0 {
		return nil, fmt.Errorf("%w: transaction has no outputs", ErrInvalidTx)
	}
	if len(prevOuts) != len(tx.TxIn) {
		return nil, fmt.Errorf("%w: prevOuts count %d != inputs count %d",
			ErrInvalidTx, len(prevOuts), len(tx.TxIn))
	}
	if inputIdx < 0 || inputIdx >= len(tx.TxIn) {
		return nil, fmt.Errorf("%w: input index %d out of range [0,%d)", ErrInvalidTx, inputIdx, len(tx.TxIn))
	}
	if err := hashType.Validate(); err != nil {
		return nil, err
	}
	if _, err := ParseP2MRScriptPubKey(prevOuts[inputIdx].ScriptPubKey); err != nil {
		return nil, fmt.Errorf("input %d prevout: %w", inputIdx, err)
	}
	for i, po := range prevOuts {
		if po.Value < 0 {
			return nil, fmt.Errorf("%w: negative prevout value at input %d", ErrInvalidTx, i)
		}
		if len(po.ScriptPubKey) == 0 {
			return nil, fmt.Errorf("%w: empty prevout scriptPubKey at input %d", ErrInvalidTx, i)
		}
	}
	for i, out := range tx.TxOut {
		if out.Value < 0 {
			return nil, fmt.Errorf("%w: negative output value at %d", ErrInvalidTx, i)
		}
	}
	if len(annex) > 0 && annex[0] != AnnexTag {
		return nil, fmt.Errorf("%w: annex must start with 0x%02x", ErrInvalidWitnessStack, AnnexTag)
	}

	anyoneCanPay := hashType&SigHashAnyOneCanPay != 0
	outType := hashType & 0x03
	if outType == SigHashSingle && inputIdx >= len(tx.TxOut) {
		return nil, fmt.Errorf("%w: SIGHASH_SINGLE on input %d with %d outputs",
			ErrInvalidSighashType, inputIdx, len(tx.TxOut))
	}

	var msg bytes.Buffer
	msg.WriteByte(0x00) // sighash epoch
	msg.WriteByte(byte(hashType))
	putU32(&msg, uint32(tx.Version))
	putU32(&msg, tx.LockTime)

	if !anyoneCanPay {
		var prevouts, amounts, scripts, sequences bytes.Buffer
		for i, in := range tx.TxIn {
			prevouts.Write(in.PreviousOutPoint.Hash[:])
			putU32(&prevouts, in.PreviousOutPoint.Index)
			putU64(&amounts, uint64(prevOuts[i].Value))
			putVarBytes(&scripts, prevOuts[i].ScriptPubKey)
			putU32(&sequences, in.Sequence)
		}
		for _, b := range []*bytes.Buffer{&prevouts, &amounts, &scripts, &sequences} {
			sum := sha256.Sum256(b.Bytes())
			msg.Write(sum[:])
		}
	}
	if outType != SigHashNone && outType != SigHashSingle {
		var outs bytes.Buffer
		for _, out := range tx.TxOut {
			putTxOut(&outs, out)
		}
		sum := sha256.Sum256(outs.Bytes())
		msg.Write(sum[:])
	}

	spendType := byte(0x02) // ext_flag = 1: script path
	if len(annex) > 0 {
		spendType |= 0x01
	}
	msg.WriteByte(spendType)

	if anyoneCanPay {
		in := tx.TxIn[inputIdx]
		msg.Write(in.PreviousOutPoint.Hash[:])
		putU32(&msg, in.PreviousOutPoint.Index)
		putU64(&msg, uint64(prevOuts[inputIdx].Value))
		putVarBytes(&msg, prevOuts[inputIdx].ScriptPubKey)
		putU32(&msg, in.Sequence)
	} else {
		putU32(&msg, uint32(inputIdx))
	}
	if len(annex) > 0 {
		var a bytes.Buffer
		putVarBytes(&a, annex)
		sum := sha256.Sum256(a.Bytes())
		msg.Write(sum[:])
	}
	if outType == SigHashSingle {
		var o bytes.Buffer
		putTxOut(&o, tx.TxOut[inputIdx])
		sum := sha256.Sum256(o.Bytes())
		msg.Write(sum[:])
	}

	// BIP-342 extension.
	msg.Write(leafHash[:])
	msg.WriteByte(0x00)      // key_version
	putU32(&msg, 0xffffffff) // codesep_pos: no OP_CODESEPARATOR executed
	return msg.Bytes(), nil
}

// SigHash is hash_TapSighash over SigMsg: the 32-byte digest signed by a
// P2MR script-path spend.
func SigHash(
	tx *wire.MsgTx,
	inputIdx int,
	prevOuts []PrevOutput,
	leafHash [32]byte,
	hashType SigHashType,
	annex []byte,
) ([32]byte, error) {
	msg, err := SigMsg(tx, inputIdx, prevOuts, leafHash, hashType, annex)
	if err != nil {
		return [32]byte{}, err
	}
	return TaggedHash(TagTapSighash, msg), nil
}

func putU32(b *bytes.Buffer, v uint32) {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], v)
	b.Write(buf[:])
}

func putU64(b *bytes.Buffer, v uint64) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], v)
	b.Write(buf[:])
}

func putVarBytes(b *bytes.Buffer, p []byte) {
	var cs [9]byte
	n := encodeCompactSize(cs[:], uint64(len(p)))
	b.Write(cs[:n])
	b.Write(p)
}

func putTxOut(b *bytes.Buffer, out *wire.TxOut) {
	putU64(b, uint64(out.Value))
	putVarBytes(b, out.PkScript)
}
