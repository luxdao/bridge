// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire"
)

// Witness is a parsed P2MR script-path witness (BIP-360 §Script Validation):
//
//	<stack elements...> <script> <control block> [annex]
type Witness struct {
	Stack        [][]byte // initial script stack
	Script       []byte
	ControlBlock []byte
	Annex        []byte // nil when absent; includes the 0x50 tag
}

// ParseWitness splits a witness into its P2MR parts.
func ParseWitness(w wire.TxWitness) (*Witness, error) {
	if len(w) < 2 {
		return nil, fmt.Errorf("%w: %d elements, need a script and a control block", ErrInvalidWitnessStack, len(w))
	}
	last := w[len(w)-1]
	isAnnex := len(last) > 0 && last[0] == AnnexTag
	if len(w) == 2 && isAnnex {
		return nil, fmt.Errorf("%w: annex leaves fewer than two elements", ErrInvalidWitnessStack)
	}
	out := &Witness{}
	if isAnnex {
		out.Annex = last
		w = w[:len(w)-1]
	}
	out.Script = w[len(w)-2]
	out.ControlBlock = w[len(w)-1]
	out.Stack = w[:len(w)-2]
	return out, nil
}

// NewChecksigLeaf returns the tapscript leaf `<32-byte x-only key> OP_CHECKSIG`,
// the single-key P2MR spend condition (BIP-360 §Transaction Size and Fees).
// It is signed with BIP-340 Schnorr.
func NewChecksigLeaf(xOnlyKey []byte) (Leaf, error) {
	if _, err := schnorr.ParsePubKey(xOnlyKey); err != nil {
		return Leaf{}, fmt.Errorf("%w: x-only key: %v", ErrInvalidPublicKey, err)
	}
	script := make([]byte, 0, 34)
	script = append(script, 0x20)
	script = append(script, xOnlyKey...)
	script = append(script, 0xac)
	return Leaf{Version: TapscriptLeafVersion, Script: script}, nil
}

// ChecksigKey returns the x-only key of a `<key> OP_CHECKSIG` tapscript leaf.
func (l Leaf) ChecksigKey() ([]byte, bool) {
	if l.Version != TapscriptLeafVersion || len(l.Script) != 34 || l.Script[0] != 0x20 || l.Script[33] != 0xac {
		return nil, false
	}
	return append([]byte(nil), l.Script[1:33]...), true
}

// splitSig separates a signature from its optional trailing hash type byte.
// As in BIP-341, an explicit 0x00 is invalid: SIGHASH_DEFAULT has no byte.
func splitSig(item []byte, sigLen int) ([]byte, SigHashType, error) {
	switch len(item) {
	case sigLen:
		return item, SigHashDefault, nil
	case sigLen + 1:
		ht := SigHashType(item[sigLen])
		if ht == SigHashDefault {
			return nil, 0, fmt.Errorf("%w: explicit 0x00 hash type byte", ErrInvalidSighashType)
		}
		if err := ht.Validate(); err != nil {
			return nil, 0, err
		}
		return item[:sigLen], ht, nil
	}
	return nil, 0, fmt.Errorf("%w: expected %d or %d bytes, got %d",
		ErrInvalidSignatureLength, sigLen, sigLen+1, len(item))
}

// BuildWitness assembles the witness that spends a signature leaf:
//
//	<signature [|| hash_type]> <leaf script> <control block>
func BuildWitness(sigBytes []byte, leaf Leaf, controlBlock []byte, hashType SigHashType) (wire.TxWitness, error) {
	if err := leaf.Validate(); err != nil {
		return nil, err
	}
	if err := hashType.ValidateStrictPQ(); err != nil {
		return nil, err
	}
	sigLen := schnorr.SignatureSize
	if _, ok := leaf.ChecksigKey(); !ok {
		scheme, _, err := leaf.PQ()
		if err != nil {
			return nil, err
		}
		sigLen = scheme.SignatureSize()
	}
	if len(sigBytes) != sigLen {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidSignatureLength, sigLen, len(sigBytes))
	}
	if len(controlBlock) < 1 || (len(controlBlock)-1)%32 != 0 || controlBlock[0] != leaf.ControlByte() {
		return nil, fmt.Errorf("%w: malformed control block (len=%d)", ErrInvalidControlBlock, len(controlBlock))
	}
	sigItem := append([]byte(nil), sigBytes...)
	if hashType != SigHashDefault {
		sigItem = append(sigItem, byte(hashType))
	}
	return wire.TxWitness{
		sigItem,
		append([]byte(nil), leaf.Script...),
		append([]byte(nil), controlBlock...),
	}, nil
}

// SignInput signs tx.TxIn[inputIdx] through the PQ signature leaf of signer
// and attaches the witness. controlBlock must commit that leaf into
// prevOuts[inputIdx]; pass nil when the leaf is the whole tree.
func SignInput(
	tx *wire.MsgTx,
	inputIdx int,
	prevOuts []PrevOutput,
	net Network,
	signer Signer,
	controlBlock []byte,
	hashType SigHashType,
) error {
	if signer == nil {
		return fmt.Errorf("%w: nil signer", ErrInvalidSignature)
	}
	if err := hashType.ValidateStrictPQ(); err != nil {
		return err
	}
	leaf, err := NewLeaf(signer.Scheme(), signer.PublicKey())
	if err != nil {
		return err
	}
	if controlBlock == nil {
		controlBlock = SingleLeafControlBlock(leaf)
	}
	if tx == nil || inputIdx < 0 || inputIdx >= len(tx.TxIn) || len(prevOuts) != len(tx.TxIn) {
		return fmt.Errorf("%w: invalid tx or input index %d", ErrInvalidTx, inputIdx)
	}
	program, err := ParseP2MRScriptPubKey(prevOuts[inputIdx].ScriptPubKey)
	if err != nil {
		return fmt.Errorf("input %d prevout: %w", inputIdx, err)
	}
	if err := VerifyControlBlock(leaf, controlBlock, program); err != nil {
		return fmt.Errorf("input %d commitment: %w", inputIdx, err)
	}
	leafHash, err := leaf.Hash()
	if err != nil {
		return err
	}
	sighash, err := SigHash(tx, inputIdx, prevOuts, leafHash, hashType, nil)
	if err != nil {
		return err
	}
	sigBytes, err := signer.Sign(sighash, net)
	if err != nil {
		return err
	}
	wit, err := BuildWitness(sigBytes, leaf, controlBlock, hashType)
	if err != nil {
		return err
	}
	// Native SegWit: the scriptSig is empty.
	tx.TxIn[inputIdx].SignatureScript = nil
	tx.TxIn[inputIdx].Witness = wit
	return nil
}

// Spend is a verified P2MR script-path spend.
type Spend struct {
	Leaf     Leaf
	HashType SigHashType
}

// VerifyInput verifies the P2MR script-path spend on tx.TxIn[inputIdx]:
// witness structure, control block, Merkle commitment to the witness
// program, and the leaf's signature over the BIP-342 message.
//
// It evaluates the two leaf forms this package signs: `<key> OP_CHECKSIG`
// tapscript leaves (BIP-340) and PQ signature leaves. Any other script is
// refused, including the leaf versions consensus would treat as success,
// because a spend nobody had to sign proves nothing about custody.
func VerifyInput(tx *wire.MsgTx, inputIdx int, prevOuts []PrevOutput, net Network) (Spend, error) {
	if tx == nil {
		return Spend{}, fmt.Errorf("%w: nil transaction", ErrInvalidTx)
	}
	if len(prevOuts) != len(tx.TxIn) {
		return Spend{}, fmt.Errorf("%w: prevOuts count %d != inputs count %d",
			ErrInvalidTx, len(prevOuts), len(tx.TxIn))
	}
	if inputIdx < 0 || inputIdx >= len(tx.TxIn) {
		return Spend{}, fmt.Errorf("%w: input index %d out of range", ErrInvalidTx, inputIdx)
	}
	program, err := ParseP2MRScriptPubKey(prevOuts[inputIdx].ScriptPubKey)
	if err != nil {
		return Spend{}, fmt.Errorf("input %d prevout: %w", inputIdx, err)
	}
	in := tx.TxIn[inputIdx]
	if len(in.SignatureScript) != 0 {
		return Spend{}, fmt.Errorf("%w: native SegWit input %d must have empty scriptSig",
			ErrInvalidWitnessStack, inputIdx)
	}
	// A lone Schnorr signature is a Taproot key-path witness. P2MR has no
	// key path; name the mistake.
	if len(in.Witness) == 1 && (len(in.Witness[0]) == 64 || len(in.Witness[0]) == 65) {
		return Spend{}, fmt.Errorf("%w: 1-item %d-byte Schnorr key-path witness on input %d",
			ErrClassicalKeyPathForbidden, len(in.Witness[0]), inputIdx)
	}
	wit, err := ParseWitness(in.Witness)
	if err != nil {
		return Spend{}, fmt.Errorf("input %d: %w", inputIdx, err)
	}
	leaf, leafHash, err := VerifyScriptPath(program, wit.Script, wit.ControlBlock)
	if err != nil {
		return Spend{}, fmt.Errorf("input %d control block: %w", inputIdx, err)
	}
	if len(wit.Stack) != 1 {
		return Spend{}, fmt.Errorf("%w: input %d signature leaf takes exactly one stack element, got %d",
			ErrInvalidWitnessStack, inputIdx, len(wit.Stack))
	}

	if key, ok := leaf.ChecksigKey(); ok {
		sigBytes, hashType, err := splitSig(wit.Stack[0], schnorr.SignatureSize)
		if err != nil {
			return Spend{}, fmt.Errorf("input %d: %w", inputIdx, err)
		}
		sighash, err := SigHash(tx, inputIdx, prevOuts, leafHash, hashType, wit.Annex)
		if err != nil {
			return Spend{}, fmt.Errorf("input %d sighash: %w", inputIdx, err)
		}
		pub, err := schnorr.ParsePubKey(key)
		if err != nil {
			return Spend{}, fmt.Errorf("%w: input %d x-only key: %v", ErrInvalidPublicKey, inputIdx, err)
		}
		sig, err := schnorr.ParseSignature(sigBytes)
		if err != nil || !sig.Verify(sighash[:], pub) {
			return Spend{}, fmt.Errorf("%w: input %d BIP-340", ErrInvalidSignature, inputIdx)
		}
		return Spend{Leaf: leaf, HashType: hashType}, nil
	}

	if leaf.Version != PQLeafVersion {
		return Spend{}, fmt.Errorf("%w: input %d leaf version 0x%02x script is not a signature leaf",
			ErrInvalidLeaf, inputIdx, leaf.Version)
	}
	scheme, pubKey, err := leaf.PQ()
	if err != nil {
		return Spend{}, fmt.Errorf("input %d leaf: %w", inputIdx, err)
	}
	sigBytes, hashType, err := splitSig(wit.Stack[0], scheme.SignatureSize())
	if err != nil {
		return Spend{}, fmt.Errorf("input %d: %w", inputIdx, err)
	}
	sighash, err := SigHash(tx, inputIdx, prevOuts, leafHash, hashType, wit.Annex)
	if err != nil {
		return Spend{}, fmt.Errorf("input %d sighash: %w", inputIdx, err)
	}
	if err := VerifySignature(scheme, pubKey, sighash, net, sigBytes); err != nil {
		return Spend{}, fmt.Errorf("input %d signature: %w", inputIdx, err)
	}
	return Spend{Leaf: leaf, HashType: hashType}, nil
}

// maxMoney is the Bitcoin supply cap in satoshis (consensus MAX_MONEY). No
// value or sum of values in a valid transaction exceeds it, which also keeps
// the totals below far from int64 overflow.
const maxMoney int64 = 21_000_000 * 100_000_000

// VerifyStrictPQTx verifies a strict-PQ custody transaction: every input is
// spent through a PQ signature leaf with a hash type that commits to the
// whole transaction and no annex, every output is P2MR, and outputs do not
// exceed inputs.
func VerifyStrictPQTx(tx *wire.MsgTx, prevOuts []PrevOutput, net Network) error {
	if tx == nil {
		return fmt.Errorf("%w: nil transaction", ErrInvalidTx)
	}
	if len(tx.TxIn) == 0 || len(tx.TxOut) == 0 {
		return fmt.Errorf("%w: transaction must have at least one input and output", ErrInvalidTx)
	}
	if len(prevOuts) != len(tx.TxIn) {
		return fmt.Errorf("%w: prevOuts count %d != inputs count %d",
			ErrInvalidTx, len(prevOuts), len(tx.TxIn))
	}

	var totalIn, totalOut int64
	for i, po := range prevOuts {
		if po.Value < 0 || po.Value > maxMoney {
			return fmt.Errorf("%w: input value out of range at %d", ErrInvalidTx, i)
		}
		if totalIn += po.Value; totalIn > maxMoney {
			return fmt.Errorf("%w: input total out of range", ErrInvalidTx)
		}
	}
	for i, out := range tx.TxOut {
		if out.Value < 0 || out.Value > maxMoney {
			return fmt.Errorf("%w: output value out of range at %d", ErrInvalidTx, i)
		}
		if _, err := ParseP2MRScriptPubKey(out.PkScript); err != nil {
			return fmt.Errorf("output %d: %w", i, err)
		}
		if totalOut += out.Value; totalOut > maxMoney {
			return fmt.Errorf("%w: output total out of range", ErrInvalidTx)
		}
	}
	if totalOut > totalIn {
		return fmt.Errorf("%w: outputs (%d sat) exceed inputs (%d sat)", ErrInvalidTx, totalOut, totalIn)
	}

	for i := range tx.TxIn {
		spend, err := VerifyInput(tx, i, prevOuts, net)
		if err != nil {
			return err
		}
		if spend.Leaf.Version != PQLeafVersion {
			return fmt.Errorf("%w: input %d spent through a classical leaf", ErrClassicalScriptRejected, i)
		}
		if err := spend.HashType.ValidateStrictPQ(); err != nil {
			return fmt.Errorf("input %d: %w", i, err)
		}
		if n := len(tx.TxIn[i].Witness); n != 3 {
			return fmt.Errorf("%w: input %d carries an annex", ErrInvalidWitnessStack, i)
		}
	}
	return nil
}
