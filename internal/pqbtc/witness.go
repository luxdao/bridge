// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"fmt"

	"github.com/btcsuite/btcd/wire"
)

// P2QRHWitnessItemCount is the exact number of witness stack items required to
// spend a BIP-360 P2QRH output:
//
//	witness[0]: PQ signature bytes (optionally suffixed with 1-byte non-default SigHashType)
//	witness[1]: PQ public key bytes (exact FIPS 204 / FIPS 205 length)
//	witness[2]: 2-byte P2QRH leaf descriptor [0xC4, scheme_id]
//	witness[3]: P2QRH control block [0xC4, sibling_0(32B)...] (ZERO classical internal pubkey)
const P2QRHWitnessItemCount = 4

// BuildWitness constructs a canonical 4-item BIP-360 P2QRH witness stack.
func BuildWitness(sigBytes []byte, leaf Leaf, controlBlock []byte, hashType SigHashType) (wire.TxWitness, error) {
	if err := leaf.Validate(); err != nil {
		return nil, err
	}
	if err := hashType.ValidateStrictPQ(); err != nil {
		return nil, err
	}
	if len(sigBytes) != leaf.Scheme.SignatureSize() {
		return nil, fmt.Errorf("%w: scheme %s expects %d bytes, got %d",
			ErrInvalidSignatureLength, leaf.Scheme, leaf.Scheme.SignatureSize(), len(sigBytes))
	}
	if len(controlBlock) < 1 || controlBlock[0] != P2QRHLeafVersion || (len(controlBlock)-1)%32 != 0 {
		return nil, fmt.Errorf("%w: malformed control block (len=%d)", ErrInvalidControlBlock, len(controlBlock))
	}
	desc, err := leaf.Descriptor()
	if err != nil {
		return nil, err
	}

	var sigItem []byte
	if hashType == SigHashDefault {
		sigItem = make([]byte, len(sigBytes))
		copy(sigItem, sigBytes)
	} else {
		sigItem = make([]byte, len(sigBytes)+1)
		copy(sigItem, sigBytes)
		sigItem[len(sigBytes)] = byte(hashType)
	}

	pkItem := make([]byte, len(leaf.PubKey))
	copy(pkItem, leaf.PubKey)
	cbItem := make([]byte, len(controlBlock))
	copy(cbItem, controlBlock)

	return wire.TxWitness{sigItem, pkItem, desc, cbItem}, nil
}

// SignInput computes the deterministic BIP-360 PQ sighash for tx.TxIn[inputIdx],
// signs it with signer (Pulsar ML-DSA or Magnetar SLH-DSA), verifies that the
// leaf + controlBlock match prevOuts[inputIdx].ScriptPubKey, and attaches the
// resulting 4-item P2QRH witness stack to tx.TxIn[inputIdx].Witness.
//
// Pass controlBlock == nil for single-leaf P2QRH commitments.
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
	leaf, err := NewLeaf(signer.Scheme(), signer.PublicKey())
	if err != nil {
		return err
	}
	if controlBlock == nil {
		controlBlock = SingleLeafControlBlock()
	}
	if tx == nil || inputIdx < 0 || inputIdx >= len(tx.TxIn) || len(prevOuts) != len(tx.TxIn) {
		return fmt.Errorf("%w: invalid tx or input index %d", ErrInvalidTx, inputIdx)
	}
	expectedProg, err := ParseP2QRHScriptPubKey(prevOuts[inputIdx].ScriptPubKey)
	if err != nil {
		return fmt.Errorf("input %d prevout: %w", inputIdx, err)
	}
	leafHash, err := leaf.Hash()
	if err != nil {
		return err
	}
	if err := VerifyControlBlock(leafHash, controlBlock, expectedProg); err != nil {
		return fmt.Errorf("input %d commitment: %w", inputIdx, err)
	}

	sighash, err := CalcPQSigHash(tx, inputIdx, prevOuts, leafHash, hashType)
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
	// BIP-360 P2QRH spends carry empty ScriptSig (native SegWit v3).
	tx.TxIn[inputIdx].SignatureScript = nil
	tx.TxIn[inputIdx].Witness = wit
	return nil
}

// VerifyInputWitness fully verifies a BIP-360 P2QRH witness stack on
// tx.TxIn[inputIdx] against prevOuts[inputIdx]:
//  1. Enforces prevout ScriptPubKey is strict BIP-360 P2QRH (OP_3 OP_DATA_32 <32B>);
//     explicitly rejects P2TR key-path, P2WPKH, P2WSH, P2PKH, P2SH.
//  2. Enforces empty ScriptSig and 4-item P2QRH witness stack; explicitly
//     rejects 1-item Taproot/Schnorr key-path witness stacks!
//  3. Parses leaf descriptor (0xC4, strict-PQ scheme) and reconstructs leaf hash.
//  4. Verifies Merkle control block proof against the 32-byte witness program.
//  5. Recomputes deterministic BIP-360 PQ sighash over all inputs/outputs/amounts.
//  6. Verifies the FIPS 204 (Pulsar ML-DSA) or FIPS 205 (Magnetar SLH-DSA)
//     signature bound to the network domain context.
func VerifyInputWitness(tx *wire.MsgTx, inputIdx int, prevOuts []PrevOutput, net Network) error {
	if tx == nil {
		return fmt.Errorf("%w: nil transaction", ErrInvalidTx)
	}
	if len(prevOuts) != len(tx.TxIn) {
		return fmt.Errorf("%w: prevOuts count %d != inputs count %d",
			ErrInvalidTx, len(prevOuts), len(tx.TxIn))
	}
	if inputIdx < 0 || inputIdx >= len(tx.TxIn) {
		return fmt.Errorf("%w: input index %d out of range", ErrInvalidTx, inputIdx)
	}

	expectedProg, err := ParseP2QRHScriptPubKey(prevOuts[inputIdx].ScriptPubKey)
	if err != nil {
		return fmt.Errorf("input %d prevout: %w", inputIdx, err)
	}
	in := tx.TxIn[inputIdx]
	if len(in.SignatureScript) != 0 {
		return fmt.Errorf("%w: native SegWit v3 P2QRH input %d must have empty scriptSig",
			ErrInvalidWitnessStack, inputIdx)
	}

	wit := in.Witness
	// Explicitly catch classical Taproot key-path spend attempt (1-item 64/65B Schnorr sig).
	if len(wit) == 1 && (len(wit[0]) == 64 || len(wit[0]) == 65) {
		return fmt.Errorf("%w: 1-item %d-byte Schnorr key-path witness rejected on input %d",
			ErrClassicalKeyPathForbidden, len(wit[0]), inputIdx)
	}
	// Explicitly catch classical P2WPKH witness (2 items: DER ECDSA sig + 33B secp256k1 pubkey).
	if len(wit) == 2 && len(wit[1]) == 33 {
		return fmt.Errorf("%w: 2-item secp256k1 P2WPKH witness rejected on input %d",
			ErrClassicalScriptRejected, inputIdx)
	}
	if len(wit) != P2QRHWitnessItemCount {
		return fmt.Errorf("%w: input %d expected %d witness items, got %d",
			ErrInvalidWitnessStack, inputIdx, P2QRHWitnessItemCount, len(wit))
	}

	sigItem := wit[0]
	pubKey := wit[1]
	leafDesc := wit[2]
	controlBlock := wit[3]

	leafVer, scheme, err := ParseLeafDescriptor(leafDesc)
	if err != nil {
		return fmt.Errorf("input %d leaf descriptor: %w", inputIdx, err)
	}
	leaf, err := NewLeaf(scheme, pubKey)
	if err != nil {
		return fmt.Errorf("input %d leaf pubkey: %w", inputIdx, err)
	}
	leaf.Version = leafVer

	// Decode signature + optional explicit SigHashType suffix.
	expectedSigLen := scheme.SignatureSize()
	var sigBytes []byte
	var hashType SigHashType
	switch len(sigItem) {
	case expectedSigLen:
		sigBytes = sigItem
		hashType = SigHashDefault
	case expectedSigLen + 1:
		sigBytes = sigItem[:expectedSigLen]
		hashType = SigHashType(sigItem[expectedSigLen])
		// Per BIP-341 convention, SigHashDefault (0x00) MUST NOT be appended explicitly.
		if hashType == SigHashDefault {
			return fmt.Errorf("%w: redundant trailing 0x00 sighash byte on input %d",
				ErrInvalidSighashType, inputIdx)
		}
		if err := hashType.ValidateStrictPQ(); err != nil {
			return fmt.Errorf("input %d: %w", inputIdx, err)
		}
	default:
		return fmt.Errorf("%w: input %d scheme %s expects %d or %d sig bytes, got %d",
			ErrInvalidSignatureLength, inputIdx, scheme, expectedSigLen, expectedSigLen+1, len(sigItem))
	}

	leafHash, err := leaf.Hash()
	if err != nil {
		return err
	}
	if err := VerifyControlBlock(leafHash, controlBlock, expectedProg); err != nil {
		return fmt.Errorf("input %d control block: %w", inputIdx, err)
	}

	sighash, err := CalcPQSigHash(tx, inputIdx, prevOuts, leafHash, hashType)
	if err != nil {
		return fmt.Errorf("input %d sighash: %w", inputIdx, err)
	}
	if err := VerifySignature(scheme, pubKey, sighash, net, sigBytes); err != nil {
		return fmt.Errorf("input %d signature: %w", inputIdx, err)
	}
	return nil
}

// VerifyStrictPQTx verifies every input witness AND asserts that every output
// ScriptPubKey is a strict BIP-360 P2QRH script (and value conservation holds:
// sum(prevOuts) >= sum(outputs)).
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
		if po.Value < 0 {
			return fmt.Errorf("%w: negative input value at %d", ErrInvalidTx, i)
		}
		totalIn += po.Value
	}
	for i, out := range tx.TxOut {
		if out.Value < 0 {
			return fmt.Errorf("%w: negative output value at %d", ErrInvalidTx, i)
		}
		if _, err := ParseP2QRHScriptPubKey(out.PkScript); err != nil {
			return fmt.Errorf("output %d: %w", i, err)
		}
		totalOut += out.Value
	}
	if totalOut > totalIn {
		return fmt.Errorf("%w: outputs (%d sat) exceed inputs (%d sat)", ErrInvalidTx, totalOut, totalIn)
	}

	for i := range tx.TxIn {
		if err := VerifyInputWitness(tx, i, prevOuts, net); err != nil {
			return err
		}
	}
	return nil
}
