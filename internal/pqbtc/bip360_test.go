// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/wire"
)

// The files under testdata/bip360 are the BIP-360 v0.13.0 reference vectors,
// copied unmodified from bitcoin/bips bip-0360/ref-impl/common/tests/data.

type vecLeaf struct {
	ID          int    `json:"id"`
	Script      string `json:"script"`
	LeafVersion int    `json:"leafVersion"`
}

// vecTree decodes a scriptTree: null, a leaf object, or a [left, right] pair.
// It returns the root node and the leaves keyed by their vector id.
func vecTree(t *testing.T, raw json.RawMessage) (*Node, map[int]Leaf) {
	t.Helper()
	leaves := map[int]Leaf{}
	var build func(raw json.RawMessage) *Node
	build = func(raw json.RawMessage) *Node {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return nil
		}
		if trimmed[0] == '[' {
			var pair []json.RawMessage
			if err := json.Unmarshal(trimmed, &pair); err != nil || len(pair) != 2 {
				t.Fatalf("scriptTree branch: %v (len %d)", err, len(pair))
			}
			n, err := Branch(build(pair[0]), build(pair[1]))
			if err != nil {
				t.Fatalf("Branch: %v", err)
			}
			return n
		}
		var vl vecLeaf
		if err := json.Unmarshal(trimmed, &vl); err != nil {
			t.Fatalf("scriptTree leaf: %v", err)
		}
		leaf := Leaf{Version: byte(vl.LeafVersion), Script: unhex(t, vl.Script)}
		leaves[vl.ID] = leaf
		n, err := LeafNode(leaf)
		if err != nil {
			t.Fatalf("LeafNode: %v", err)
		}
		return n
	}
	return build(raw), leaves
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func readVectors(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "bip360", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func TestBIP360_ConstructionVectors(t *testing.T) {
	type vector struct {
		ID    string `json:"id"`
		Given struct {
			InternalPubkey *string         `json:"internalPubkey"`
			ScriptTree     json.RawMessage `json:"scriptTree"`
		} `json:"given"`
		Intermediary struct {
			LeafHashes []string `json:"leafHashes"`
			MerkleRoot *string  `json:"merkleRoot"`
		} `json:"intermediary"`
		Expected struct {
			ScriptPubKey  string   `json:"scriptPubKey"`
			Address       string   `json:"bip350Address"`
			ControlBlocks []string `json:"scriptPathControlBlocks"`
			Error         string   `json:"error"`
		} `json:"expected"`
	}
	for _, file := range []string{"p2mr_construction.json", "p2mr_pqc_construction.json"} {
		var doc struct {
			Vectors []vector `json:"test_vectors"`
		}
		readVectors(t, file, &doc)
		if len(doc.Vectors) == 0 {
			t.Fatalf("%s: no vectors", file)
		}
		for _, v := range doc.Vectors {
			t.Run(file+"/"+v.ID, func(t *testing.T) {
				root, _ := vecTree(t, v.Given.ScriptTree)
				if v.Given.InternalPubkey != nil {
					// The error case is "P2MR does not support internal
					// pubkeys". This package has no parameter that accepts
					// one, so the misuse cannot be expressed.
					return
				}
				tree, err := NewMerkleTree(root)
				if v.Expected.Error != "" {
					if err == nil {
						t.Fatalf("want error %q, got none", v.Expected.Error)
					}
					return
				}
				if err != nil {
					t.Fatalf("NewMerkleTree: %v", err)
				}
				leaves := tree.Leaves()
				if len(leaves) != len(v.Intermediary.LeafHashes) {
					t.Fatalf("leaf count = %d, want %d", len(leaves), len(v.Intermediary.LeafHashes))
				}
				for i, leaf := range leaves {
					h, err := leaf.Hash()
					if err != nil {
						t.Fatalf("leaf %d hash: %v", i, err)
					}
					if got := hex.EncodeToString(h[:]); got != v.Intermediary.LeafHashes[i] {
						t.Errorf("leaf %d hash = %s, want %s", i, got, v.Intermediary.LeafHashes[i])
					}
				}
				rootHash := tree.Root()
				if got := hex.EncodeToString(rootHash[:]); got != *v.Intermediary.MerkleRoot {
					t.Errorf("merkle root = %s, want %s", got, *v.Intermediary.MerkleRoot)
				}
				addr, err := AddressFromTree(NetworkMainnet, tree)
				if err != nil {
					t.Fatalf("AddressFromTree: %v", err)
				}
				if got := hex.EncodeToString(addr.ScriptPubKey()); got != v.Expected.ScriptPubKey {
					t.Errorf("scriptPubKey = %s, want %s", got, v.Expected.ScriptPubKey)
				}
				enc, err := addr.Encode()
				if err != nil {
					t.Fatalf("Encode: %v", err)
				}
				if enc != v.Expected.Address {
					t.Errorf("address = %s, want %s", enc, v.Expected.Address)
				}
				dec, err := DecodeAddress(v.Expected.Address)
				if err != nil {
					t.Fatalf("DecodeAddress(%s): %v", v.Expected.Address, err)
				}
				if dec.Program != rootHash || dec.Network != NetworkMainnet {
					t.Errorf("decoded address does not round-trip")
				}
				if len(v.Expected.ControlBlocks) != len(leaves) {
					t.Fatalf("control block count = %d, want %d", len(leaves), len(v.Expected.ControlBlocks))
				}
				for i := range leaves {
					cb, err := tree.ControlBlock(i)
					if err != nil {
						t.Fatalf("ControlBlock(%d): %v", i, err)
					}
					if got := hex.EncodeToString(cb); got != v.Expected.ControlBlocks[i] {
						t.Errorf("control block %d = %s, want %s", i, got, v.Expected.ControlBlocks[i])
					}
					if err := VerifyControlBlock(leaves[i], cb, rootHash); err != nil {
						t.Errorf("VerifyControlBlock(%d): %v", i, err)
					}
				}
			})
		}
	}
}

type vecUTXO struct {
	ScriptPubKey string `json:"scriptPubKey"`
	AmountSats   int64  `json:"amountSats"`
}

func vecTx(t *testing.T, rawHex string) *wire.MsgTx {
	t.Helper()
	tx := wire.NewMsgTx(2)
	if err := tx.Deserialize(bytes.NewReader(unhex(t, rawHex))); err != nil {
		t.Fatalf("deserialize tx: %v", err)
	}
	return tx
}

func txHex(t *testing.T, tx *wire.MsgTx) string {
	t.Helper()
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf.Bytes())
}

// TestBIP360_SpendingVectors rebuilds every reference spend: tapleaf hash,
// Merkle root, control block, signature message, sighash and a BIP-340
// signature with all-zero aux. The transaction assembled from those parts
// must equal the reference fullySignedTx byte for byte, and each signed input
// must verify.
func TestBIP360_SpendingVectors(t *testing.T) {
	type input struct {
		Given struct {
			TxinIndex  int             `json:"txinIndex"`
			ScriptTree json.RawMessage `json:"scriptTree"`
			LeafID     int             `json:"leafId"`
			Privkey    *string         `json:"privkey"`
			HashType   *int            `json:"hashType"`
			Annex      *string         `json:"annex"`
		} `json:"given"`
		Intermediary struct {
			LeafHash     string `json:"leafHash"`
			MerkleRoot   string `json:"merkleRoot"`
			ControlBlock string `json:"controlBlock"`
			SigMsg       string `json:"sigMsg"`
			SigHash      string `json:"sigHash"`
		} `json:"intermediary"`
		Expected struct {
			Witness []string `json:"witness"`
		} `json:"expected"`
		Comment string `json:"comment"`
	}
	var doc struct {
		Groups []struct {
			Given struct {
				RawUnsignedTx string    `json:"rawUnsignedTx"`
				UTXOsSpent    []vecUTXO `json:"utxosSpent"`
			} `json:"given"`
			Inputs    []input `json:"inputSpending"`
			Auxiliary struct {
				FullySignedTx string `json:"fullySignedTx"`
			} `json:"auxiliary"`
		} `json:"scriptPathSpending"`
	}
	readVectors(t, "p2mr_spending.json", &doc)
	if len(doc.Groups) == 0 {
		t.Fatal("no spending vectors")
	}

	signed, refused := 0, 0
	for gi, g := range doc.Groups {
		tx := vecTx(t, g.Given.RawUnsignedTx)
		prevOuts := make([]PrevOutput, len(g.Given.UTXOsSpent))
		for i, u := range g.Given.UTXOsSpent {
			prevOuts[i] = PrevOutput{Value: u.AmountSats, ScriptPubKey: unhex(t, u.ScriptPubKey)}
		}
		unsignedLeaves := map[int]bool{}

		for _, in := range g.Inputs {
			idx := in.Given.TxinIndex
			root, byID := vecTree(t, in.Given.ScriptTree)
			tree, err := NewMerkleTree(root)
			if err != nil {
				t.Fatalf("group %d input %d: NewMerkleTree: %v", gi, idx, err)
			}
			leaf := byID[in.Given.LeafID]
			leafHash, err := leaf.Hash()
			if err != nil {
				t.Fatalf("group %d input %d: leaf hash: %v", gi, idx, err)
			}
			if got := hex.EncodeToString(leafHash[:]); got != in.Intermediary.LeafHash {
				t.Errorf("group %d input %d: leaf hash = %s, want %s", gi, idx, got, in.Intermediary.LeafHash)
			}
			rootHash := tree.Root()
			if got := hex.EncodeToString(rootHash[:]); got != in.Intermediary.MerkleRoot {
				t.Errorf("group %d input %d: merkle root = %s, want %s", gi, idx, got, in.Intermediary.MerkleRoot)
			}
			if got := hex.EncodeToString(BuildP2MRScriptPubKey(rootHash)); got != g.Given.UTXOsSpent[idx].ScriptPubKey {
				t.Errorf("group %d input %d: scriptPubKey = %s, want %s", gi, idx, got, g.Given.UTXOsSpent[idx].ScriptPubKey)
			}
			// Leaves are indexed in tree order, which is the vectors' id order.
			cb, err := tree.ControlBlock(in.Given.LeafID)
			if err != nil {
				t.Fatalf("group %d input %d: ControlBlock: %v", gi, idx, err)
			}
			if got := hex.EncodeToString(cb); got != in.Intermediary.ControlBlock {
				t.Errorf("group %d input %d: control block mismatch (%d bytes, want %d)",
					gi, idx, len(cb), len(in.Intermediary.ControlBlock)/2)
			}

			if in.Given.HashType == nil {
				// A leaf nobody signs: an unknown leaf version. The
				// commitment is valid; the witness is taken as given.
				var wit wire.TxWitness
				for _, w := range in.Expected.Witness {
					wit = append(wit, unhex(t, w))
				}
				tx.TxIn[idx].Witness = wit
				unsignedLeaves[idx] = true
				continue
			}

			hashType := SigHashType(*in.Given.HashType)
			var annex []byte
			if in.Given.Annex != nil {
				annex = unhex(t, *in.Given.Annex)
			}
			msg, err := SigMsg(tx, idx, prevOuts, leafHash, hashType, annex)
			if err != nil {
				t.Fatalf("group %d input %d: SigMsg: %v", gi, idx, err)
			}
			if got := hex.EncodeToString(msg); got != in.Intermediary.SigMsg {
				t.Errorf("group %d input %d (%s): sigMsg = %s, want %s", gi, idx, in.Comment, got, in.Intermediary.SigMsg)
			}
			sighash, err := SigHash(tx, idx, prevOuts, leafHash, hashType, annex)
			if err != nil {
				t.Fatalf("group %d input %d: SigHash: %v", gi, idx, err)
			}
			if got := hex.EncodeToString(sighash[:]); got != in.Intermediary.SigHash {
				t.Errorf("group %d input %d (%s): sigHash = %s, want %s", gi, idx, in.Comment, got, in.Intermediary.SigHash)
			}

			priv, _ := btcec.PrivKeyFromBytes(unhex(t, *in.Given.Privkey))
			sig, err := schnorr.Sign(priv, sighash[:], schnorr.CustomNonce([32]byte{}))
			if err != nil {
				t.Fatalf("group %d input %d: schnorr sign: %v", gi, idx, err)
			}
			sigItem := sig.Serialize()
			if hashType != SigHashDefault {
				sigItem = append(sigItem, byte(hashType))
			}
			wit := wire.TxWitness{sigItem, leaf.Script, cb}
			if annex != nil {
				wit = append(wit, annex)
			}
			if len(wit) != len(in.Expected.Witness) {
				t.Fatalf("group %d input %d: witness has %d items, want %d", gi, idx, len(wit), len(in.Expected.Witness))
			}
			for i := range wit {
				if got := hex.EncodeToString(wit[i]); got != in.Expected.Witness[i] {
					t.Errorf("group %d input %d (%s): witness[%d] mismatch", gi, idx, in.Comment, i)
				}
			}
			tx.TxIn[idx].Witness = wit
		}

		if got := txHex(t, tx); got != g.Auxiliary.FullySignedTx {
			t.Errorf("group %d: assembled transaction differs from the reference fullySignedTx", gi)
		}

		ref := vecTx(t, g.Auxiliary.FullySignedTx)
		for i := range ref.TxIn {
			spend, err := VerifyInput(ref, i, prevOuts, NetworkMainnet)
			if unsignedLeaves[i] {
				// Consensus runs an unknown leaf version as success.
				// VerifyInput must not report that as a verified spend.
				if err == nil {
					t.Errorf("group %d input %d: unsigned unknown-version leaf verified as a signed spend", gi, i)
				}
				wit, perr := ParseWitness(ref.TxIn[i].Witness)
				if perr != nil {
					t.Fatalf("group %d input %d: ParseWitness: %v", gi, i, perr)
				}
				program, _ := ParseP2MRScriptPubKey(prevOuts[i].ScriptPubKey)
				if _, _, cerr := VerifyScriptPath(program, wit.Script, wit.ControlBlock); cerr != nil {
					t.Errorf("group %d input %d: commitment: %v", gi, i, cerr)
				}
				refused++
				continue
			}
			if err != nil {
				t.Errorf("group %d input %d: VerifyInput: %v", gi, i, err)
				continue
			}
			if _, ok := spend.Leaf.ChecksigKey(); !ok {
				t.Errorf("group %d input %d: verified leaf is not a checksig leaf", gi, i)
			}
			signed++
		}
	}
	if signed != 10 || refused != 2 {
		t.Errorf("verified %d signed inputs and refused %d unsigned leaves, want 10 and 2", signed, refused)
	}
}

func TestBIP360_InvalidSpendingVectors(t *testing.T) {
	want := map[string]error{
		"p2mr_spend_invalid_signature":            ErrInvalidSignature,
		"p2mr_spend_tampered_merkle_path":         ErrMerkleProofMismatch,
		"p2mr_spend_control_byte_low_bit_zero":    ErrInvalidControlBlock,
		"p2mr_spend_single_witness_element":       ErrInvalidWitnessStack,
		"p2mr_spend_two_elements_ending_in_annex": ErrInvalidWitnessStack,
		"p2mr_spend_control_block_too_deep":       ErrInvalidControlBlock,
		"p2mr_spend_empty_witness":                ErrInvalidWitnessStack,
		"p2mr_spend_empty_control_block":          ErrInvalidControlBlock,
		"p2mr_spend_control_block_bad_length":     ErrInvalidControlBlock,
		"p2mr_spend_undefined_hash_type":          ErrInvalidSighashType,
		"p2mr_spend_depth_zero_missing_signature": ErrInvalidWitnessStack,
	}
	var doc struct {
		Invalid []struct {
			ID    string `json:"id"`
			Given struct {
				RawTx     string  `json:"rawTx"`
				UTXOSpent vecUTXO `json:"utxoSpent"`
			} `json:"given"`
			Expected struct {
				Error string `json:"error"`
			} `json:"expected"`
		} `json:"invalidSpending"`
	}
	readVectors(t, "p2mr_spending.json", &doc)
	if len(doc.Invalid) != len(want) {
		t.Fatalf("got %d invalid vectors, the table covers %d", len(doc.Invalid), len(want))
	}
	for _, v := range doc.Invalid {
		t.Run(v.ID, func(t *testing.T) {
			sentinel, ok := want[v.ID]
			if !ok {
				t.Fatalf("no expectation for %s (%s)", v.ID, v.Expected.Error)
			}
			tx := vecTx(t, v.Given.RawTx)
			if len(tx.TxIn) != 1 {
				t.Fatalf("vector has %d inputs, want 1", len(tx.TxIn))
			}
			prevOuts := []PrevOutput{{Value: v.Given.UTXOSpent.AmountSats, ScriptPubKey: unhex(t, v.Given.UTXOSpent.ScriptPubKey)}}
			_, err := VerifyInput(tx, 0, prevOuts, NetworkMainnet)
			if !errors.Is(err, sentinel) {
				t.Fatalf("%s: got %v, want %v", v.Expected.Error, err, sentinel)
			}
		})
	}
}
