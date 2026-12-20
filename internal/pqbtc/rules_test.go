// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
)

// Addresses with published scriptPubKeys: BIP-173, BIP-350, and the BIP-360
// single-leaf construction vector.
var destinations = []struct {
	name string
	addr string
	net  Network
	kind Kind
	spk  string
}{
	{"p2pkh", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", NetworkMainnet, KindP2PKH, "76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac"},
	{"p2sh", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", NetworkMainnet, KindP2SH, "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"},
	{"p2wpkh", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", NetworkMainnet, KindP2WPKH, "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
	{"p2wsh", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", NetworkTestnet, KindP2WSH, "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
	{"p2tr", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", NetworkMainnet, KindP2TR, "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
	{"p2mr", "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k", NetworkMainnet, KindP2MR, "5220c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b"},
	{"v2_16byte", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", NetworkMainnet, KindWitness, "5210751e76e8199196d454941c45d1b3a323"},
	{"v16_2byte", "BC1SW50QGDZ25J", NetworkMainnet, KindWitness, "6002751e"},
}

func TestDecodeDestination_ClassifiesEveryOutputType(t *testing.T) {
	for _, d := range destinations {
		t.Run(d.name, func(t *testing.T) {
			script, err := DecodeDestination(d.addr, d.net)
			if err != nil {
				t.Fatalf("DecodeDestination(%s): %v", d.addr, err)
			}
			if d.spk != "" && !bytes.Equal(script, unhex(t, d.spk)) {
				t.Errorf("scriptPubKey = %x, want %s", script, d.spk)
			}
			if got := ClassifyScript(script); got != d.kind {
				t.Errorf("kind = %s, want %s", got, d.kind)
			}
			other := NetworkTestnet
			if d.net == NetworkTestnet {
				other = NetworkMainnet
			}
			if _, err := DecodeDestination(d.addr, other); err == nil {
				t.Errorf("%s decoded for the wrong network", d.addr)
			}
		})
	}
	for _, bad := range []string{
		"",
		"not an address",
		"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",                                 // bad checksum
		"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", // v1 with the Bech32 checksum
		"BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",                                       // v0 with a 16-byte program
	} {
		if _, err := DecodeDestination(bad, NetworkMainnet); err == nil {
			t.Errorf("DecodeDestination(%q) succeeded", bad)
		}
	}
}

// TestRules_ZeroValueIsBitcoinToday pins the default: nothing beyond SegWit
// v0 and Taproot is enforced, so a release pays classical addresses and
// refuses every output type that would be anyone-can-spend.
func TestRules_ZeroValueIsBitcoinToday(t *testing.T) {
	var today Rules
	wantPay := map[Kind]error{
		KindP2PKH:   nil,
		KindP2SH:    nil,
		KindP2WPKH:  nil,
		KindP2WSH:   nil,
		KindP2TR:    nil,
		KindP2MR:    ErrNotEnforced,
		KindWitness: ErrNotEnforced,
	}
	wantHold := map[Kind]error{
		KindP2PKH:   ErrStrictPQPolicyViolation,
		KindP2SH:    ErrStrictPQPolicyViolation,
		KindP2WPKH:  nil,
		KindP2WSH:   nil,
		KindP2TR:    ErrClassicalKeyPathForbidden, // key is public while unspent
		KindP2MR:    ErrNotEnforced,
		KindWitness: ErrStrictPQPolicyViolation,
	}
	for _, d := range destinations {
		script, err := DecodeDestination(d.addr, d.net)
		if err != nil {
			t.Fatal(err)
		}
		if err := today.CheckDestination(script); !errors.Is(err, wantPay[d.kind]) || (wantPay[d.kind] == nil && err != nil) {
			t.Errorf("CheckDestination(%s) = %v, want %v", d.name, err, wantPay[d.kind])
		}
		if err := today.CheckCustody(script); !errors.Is(err, wantHold[d.kind]) || (wantHold[d.kind] == nil && err != nil) {
			t.Errorf("CheckCustody(%s) = %v, want %v", d.name, err, wantHold[d.kind])
		}
	}
	// Bare public keys and unparseable scripts are never paid.
	p2pk := append(append([]byte{0x21, 0x02}, make([]byte, 32)...), 0xac)
	if ClassifyScript(p2pk) != KindP2PK || today.CheckDestination(p2pk) == nil || today.CheckCustody(p2pk) == nil {
		t.Error("P2PK must be classified and refused")
	}
	for _, junk := range [][]byte{nil, {0x6a}, {0x51}, {0x00, 0x14}} {
		if today.CheckDestination(junk) == nil {
			t.Errorf("CheckDestination(%x) succeeded", junk)
		}
	}
	if !KindP2TR.KeyAtRest() || !KindP2PK.KeyAtRest() || KindP2WPKH.KeyAtRest() || KindP2MR.KeyAtRest() {
		t.Error("KeyAtRest: only P2PK and P2TR publish their key while unspent")
	}
}

func TestRules_ActivationAndSunset(t *testing.T) {
	script := func(name string) []byte {
		for _, d := range destinations {
			if d.name == name {
				s, err := DecodeDestination(d.addr, d.net)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
		}
		t.Fatalf("no destination %q", name)
		return nil
	}
	p2wpkh, p2tr, p2mr, v16 := script("p2wpkh"), script("p2tr"), script("p2mr"), script("v16_2byte")

	// BIP-360 active.
	active, err := ParseRules("p2mr")
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []func([]byte) error{active.CheckDestination, active.CheckCustody, active.CheckSpend} {
		if err := check(p2mr); err != nil {
			t.Errorf("P2MR under p2mr: %v", err)
		}
	}
	if err := active.CheckDestination(v16); !errors.Is(err, ErrNotEnforced) {
		t.Errorf("an unlisted witness program must stay refused, got %v", err)
	}

	// A later soft fork's output type becomes payable by listing it, and
	// only that exact version and length.
	future, err := ParseRules("p2mr+v16/2")
	if err != nil {
		t.Fatal(err)
	}
	if err := future.CheckDestination(v16); err != nil {
		t.Errorf("listed witness program: %v", err)
	}
	if err := future.CheckDestination(script("v2_16byte")); !errors.Is(err, ErrNotEnforced) {
		t.Errorf("a different program form must stay refused, got %v", err)
	}
	if err := future.CheckCustody(v16); err == nil {
		t.Error("an output type this package cannot spend must not be custody")
	}

	// BIP-361 Phase A: no new legacy outputs; existing ones still spend.
	phaseA, err := ParseRules("p2mr+sunset-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, legacy := range [][]byte{p2wpkh, p2tr} {
		if err := phaseA.CheckDestination(legacy); !errors.Is(err, ErrStrictPQPolicyViolation) {
			t.Errorf("Phase A must refuse paying a legacy output, got %v", err)
		}
	}
	if err := phaseA.CheckCustody(p2wpkh); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Errorf("Phase A must refuse new legacy custody, got %v", err)
	}
	if err := phaseA.CheckSpend(p2wpkh); err != nil {
		t.Errorf("Phase A must still spend existing legacy custody: %v", err)
	}
	if err := phaseA.CheckDestination(p2mr); err != nil {
		t.Errorf("Phase A pays P2MR: %v", err)
	}

	// Phase B: legacy outputs no longer spend.
	phaseB, err := ParseRules("p2mr+sunset-b")
	if err != nil {
		t.Fatal(err)
	}
	if err := phaseB.CheckSpend(p2wpkh); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Errorf("Phase B must refuse spending legacy custody, got %v", err)
	}
	if err := phaseB.CheckSpend(p2mr); err != nil {
		t.Errorf("Phase B spends P2MR: %v", err)
	}

	for _, bad := range []string{"pqleaf", "p2qrh", "v2/32", "v1/32", "v17/32", "v3/41", "v3", "sunset-c"} {
		if _, err := ParseRules(bad); err == nil {
			t.Errorf("ParseRules(%q) succeeded", bad)
		}
	}
	if r, err := ParseRules(""); err != nil || r.P2MR || r.PQLeaf || r.Sunset != PhaseNone || len(r.Programs) != 0 {
		t.Errorf("ParseRules(\"\") = %+v, %v; want the zero Rules", r, err)
	}
}

// TestRules_CheckTree covers the failure that makes a whole output
// anyone-can-spend: one leaf consensus executes as success.
func TestRules_CheckTree(t *testing.T) {
	priv, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x07}, 32))
	checksig, err := NewChecksigLeaf(schnorr.SerializePubKey(priv.PubKey()))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0x5C))
	if err != nil {
		t.Fatal(err)
	}
	pq, err := NewLeaf(signer.Scheme(), signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	unknown := Leaf{Version: 0xfa, Script: []byte{0x6a}}
	opTrue := NewTapscriptLeaf([]byte{0x51})

	tree := func(leaves ...Leaf) *MerkleTree {
		tr, err := BuildMerkleTree(leaves...)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	bip360 := Rules{P2MR: true}
	luxPQ := Rules{P2MR: true, PQLeaf: true}

	if err := (Rules{}).CheckTree(tree(checksig)); !errors.Is(err, ErrNotEnforced) {
		t.Errorf("no tree is custody before P2MR activates, got %v", err)
	}
	if err := bip360.CheckTree(tree(checksig)); err != nil {
		t.Errorf("checksig leaf under BIP-360: %v", err)
	}
	if err := bip360.CheckTree(tree(pq)); !errors.Is(err, ErrNotEnforced) {
		t.Errorf("a PQ leaf on a chain that does not enforce it must be refused, got %v", err)
	}
	if err := bip360.CheckTree(tree(checksig, pq)); !errors.Is(err, ErrNotEnforced) {
		t.Errorf("one unenforced leaf must refuse the tree, got %v", err)
	}
	if err := luxPQ.CheckTree(tree(checksig, pq)); err != nil {
		t.Errorf("checksig + PQ leaf where both are enforced: %v", err)
	}
	for _, loose := range []Leaf{unknown, opTrue} {
		if err := luxPQ.CheckTree(tree(pq, loose)); !errors.Is(err, ErrInvalidLeaf) {
			t.Errorf("a leaf nobody must sign (version %#x) must refuse the tree, got %v", loose.Version, err)
		}
	}
	// Leaf versions a control block cannot encode.
	for _, v := range []byte{0xc1, 0x50} {
		if _, err := BuildMerkleTree(Leaf{Version: v, Script: []byte{0x51}}); !errors.Is(err, ErrInvalidLeaf) {
			t.Errorf("leaf version %#x must be rejected, got %v", v, err)
		}
	}
}

// TestChecksigLeaf_SignAndVerify spends a P2MR output through the leaf form
// Bitcoin enforces once BIP-360 activates: `<key> OP_CHECKSIG` with a BIP-340
// signature, here in a two-leaf tree next to a PQ recovery leaf.
func TestChecksigLeaf_SignAndVerify(t *testing.T) {
	priv, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x09}, 32))
	checksig, err := NewChecksigLeaf(schnorr.SerializePubKey(priv.PubKey()))
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := MagnetarSignerFromSeed(SchemeMagnetarSLHDSA192s, deterministicSeedN(96, 0x4D))
	if err != nil {
		t.Fatal(err)
	}
	pq, err := NewLeaf(recovery.Scheme(), recovery.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := BuildMerkleTree(checksig, pq)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := AddressFromTree(NetworkTestnet, tree)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := tree.ControlBlock(0)
	if err != nil {
		t.Fatal(err)
	}
	if cb[0] != 0xc1 {
		t.Fatalf("tapscript control byte = %#x, want 0xc1", cb[0])
	}
	tx, prevOuts := sampleTx("abababababababababababababababababababababababababababababababab", 1,
		addr.ScriptPubKey(), 80_000, addr.ScriptPubKey(), 79_000)
	leafHash, err := checksig.Hash()
	if err != nil {
		t.Fatal(err)
	}
	sighash, err := SigHash(tx, 0, prevOuts, leafHash, SigHashDefault, nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(priv, sighash[:])
	if err != nil {
		t.Fatal(err)
	}
	wit, err := BuildWitness(sig.Serialize(), checksig, cb, SigHashDefault)
	if err != nil {
		t.Fatal(err)
	}
	tx.TxIn[0].Witness = wit
	spend, err := VerifyInput(tx, 0, prevOuts, NetworkTestnet)
	if err != nil {
		t.Fatalf("VerifyInput: %v", err)
	}
	if spend.Leaf.Version != TapscriptLeafVersion || spend.HashType != SigHashDefault {
		t.Errorf("spend = %+v", spend)
	}
	// It is a classical spend, so strict-PQ custody verification refuses it.
	if err := VerifyStrictPQTx(tx, prevOuts, NetworkTestnet); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("VerifyStrictPQTx on a Schnorr leaf = %v, want ErrClassicalScriptRejected", err)
	}
	// The recovery leaf spends the same output.
	rtx, rprev := sampleTx("abababababababababababababababababababababababababababababababab", 1,
		addr.ScriptPubKey(), 80_000, addr.ScriptPubKey(), 79_000)
	rcb, err := tree.ControlBlock(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignInput(rtx, 0, rprev, NetworkTestnet, recovery, rcb, SigHashDefault); err != nil {
		t.Fatalf("SignInput recovery leaf: %v", err)
	}
	if err := VerifyStrictPQTx(rtx, rprev, NetworkTestnet); err != nil {
		t.Fatalf("recovery leaf spend: %v", err)
	}
	// A signature moved to another output amount fails.
	tampered := tx.Copy()
	tampered.TxOut[0].Value--
	if _, err := VerifyInput(tampered, 0, prevOuts, NetworkTestnet); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("tampered output = %v, want ErrInvalidSignature", err)
	}
}

// TestVerifyStrictPQTx_ValueRange: values and their totals stay inside the
// Bitcoin supply, so the conservation check cannot be passed by overflow.
func TestVerifyStrictPQTx_ValueRange(t *testing.T) {
	spk := BuildP2MRScriptPubKey([P2MRProgramSize]byte{0x01})
	build := func(inValues, outValues []int64) (*wire.MsgTx, []PrevOutput) {
		tx := wire.NewMsgTx(2)
		var prev []PrevOutput
		for i, v := range inValues {
			tx.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{byte(i + 1)}, 0), nil, nil))
			prev = append(prev, PrevOutput{Value: v, ScriptPubKey: spk})
		}
		for _, v := range outValues {
			tx.AddTxOut(wire.NewTxOut(v, spk))
		}
		return tx, prev
	}
	const max = 21_000_000 * 100_000_000
	for name, c := range map[string]struct{ in, out []int64 }{
		"input above supply":    {[]int64{max + 1}, []int64{1}},
		"negative input":        {[]int64{-1}, []int64{1}},
		"inputs sum overflow":   {[]int64{max, max}, []int64{1}},
		"output above supply":   {[]int64{max}, []int64{max + 1}},
		"outputs sum overflow":  {[]int64{max}, []int64{max, math.MaxInt64 - max + 2}},
		"outputs exceed inputs": {[]int64{1000}, []int64{600, 600}},
	} {
		tx, prev := build(c.in, c.out)
		if err := VerifyStrictPQTx(tx, prev, NetworkMainnet); !errors.Is(err, ErrInvalidTx) {
			t.Errorf("%s: got %v, want ErrInvalidTx", name, err)
		}
	}
}
