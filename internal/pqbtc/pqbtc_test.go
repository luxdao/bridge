// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pqbtc

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
)

func deterministicSeed32(tag byte) [32]byte {
	var seed [32]byte
	for i := range seed {
		seed[i] = tag ^ byte(i*17+3)
	}
	return seed
}

func deterministicSeedN(n int, tag byte) []byte {
	seed := make([]byte, n)
	for i := range seed {
		seed[i] = tag ^ byte(i*29+7)
	}
	return seed
}

func sampleTx(prevHashHex string, vout uint32, prevScript []byte, prevVal int64, toScript []byte, toVal int64) (*wire.MsgTx, []PrevOutput) {
	tx := wire.NewMsgTx(2)
	h, err := chainhash.NewHashFromStr(prevHashHex)
	if err != nil {
		panic(err)
	}
	txIn := wire.NewTxIn(wire.NewOutPoint(h, vout), nil, nil)
	txIn.Sequence = 0xfffffffd
	tx.AddTxIn(txIn)
	tx.AddTxOut(wire.NewTxOut(toVal, toScript))
	prevOuts := []PrevOutput{{Value: prevVal, ScriptPubKey: prevScript}}
	return tx, prevOuts
}

// =============================================================================
// 1. Bech32m Address Encode / Decode (Mainnet, Testnet, Regtest)
// =============================================================================

func TestAddressBech32m_EncodeDecodeRoundTrip(t *testing.T) {
	pulsar65, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0x11))
	if err != nil {
		t.Fatalf("pulsar keygen: %v", err)
	}
	magnetar192s, err := MagnetarSignerFromSeed(SchemeMagnetarSLHDSA192s, deterministicSeedN(96, 0x22))
	if err != nil {
		t.Fatalf("magnetar keygen: %v", err)
	}

	cases := []struct {
		name       string
		net        Network
		wantPrefix string
		signer     Signer
	}{
		{"mainnet_pulsar65", NetworkMainnet, "bc1z", pulsar65},
		{"testnet_pulsar65", NetworkTestnet, "tb1z", pulsar65},
		{"regtest_pulsar65", NetworkRegtest, "bcrt1z", pulsar65},
		{"mainnet_magnetar192s", NetworkMainnet, "bc1z", magnetar192s},
		{"testnet_magnetar192s", NetworkTestnet, "tb1z", magnetar192s},
		{"regtest_magnetar192s", NetworkRegtest, "bcrt1z", magnetar192s},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, err := AddressFromPubKey(tc.net, tc.signer.Scheme(), tc.signer.PublicKey())
			if err != nil {
				t.Fatalf("AddressFromPubKey: %v", err)
			}
			encoded, err := addr.Encode()
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if !strings.HasPrefix(encoded, tc.wantPrefix) {
				t.Fatalf("encoded address %q does not start with %q", encoded, tc.wantPrefix)
			}
			decoded, err := DecodeAddressForNetwork(encoded, tc.net)
			if err != nil {
				t.Fatalf("DecodeAddressForNetwork: %v", err)
			}
			if decoded.Network != tc.net {
				t.Errorf("network = %q, want %q", decoded.Network, tc.net)
			}
			if decoded.Version != P2MRWitnessVersion {
				t.Errorf("version = %d, want %d", decoded.Version, P2MRWitnessVersion)
			}
			if decoded.Program != addr.Program {
				t.Errorf("program mismatch after round-trip")
			}

			// Verify wrong-network check fails cleanly.
			otherNet := NetworkTestnet
			if tc.net == NetworkTestnet {
				otherNet = NetworkMainnet
			}
			if _, err := DecodeAddressForNetwork(encoded, otherNet); !errors.Is(err, ErrNetworkMismatch) {
				t.Errorf("expected ErrNetworkMismatch for wrong network, got %v", err)
			}
		})
	}
}

func TestAddressDecode_RejectsBech32v0AndClassicalAddresses(t *testing.T) {
	// Construct a witness v2 address erroneously checksummed with Bech32 (v0) instead of Bech32m.
	prog := deterministicSeed32(0xAA)
	conv, err := bech32.ConvertBits(prog[:], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	v2Bech32Bad, err := bech32.Encode("bc", append([]byte{2}, conv...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAddress(v2Bech32Bad); !errors.Is(err, ErrInvalidBech32Encoding) {
		t.Errorf("witness v2 with Bech32 (non-m) checksum should fail with ErrInvalidBech32Encoding, got %v", err)
	}

	// Taproot v1 address (bc1p...) MUST be rejected for classical secp256k1 key-path spend.
	taprootAddr, err := bech32.EncodeM("bc", append([]byte{1}, conv...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAddress(taprootAddr); !errors.Is(err, ErrClassicalKeyPathForbidden) {
		t.Errorf("Taproot bc1p address should fail with ErrClassicalKeyPathForbidden, got %v", err)
	}

	// SegWit v0 P2WPKH address (bc1q...) MUST be rejected.
	p2wpkhConv, err := bech32.ConvertBits(prog[:20], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	p2wpkhAddr, err := bech32.Encode("bc", append([]byte{0}, p2wpkhConv...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAddress(p2wpkhAddr); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("SegWit v0 bc1q address should fail with ErrClassicalScriptRejected, got %v", err)
	}

	// Legacy P2PKH / P2SH Base58 addresses MUST be rejected.
	for _, legacy := range []string{
		"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
		"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
		"tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
	} {
		if _, err := DecodeAddress(legacy); !errors.Is(err, ErrClassicalScriptRejected) {
			t.Errorf("classical address %q should fail with ErrClassicalScriptRejected, got %v", legacy, err)
		}
	}

	// Wrong program length (20 bytes instead of 32) on witness v2.
	shortProgAddr, err := bech32.EncodeM("bc", append([]byte{2}, p2wpkhConv...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAddress(shortProgAddr); !errors.Is(err, ErrInvalidProgramLength) {
		t.Errorf("20-byte witness v2 program should fail with ErrInvalidProgramLength, got %v", err)
	}
}

// =============================================================================
// 2. P2MR ScriptPubKey Build / Parse & Classical Script Rejection
// =============================================================================

func TestP2MRScriptPubKey_BuildParseAndRejectClassical(t *testing.T) {
	prog := deterministicSeed32(0x55)
	script := BuildP2MRScriptPubKey(prog)
	if len(script) != P2MRScriptPubKeySize {
		t.Fatalf("script len = %d, want %d", len(script), P2MRScriptPubKeySize)
	}
	if script[0] != 0x52 || script[1] != 0x20 {
		t.Fatalf("script prefix = %x, want 5220 (OP_2 OP_DATA_32)", script[:2])
	}
	parsed, err := ParseP2MRScriptPubKey(script)
	if err != nil {
		t.Fatalf("ParseP2MRScriptPubKey: %v", err)
	}
	if parsed != prog {
		t.Errorf("parsed program mismatch")
	}

	// Classical P2TR (OP_1 OP_DATA_32 <32B>) -> ErrClassicalKeyPathForbidden.
	p2tr := append([]byte{0x51, 0x20}, prog[:]...)
	if _, err := ParseP2MRScriptPubKey(p2tr); !errors.Is(err, ErrClassicalKeyPathForbidden) {
		t.Errorf("P2TR should return ErrClassicalKeyPathForbidden, got %v", err)
	}

	// Classical P2WPKH (OP_0 OP_DATA_20 <20B>) -> ErrClassicalScriptRejected.
	p2wpkh := append([]byte{0x00, 0x14}, prog[:20]...)
	if _, err := ParseP2MRScriptPubKey(p2wpkh); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("P2WPKH should return ErrClassicalScriptRejected, got %v", err)
	}

	// Classical P2WSH (OP_0 OP_DATA_32 <32B>) -> ErrClassicalScriptRejected.
	p2wsh := append([]byte{0x00, 0x20}, prog[:]...)
	if _, err := ParseP2MRScriptPubKey(p2wsh); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("P2WSH should return ErrClassicalScriptRejected, got %v", err)
	}

	// Classical P2PKH -> ErrClassicalScriptRejected.
	p2pkh := append(append([]byte{0x76, 0xa9, 0x14}, prog[:20]...), 0x88, 0xac)
	if _, err := ParseP2MRScriptPubKey(p2pkh); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("P2PKH should return ErrClassicalScriptRejected, got %v", err)
	}

	// Classical P2SH -> ErrClassicalScriptRejected.
	p2sh := append(append([]byte{0xa9, 0x14}, prog[:20]...), 0x87)
	if _, err := ParseP2MRScriptPubKey(p2sh); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("P2SH should return ErrClassicalScriptRejected, got %v", err)
	}
}

// =============================================================================
// 3. PQ Sighash Determinism & Sensitivity
// =============================================================================

func TestSigHash_DeterministicAndSensitive(t *testing.T) {
	progA := deterministicSeed32(0x10)
	progB := deterministicSeed32(0x20)
	scriptA := BuildP2MRScriptPubKey(progA)
	scriptB := BuildP2MRScriptPubKey(progB)
	leafHash := deterministicSeed32(0x30)
	txHash := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

	tx1, po1 := sampleTx(txHash, 0, scriptA, 100_000, scriptB, 90_000)
	sh1, err := SigHash(tx1, 0, po1, leafHash, SigHashDefault, nil)
	if err != nil {
		t.Fatalf("SigHash: %v", err)
	}
	// Identical call MUST be bit-for-bit identical.
	sh1Again, err := SigHash(tx1, 0, po1, leafHash, SigHashDefault, nil)
	if err != nil {
		t.Fatalf("SigHash repeat: %v", err)
	}
	if sh1 != sh1Again {
		t.Fatal("sighash is not deterministic")
	}

	// Mutating any committed field MUST change the sighash.
	mutations := []struct {
		name   string
		mutate func() ([32]byte, error)
	}{
		{"output_amount", func() ([32]byte, error) {
			tx, po := sampleTx(txHash, 0, scriptA, 100_000, scriptB, 90_001)
			return SigHash(tx, 0, po, leafHash, SigHashDefault, nil)
		}},
		{"input_amount", func() ([32]byte, error) {
			tx, po := sampleTx(txHash, 0, scriptA, 100_001, scriptB, 90_000)
			return SigHash(tx, 0, po, leafHash, SigHashDefault, nil)
		}},
		{"output_script", func() ([32]byte, error) {
			tx, po := sampleTx(txHash, 0, scriptA, 100_000, scriptA, 90_000)
			return SigHash(tx, 0, po, leafHash, SigHashDefault, nil)
		}},
		{"sequence", func() ([32]byte, error) {
			tx, po := sampleTx(txHash, 0, scriptA, 100_000, scriptB, 90_000)
			tx.TxIn[0].Sequence = 0xffffffff
			return SigHash(tx, 0, po, leafHash, SigHashDefault, nil)
		}},
		{"locktime", func() ([32]byte, error) {
			tx, po := sampleTx(txHash, 0, scriptA, 100_000, scriptB, 90_000)
			tx.LockTime = 850_000
			return SigHash(tx, 0, po, leafHash, SigHashDefault, nil)
		}},
		{"leaf_hash", func() ([32]byte, error) {
			otherLeaf := leafHash
			otherLeaf[0] ^= 0xff
			tx, po := sampleTx(txHash, 0, scriptA, 100_000, scriptB, 90_000)
			return SigHash(tx, 0, po, otherLeaf, SigHashDefault, nil)
		}},
		{"sighash_type", func() ([32]byte, error) {
			tx, po := sampleTx(txHash, 0, scriptA, 100_000, scriptB, 90_000)
			return SigHash(tx, 0, po, leafHash, SigHashAll, nil)
		}},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			got, err := m.mutate()
			if err != nil {
				t.Fatalf("mutate %s: %v", m.name, err)
			}
			if got == sh1 {
				t.Errorf("mutating %s did NOT change PQ sighash", m.name)
			}
		})
	}

	// Hash types BIP-341 does not define are rejected.
	for _, bad := range []SigHashType{0x04, 0x80, 0x84, 0xff} {
		if _, err := SigHash(tx1, 0, po1, leafHash, bad, nil); !errors.Is(err, ErrInvalidSighashType) {
			t.Errorf("sighash type 0x%02x should fail with ErrInvalidSighashType, got %v", byte(bad), err)
		}
	}
	// The malleable modes are defined, so they hash, but custody refuses to
	// sign with them.
	signer, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0x3A))
	if err != nil {
		t.Fatal(err)
	}
	from, err := AddressFromPubKey(NetworkMainnet, signer.Scheme(), signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []SigHashType{0x02, 0x03, 0x81, 0x82, 0x83} {
		if err := bad.ValidateStrictPQ(); !errors.Is(err, ErrInvalidSighashType) {
			t.Errorf("sighash type 0x%02x should fail ValidateStrictPQ, got %v", byte(bad), err)
		}
		tx, po := sampleTx(txHash, 0, from.ScriptPubKey(), 100_000, scriptB, 90_000)
		if err := SignInput(tx, 0, po, NetworkMainnet, signer, nil, bad); !errors.Is(err, ErrInvalidSighashType) {
			t.Errorf("SignInput with 0x%02x should fail with ErrInvalidSighashType, got %v", byte(bad), err)
		}
	}
}

// =============================================================================
// 4. Real Pulsar (ML-DSA-65 / ML-DSA-87) & Magnetar (SLH-DSA) Tx Sign & Verify
// =============================================================================

func TestTxSignVerify_PulsarAndMagnetar_WireRoundTrip(t *testing.T) {
	pulsar65, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0x31))
	if err != nil {
		t.Fatal(err)
	}
	pulsar87, err := PulsarSignerFromSeed(SchemePulsarMLDSA87, deterministicSeed32(0x32))
	if err != nil {
		t.Fatal(err)
	}
	magnetar192s, err := MagnetarSignerFromSeed(SchemeMagnetarSLHDSA192s, deterministicSeedN(96, 0x41))
	if err != nil {
		t.Fatal(err)
	}
	magnetar256s, err := MagnetarSignerFromSeed(SchemeMagnetarSLHDSA256s, deterministicSeedN(128, 0x42))
	if err != nil {
		t.Fatal(err)
	}

	recipAddr, err := AddressFromPubKey(NetworkMainnet, pulsar65.Scheme(), pulsar65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	signers := []struct {
		name     string
		signer   Signer
		hashType SigHashType
	}{
		{"pulsar_mldsa65_default", pulsar65, SigHashDefault},
		{"pulsar_mldsa87_all", pulsar87, SigHashAll},
		{"magnetar_slhdsa192s_default", magnetar192s, SigHashDefault},
		{"magnetar_slhdsa256s_all", magnetar256s, SigHashAll},
	}

	prevTxID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range signers {
		t.Run(tc.name, func(t *testing.T) {
			fromAddr, err := AddressFromPubKey(NetworkMainnet, tc.signer.Scheme(), tc.signer.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			tx, prevOuts := sampleTx(prevTxID, 0, fromAddr.ScriptPubKey(), 500_000, recipAddr.ScriptPubKey(), 490_000)

			if err := SignInput(tx, 0, prevOuts, NetworkMainnet, tc.signer, nil, tc.hashType); err != nil {
				t.Fatalf("SignInput: %v", err)
			}

			// Serialize & deserialize full Bitcoin wire transaction (with SegWit witness!).
			var raw bytes.Buffer
			if err := tx.Serialize(&raw); err != nil {
				t.Fatalf("Serialize: %v", err)
			}
			decodedTx := wire.NewMsgTx(2)
			if err := decodedTx.Deserialize(bytes.NewReader(raw.Bytes())); err != nil {
				t.Fatalf("Deserialize: %v", err)
			}

			if err := VerifyStrictPQTx(decodedTx, prevOuts, NetworkMainnet); err != nil {
				t.Fatalf("VerifyStrictPQTx on wire round-tripped tx failed: %v", err)
			}

			// Wrong network domain context MUST fail signature verification.
			if err := VerifyStrictPQTx(decodedTx, prevOuts, NetworkTestnet); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("wrong network should fail with ErrInvalidSignature, got %v", err)
			}

			// Tampered output amount MUST fail signature verification.
			tamperedAmt := decodedTx.Copy()
			tamperedAmt.TxOut[0].Value -= 1
			if err := VerifyStrictPQTx(tamperedAmt, prevOuts, NetworkMainnet); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("tampered output amount should fail with ErrInvalidSignature, got %v", err)
			}

			// Tampered prevout amount (wrong sighash) MUST fail signature verification.
			badPrevOuts := []PrevOutput{{Value: prevOuts[0].Value + 1, ScriptPubKey: prevOuts[0].ScriptPubKey}}
			if err := VerifyStrictPQTx(decodedTx, badPrevOuts, NetworkMainnet); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("wrong prevout amount should fail with ErrInvalidSignature, got %v", err)
			}

			// Tampered signature byte MUST fail signature verification.
			tamperedSig := decodedTx.Copy()
			tamperedSig.TxIn[0].Witness[0][0] ^= 0x01
			if err := VerifyStrictPQTx(tamperedSig, prevOuts, NetworkMainnet); !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("bit-flipped signature should fail with ErrInvalidSignature, got %v", err)
			}
		})
	}
}

// =============================================================================
// 5. Multi-Leaf P2MR Merkle Tree (Pulsar Primary + Magnetar Cold Recovery)
// =============================================================================

func TestMultiLeafMerkleTree_PulsarPrimaryAndMagnetarRecovery(t *testing.T) {
	pulsar65, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0x71))
	if err != nil {
		t.Fatal(err)
	}
	magnetar192s, err := MagnetarSignerFromSeed(SchemeMagnetarSLHDSA192s, deterministicSeedN(96, 0x72))
	if err != nil {
		t.Fatal(err)
	}

	leaf0, err := NewLeaf(pulsar65.Scheme(), pulsar65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := NewLeaf(magnetar192s.Scheme(), magnetar192s.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	tree, err := BuildMerkleTree(leaf0, leaf1)
	if err != nil {
		t.Fatalf("BuildMerkleTree: %v", err)
	}
	vaultAddr, err := AddressFromTree(NetworkMainnet, tree)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := vaultAddr.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "bc1z") {
		t.Fatalf("vault address %q must start with bc1z", enc)
	}

	cb0, err := tree.ControlBlock(0)
	if err != nil {
		t.Fatal(err)
	}
	cb1, err := tree.ControlBlock(1)
	if err != nil {
		t.Fatal(err)
	}
	// A 2-leaf control block is 1 + 32 = 33 bytes: the control byte and one
	// sibling hash. There is no internal key. The control byte is the leaf
	// version with its low bit set.
	if len(cb0) != 33 || len(cb1) != 33 {
		t.Fatalf("control block lengths = (%d, %d), want (33, 33)", len(cb0), len(cb1))
	}
	if cb0[0] != PQLeafVersion|1 || cb1[0] != PQLeafVersion|1 {
		t.Fatalf("control bytes = (%#x, %#x), want %#x", cb0[0], cb1[0], PQLeafVersion|1)
	}

	prevTxID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// Spend via leaf 0 (Pulsar ML-DSA-65).
	tx0, po0 := sampleTx(prevTxID, 0, vaultAddr.ScriptPubKey(), 200_000, vaultAddr.ScriptPubKey(), 190_000)
	if err := SignInput(tx0, 0, po0, NetworkMainnet, pulsar65, cb0, SigHashDefault); err != nil {
		t.Fatalf("SignInput leaf0 (Pulsar): %v", err)
	}
	if err := VerifyStrictPQTx(tx0, po0, NetworkMainnet); err != nil {
		t.Fatalf("VerifyStrictPQTx leaf0 (Pulsar): %v", err)
	}

	// Spend via leaf 1 (Magnetar SLH-DSA-192s recovery).
	tx1, po1 := sampleTx(prevTxID, 1, vaultAddr.ScriptPubKey(), 200_000, vaultAddr.ScriptPubKey(), 190_000)
	if err := SignInput(tx1, 0, po1, NetworkMainnet, magnetar192s, cb1, SigHashAll); err != nil {
		t.Fatalf("SignInput leaf1 (Magnetar): %v", err)
	}
	if err := VerifyStrictPQTx(tx1, po1, NetworkMainnet); err != nil {
		t.Fatalf("VerifyStrictPQTx leaf1 (Magnetar): %v", err)
	}

	// Swapped control block MUST fail Merkle proof verification.
	badCB := tx0.Copy()
	badCB.TxIn[0].Witness[2] = cb1
	if err := VerifyStrictPQTx(badCB, po0, NetworkMainnet); !errors.Is(err, ErrMerkleProofMismatch) {
		t.Errorf("wrong Merkle control block should fail with ErrMerkleProofMismatch, got %v", err)
	}
}

// =============================================================================
// 6. Strict-PQ Rejection of Classical Key-Path Spends & X-Wing
// =============================================================================

func TestStrictPQ_RejectsClassicalKeyPathSpendsAndXWing(t *testing.T) {
	prog := deterministicSeed32(0x99)
	p2mrScript := BuildP2MRScriptPubKey(prog)
	prevTxID := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

	// 1. Classical 64-byte Schnorr Taproot key-path spend witness on a P2MR UTXO -> rejected!
	txKeyPath, po := sampleTx(prevTxID, 0, p2mrScript, 100_000, p2mrScript, 95_000)
	txKeyPath.TxIn[0].Witness = wire.TxWitness{make([]byte, 64)}
	if _, err := VerifyInput(txKeyPath, 0, po, NetworkMainnet); !errors.Is(err, ErrClassicalKeyPathForbidden) {
		t.Errorf("64B Schnorr key-path witness should fail with ErrClassicalKeyPathForbidden, got %v", err)
	}

	// 2. A P2WPKH-shaped witness (DER sig + 33B secp256k1 pubkey) reads as a
	// script and a control block whose control byte is malformed.
	txP2WPKH, _ := sampleTx(prevTxID, 0, p2mrScript, 100_000, p2mrScript, 95_000)
	txP2WPKH.TxIn[0].Witness = wire.TxWitness{make([]byte, 71), make([]byte, 33)}
	if _, err := VerifyInput(txP2WPKH, 0, po, NetworkMainnet); !errors.Is(err, ErrInvalidControlBlock) {
		t.Errorf("2-item secp256k1 witness should fail with ErrInvalidControlBlock, got %v", err)
	}

	// 3. Classical P2TR output in strict-PQ tx -> rejected!
	pulsar65, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0x88))
	if err != nil {
		t.Fatal(err)
	}
	fromAddr, err := AddressFromPubKey(NetworkMainnet, pulsar65.Scheme(), pulsar65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p2trOut := append([]byte{0x51, 0x20}, prog[:]...)
	txBadOut, poBadOut := sampleTx(prevTxID, 0, fromAddr.ScriptPubKey(), 100_000, p2trOut, 95_000)
	if err := SignInput(txBadOut, 0, poBadOut, NetworkMainnet, pulsar65, nil, SigHashDefault); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStrictPQTx(txBadOut, poBadOut, NetworkMainnet); !errors.Is(err, ErrClassicalKeyPathForbidden) {
		t.Errorf("P2TR output should fail VerifyStrictPQTx with ErrClassicalKeyPathForbidden, got %v", err)
	}

	// 4. Protocol guard: X-Wing and classical schemes rejected; Pulsar/Magnetar/Corona accepted.
	for _, forbidden := range []string{"x-wing", "xwing", "x25519", "secp256k1", "ecdsa", "schnorr", "cggmp21", "frost", "bls", "p2tr"} {
		if err := ValidateStrictPQProtocolName(forbidden); !errors.Is(err, ErrForbiddenScheme) {
			t.Errorf("protocol %q should be rejected with ErrForbiddenScheme, got %v", forbidden, err)
		}
	}
	for _, allowed := range []string{"pulsar-m-65", "pulsar-m-87", "magnetar", "corona"} {
		if err := ValidateStrictPQProtocolName(allowed); err != nil {
			t.Errorf("strict-PQ protocol %q should be allowed, got %v", allowed, err)
		}
	}
}

// =============================================================================
// 7. Bridge Deposit / Mint / Burn Validation & External L1 Opt-In Adapter
// =============================================================================

func TestBridgeValidator_DepositMintBurnAndExternalL1Ingress(t *testing.T) {
	pulsar65, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0xA1))
	if err != nil {
		t.Fatal(err)
	}
	pulsar87, err := PulsarSignerFromSeed(SchemePulsarMLDSA87, deterministicSeed32(0xA2))
	if err != nil {
		t.Fatal(err)
	}
	userSigner, err := PulsarSignerFromSeed(SchemePulsarMLDSA65, deterministicSeed32(0xA3))
	if err != nil {
		t.Fatal(err)
	}

	enforced := Rules{P2MR: true, PQLeaf: true}
	validator, err := NewBridgeValidator(NetworkMainnet, enforced, pulsar65.Scheme(), pulsar65.PublicKey(), 500_000_000)
	if err != nil {
		t.Fatal(err)
	}

	custodyAddr, err := AddressFromPubKey(NetworkMainnet, pulsar65.Scheme(), pulsar65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	custodyBech32m, err := custodyAddr.Encode()
	if err != nil {
		t.Fatal(err)
	}
	userAddr, err := AddressFromPubKey(NetworkMainnet, userSigner.Scheme(), userSigner.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	userBech32m, err := userAddr.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// Build signed PQ deposit tx paying custodyAddr.
	prevTxID := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	depTx, depPO := sampleTx(prevTxID, 0, userAddr.ScriptPubKey(), 150_000_000, custodyAddr.ScriptPubKey(), 100_000_000)
	if err := SignInput(depTx, 0, depPO, NetworkMainnet, userSigner, nil, SigHashDefault); err != nil {
		t.Fatal(err)
	}

	// Valid strict-PQ native deposit (qBTC / LBTC / ZBTC) — unconditional default.
	for _, asset := range []string{"qBTC", "LBTC", "ZBTC"} {
		if err := validator.ValidateDeposit(DepositValidationRequest{
			Asset:          asset,
			DepositAddress: custodyBech32m,
			AmountSat:      100_000_000,
			ProtocolName:   "pulsar-m-65",
			Tx:             depTx,
			PrevOuts:       depPO,
		}); err != nil {
			t.Fatalf("ValidateDeposit(%s): %v", asset, err)
		}
	}

	// Where consensus does not enforce P2MR and PQ leaves, which is Bitcoin
	// mainnet today, the same deposit is refused: the output would be
	// anyone-can-spend.
	for _, rules := range []Rules{{}, {P2MR: true}} {
		unenforced, err := NewBridgeValidator(NetworkMainnet, rules, pulsar65.Scheme(), pulsar65.PublicKey(), 500_000_000)
		if err != nil {
			t.Fatal(err)
		}
		if err := unenforced.ValidateDeposit(DepositValidationRequest{
			Asset:          "LBTC",
			DepositAddress: custodyBech32m,
			AmountSat:      100_000_000,
			ProtocolName:   "pulsar-m-65",
			Tx:             depTx,
			PrevOuts:       depPO,
		}); !errors.Is(err, ErrNotEnforced) {
			t.Errorf("deposit under rules %+v should fail with ErrNotEnforced, got %v", rules, err)
		}
	}

	// A deposit to a P2MR address the committee does not control is refused.
	if err := validator.ValidateDeposit(DepositValidationRequest{
		Asset:          "LBTC",
		DepositAddress: userBech32m,
		AmountSat:      100_000_000,
		ProtocolName:   "pulsar-m-65",
	}); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Errorf("deposit to a non-custody address should fail with ErrStrictPQPolicyViolation, got %v", err)
	}

	// Native deposit path MUST reject classical external Bitcoin L1 P2WPKH addresses.
	if err := validator.ValidateDeposit(DepositValidationRequest{
		Asset:          "LBTC",
		DepositAddress: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		AmountSat:      100_000_000,
		ProtocolName:   "pulsar-m-65",
	}); !errors.Is(err, ErrClassicalScriptRejected) {
		t.Errorf("classical P2WPKH deposit on native PQ path should fail with ErrClassicalScriptRejected, got %v", err)
	}

	// Valid standard-value MintAttestation signed by pinned Pulsar-65 key.
	att := MintAttestation{
		Asset:          "qBTC",
		SourceTxID:     depTx.TxHash().String(),
		SourceVout:     0,
		DepositAddress: custodyBech32m,
		DestChainID:    96369,
		DestRecipient:  "0x1111111111111111111111111111111111111111",
		AmountSat:      100_000_000,
		Scheme:         pulsar65.Scheme(),
		CustodyPubKey:  pulsar65.PublicKey(),
	}
	sig, err := pulsar65.Sign(att.Digest(), NetworkMainnet)
	if err != nil {
		t.Fatal(err)
	}
	att.Signature = sig
	if err := validator.ValidateMintAttestation(att); err != nil {
		t.Fatalf("ValidateMintAttestation(standard): %v", err)
	}

	// Above high-value cap (500M sat): Pulsar-65 MUST be rejected, Pulsar-87 MUST succeed!
	hvAtt := att
	hvAtt.AmountSat = 600_000_000
	hvSig65, _ := pulsar65.Sign(hvAtt.Digest(), NetworkMainnet)
	hvAtt.Signature = hvSig65
	if err := validator.ValidateMintAttestation(hvAtt); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Errorf("above-cap mint with Pulsar-65 should fail with ErrStrictPQPolicyViolation, got %v", err)
	}

	hvAtt.Scheme = pulsar87.Scheme()
	hvAtt.CustodyPubKey = pulsar87.PublicKey()
	hvSig87, err := pulsar87.Sign(hvAtt.Digest(), NetworkMainnet)
	if err != nil {
		t.Fatal(err)
	}
	hvAtt.Signature = hvSig87
	// A valid signature under a scheme with no pinned key is refused: naming
	// another scheme must never substitute another key.
	if err := validator.ValidateMintAttestation(hvAtt); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Fatalf("above-cap mint under an unpinned scheme should fail with ErrStrictPQPolicyViolation, got %v", err)
	}
	if err := validator.Pin(pulsar87.Scheme(), pulsar87.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if err := validator.ValidateMintAttestation(hvAtt); err != nil {
		t.Fatalf("above-cap mint with the pinned Pulsar-87 key should pass, got %v", err)
	}
	// A different key under the pinned scheme is refused.
	forged := hvAtt
	forged.CustodyPubKey = userSigner.PublicKey()
	forged.Scheme = userSigner.Scheme()
	forged.AmountSat = 100_000_000
	forgedSig, err := userSigner.Sign(forged.Digest(), NetworkMainnet)
	if err != nil {
		t.Fatal(err)
	}
	forged.Signature = forgedSig
	if err := validator.ValidateMintAttestation(forged); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Fatalf("mint signed by a non-committee key should fail with ErrStrictPQPolicyViolation, got %v", err)
	}

	// Explicit opt-in external Bitcoin L1 legacy ingress adapter:
	// Classical external Bitcoin L1 P2WPKH deposit settles into 100% PQ qBTC/LBTC
	// attested by Pulsar ML-DSA-65. Without explicit opt-in it is refused.
	l1Ingress := ExternalL1IngressSettlement{
		AllowLegacyExternalL1: false,
		ExternalL1TxID:        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
		ExternalL1Vout:        0,
		ExternalL1DepositAddr: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		Asset:                 "LBTC",
		DestChainID:           96369,
		DestRecipient:         "0x2222222222222222222222222222222222222222",
		AmountSat:             50_000_000,
		Scheme:                pulsar65.Scheme(),
		CustodyPubKey:         pulsar65.PublicKey(),
	}
	l1Sig, err := pulsar65.Sign(l1Ingress.Digest(), NetworkMainnet)
	if err != nil {
		t.Fatal(err)
	}
	l1Ingress.Signature = l1Sig
	if err := validator.ValidateExternalL1IngressSettlement(l1Ingress); !errors.Is(err, ErrStrictPQPolicyViolation) {
		t.Errorf("external L1 ingress without explicit opt-in should fail with ErrStrictPQPolicyViolation, got %v", err)
	}
	l1Ingress.AllowLegacyExternalL1 = true
	if err := validator.ValidateExternalL1IngressSettlement(l1Ingress); err != nil {
		t.Fatalf("external L1 ingress with explicit opt-in and Pulsar-65 attestation should pass, got %v", err)
	}

	// Valid burn release back to the user's P2MR address.
	relTx, relPO := sampleTx(depTx.TxHash().String(), 0, custodyAddr.ScriptPubKey(), 100_000_000, userAddr.ScriptPubKey(), 99_000_000)
	if err := SignInput(relTx, 0, relPO, NetworkMainnet, pulsar65, nil, SigHashAll); err != nil {
		t.Fatal(err)
	}
	if err := validator.ValidateBurnRelease(BurnReleaseRequest{
		Asset:            "qBTC",
		RecipientAddress: userBech32m,
		AmountSat:        99_000_000,
		ReleaseTx:        relTx,
		PrevOuts:         relPO,
	}); err != nil {
		t.Fatalf("ValidateBurnRelease: %v", err)
	}
}
