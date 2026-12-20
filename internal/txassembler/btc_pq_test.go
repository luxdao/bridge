// Copyright (C) 2024-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package txassembler

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/btcsuite/btcd/wire"

	"lux.network/bridge/internal/pqbtc"
)

func TestPQBTCAssembler_EndToEnd_PulsarAndMagnetar(t *testing.T) {
	var pSeed [32]byte
	for i := range pSeed {
		pSeed[i] = byte(i*13 + 9)
	}
	pulsar65, err := pqbtc.PulsarSignerFromSeed(pqbtc.SchemePulsarMLDSA65, pSeed)
	if err != nil {
		t.Fatal(err)
	}
	mSeed := make([]byte, 96)
	for i := range mSeed {
		mSeed[i] = byte(i*11 + 3)
	}
	magnetar192s, err := pqbtc.MagnetarSignerFromSeed(pqbtc.SchemeMagnetarSLHDSA192s, mSeed)
	if err != nil {
		t.Fatal(err)
	}

	recipAddr, err := pqbtc.AddressFromPubKey(pqbtc.NetworkMainnet, pulsar65.Scheme(), pulsar65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	recipStr, err := recipAddr.Encode()
	if err != nil {
		t.Fatal(err)
	}

	assembler := NewPQBTCAssembler()

	for _, tc := range []struct {
		name   string
		signer pqbtc.Signer
	}{
		{"pulsar_mldsa65", pulsar65},
		{"magnetar_slhdsa192s", magnetar192s},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fromAddr, err := pqbtc.AddressFromPubKey(pqbtc.NetworkMainnet, tc.signer.Scheme(), tc.signer.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			fromStr, err := fromAddr.Encode()
			if err != nil {
				t.Fatal(err)
			}

			spec := PQBTCReleaseSpec{
				Network:        pqbtc.NetworkMainnet,
				Rules:          pqbtc.Rules{P2MR: true, PQLeaf: true},
				FromAddress:    fromStr,
				ToAddress:      recipStr,
				ValueSat:       1_000_000,
				Scheme:         tc.signer.Scheme(),
				FromPubKey:     tc.signer.PublicKey(),
				FeeRateSatPerV: 12,
				HashType:       pqbtc.SigHashAll,
				UTXOs: []PQBTCUTXO{
					{
						TxID:     "1111111111111111111111111111111111111111111111111111111111111111",
						Vout:     0,
						Value:    700_000,
						PKScript: fromAddr.ScriptPubKey(),
					},
					{
						TxID:     "2222222222222222222222222222222222222222222222222222222222222222",
						Vout:     1,
						Value:    800_000,
						PKScript: fromAddr.ScriptPubKey(),
					},
				},
			}

			unsigned, sighashes, err := assembler.PreSign(context.Background(), spec)
			if err != nil {
				t.Fatalf("PreSign: %v", err)
			}
			if len(sighashes) != 2 {
				t.Fatalf("expected 2 selected UTXOs / sighashes, got %d", len(sighashes))
			}
			if unsigned.ChangeSat <= 0 || unsigned.FeeSat <= 0 {
				t.Fatalf("expected positive change (%d) and fee (%d)", unsigned.ChangeSat, unsigned.FeeSat)
			}

			sigs := make([][]byte, len(sighashes))
			for i, sh := range sighashes {
				sig, err := tc.signer.Sign(sh, pqbtc.NetworkMainnet)
				if err != nil {
					t.Fatalf("Sign input %d: %v", i, err)
				}
				sigs[i] = sig
			}

			rawTx, txid, err := assembler.Finalize(unsigned, sigs)
			if err != nil {
				t.Fatalf("Finalize: %v", err)
			}
			if len(rawTx) == 0 || len(txid) != 64 {
				t.Fatalf("unexpected rawTx len=%d txid=%q", len(rawTx), txid)
			}

			// Deserialize wire tx and verify independently.
			parsed := wire.NewMsgTx(2)
			if err := parsed.Deserialize(bytes.NewReader(rawTx)); err != nil {
				t.Fatalf("Deserialize raw tx: %v", err)
			}
			if parsed.TxHash().String() != txid {
				t.Errorf("txid mismatch: parsed=%s, finalize=%s", parsed.TxHash().String(), txid)
			}
			if err := pqbtc.VerifyStrictPQTx(parsed, unsigned.PrevOuts, pqbtc.NetworkMainnet); err != nil {
				t.Fatalf("independent VerifyStrictPQTx failed: %v", err)
			}

			// Tampered signature MUST fail Finalize self-verification.
			badSigs := [][]byte{append([]byte(nil), sigs[0]...), append([]byte(nil), sigs[1]...)}
			badSigs[1][0] ^= 0xff
			if _, _, err := assembler.Finalize(unsigned, badSigs); !errors.Is(err, pqbtc.ErrInvalidSignature) {
				t.Errorf("tampered signature should fail Finalize with ErrInvalidSignature, got %v", err)
			}
		})
	}
}

func TestPQBTCAssembler_RejectsClassicalRecipientAndUTXO(t *testing.T) {
	var pSeed [32]byte
	pSeed[0] = 0x55
	pulsar65, err := pqbtc.PulsarSignerFromSeed(pqbtc.SchemePulsarMLDSA65, pSeed)
	if err != nil {
		t.Fatal(err)
	}
	fromAddr, err := pqbtc.AddressFromPubKey(pqbtc.NetworkMainnet, pulsar65.Scheme(), pulsar65.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	fromStr, err := fromAddr.Encode()
	if err != nil {
		t.Fatal(err)
	}

	assembler := NewPQBTCAssembler()

	// Classical P2WPKH recipient address MUST be rejected.
	_, _, err = assembler.PreSign(context.Background(), PQBTCReleaseSpec{
		Network:     pqbtc.NetworkMainnet,
		Rules:       pqbtc.Rules{P2MR: true, PQLeaf: true},
		FromAddress: fromStr,
		ToAddress:   "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		ValueSat:    50_000,
		Scheme:      pulsar65.Scheme(),
		FromPubKey:  pulsar65.PublicKey(),
		UTXOs: []PQBTCUTXO{{
			TxID:  "3333333333333333333333333333333333333333333333333333333333333333",
			Vout:  0,
			Value: 100_000,
		}},
	})
	if !errors.Is(err, pqbtc.ErrClassicalScriptRejected) {
		t.Errorf("classical P2WPKH recipient should fail with ErrClassicalScriptRejected, got %v", err)
	}

	// Classical P2TR Taproot UTXO scriptPubKey MUST be rejected.
	p2trScript := append([]byte{0x51, 0x20}, pSeed[:]...)
	_, _, err = assembler.PreSign(context.Background(), PQBTCReleaseSpec{
		Network:     pqbtc.NetworkMainnet,
		Rules:       pqbtc.Rules{P2MR: true, PQLeaf: true},
		FromAddress: fromStr,
		ToAddress:   fromStr,
		ValueSat:    50_000,
		Scheme:      pulsar65.Scheme(),
		FromPubKey:  pulsar65.PublicKey(),
		UTXOs: []PQBTCUTXO{{
			TxID:     "3333333333333333333333333333333333333333333333333333333333333333",
			Vout:     0,
			Value:    100_000,
			PKScript: p2trScript,
		}},
	})
	if !errors.Is(err, pqbtc.ErrClassicalKeyPathForbidden) {
		t.Errorf("classical P2TR UTXO should fail with ErrClassicalKeyPathForbidden, got %v", err)
	}

	// A chain that does not enforce P2MR and PQ signature leaves, which is
	// Bitcoin mainnet today, gets no release: the outputs would be
	// anyone-can-spend.
	for _, rules := range []pqbtc.Rules{{}, {P2MR: true}} {
		_, _, err = assembler.PreSign(context.Background(), PQBTCReleaseSpec{
			Network:     pqbtc.NetworkMainnet,
			Rules:       rules,
			FromAddress: fromStr,
			ToAddress:   fromStr,
			ValueSat:    50_000,
			Scheme:      pulsar65.Scheme(),
			FromPubKey:  pulsar65.PublicKey(),
			UTXOs: []PQBTCUTXO{{
				TxID:  "3333333333333333333333333333333333333333333333333333333333333333",
				Vout:  0,
				Value: 100_000,
			}},
		})
		if !errors.Is(err, pqbtc.ErrNotEnforced) {
			t.Errorf("rules %+v should fail with ErrNotEnforced, got %v", rules, err)
		}
	}
}
