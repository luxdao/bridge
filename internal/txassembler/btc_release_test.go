package txassembler

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/wire"

	"lux.network/bridge/internal/pqbtc"
)

// sampleKeyOne is the private key of sampleCompressedPubKey (the generator).
func sampleKeyOne() *btcec.PrivateKey {
	priv, _ := btcec.PrivKeyFromBytes(append(make([]byte, 31), 1))
	return priv
}

// signBTCSighashes signs each digest the way the MPC does: plain ECDSA, r
// and s returned as integers.
func signBTCSighashes(t *testing.T, priv *btcec.PrivateKey, sighashes [][]byte) []BTCECDSASig {
	t.Helper()
	sigs := make([]BTCECDSASig, len(sighashes))
	for i, digest := range sighashes {
		der := ecdsa.Sign(priv, digest).Serialize()
		// DER: 0x30 len 0x02 rlen r 0x02 slen s
		rLen := int(der[3])
		r := new(big.Int).SetBytes(der[4 : 4+rLen])
		sLen := int(der[5+rLen])
		s := new(big.Int).SetBytes(der[6+rLen : 6+rLen+sLen])
		sigs[i] = BTCECDSASig{R: r, S: s}
	}
	return sigs
}

// Recipient addresses of every standard type, from BIP-173, BIP-350 and the
// BIP-360 single-leaf construction vector.
const (
	destP2PKH  = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"
	destP2SH   = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
	destP2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	destP2WSH  = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"
	destP2TR   = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
	destP2MR   = "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k"
	destV16    = "BC1SW50QGDZ25J"
)

func releaseAssembler(t *testing.T, utxos ...BTCUTXO) (*BTCAssembler, string, *stubBTCFetcher) {
	t.Helper()
	addr := bech32AddressFor(t, &chaincfg.MainNetParams, sampleCompressedPubKey)
	fetch := &stubBTCFetcher{utxos: map[string][]BTCUTXO{addr: utxos}}
	return NewBTCAssembler(BTCMainnet, fetch, &stubFeeEstimator{rate: 5}), addr, fetch
}

// TestBTCAssembler_PaysEveryEnforcedDestination: a release pays any address
// type Bitcoin enforces, sizes the fee for the real output, and the signed
// transaction passes the script interpreter.
func TestBTCAssembler_PaysEveryEnforcedDestination(t *testing.T) {
	for _, dest := range []string{destP2PKH, destP2SH, destP2WPKH, destP2WSH, destP2TR} {
		t.Run(dest[:6], func(t *testing.T) {
			asm, from, _ := releaseAssembler(t, BTCUTXO{TxID: sampleTxIDHex, Vout: 0, Value: 100_000})
			if _, err := asm.Rules.Destination(BTCMainnet, dest); err != nil {
				t.Fatalf("Destination: %v", err)
			}
			sighashes, unsigned, err := asm.PreSign(context.Background(), BTCSpec{
				FromAddress: from, FromPubKey: sampleCompressedPubKey, ToAddress: dest, ValueSat: 50_000,
			})
			if err != nil {
				t.Fatalf("PreSign: %v", err)
			}
			want, err := pqbtc.DecodeDestination(dest, pqbtc.NetworkMainnet)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(unsigned.Tx.TxOut[0].PkScript, want) || unsigned.Tx.TxOut[0].Value != 50_000 {
				t.Fatalf("output 0 = %x / %d sat", unsigned.Tx.TxOut[0].PkScript, unsigned.Tx.TxOut[0].Value)
			}
			raw, _, err := asm.Finalize(unsigned, signBTCSighashes(t, sampleKeyOne(), sighashes))
			if err != nil {
				t.Fatalf("Finalize: %v", err)
			}
			var tx wire.MsgTx
			if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
				t.Fatal(err)
			}
			// The fee must cover the real size at the requested rate.
			weight := tx.SerializeSizeStripped()*3 + tx.SerializeSize()
			vsize := int64((weight + 3) / 4)
			if unsigned.FeeSat < vsize*5 {
				t.Errorf("fee %d sat underpays %d vB at 5 sat/vB", unsigned.FeeSat, vsize)
			}
		})
	}
}

// TestBTCAssembler_RefusesUnenforcedDestinations: Bitcoin validates a
// witness program it has no rule for as anyone-can-spend. Paying one before
// its soft fork activates gives the coins to whoever mines the spend.
func TestBTCAssembler_RefusesUnenforcedDestinations(t *testing.T) {
	asm, from, _ := releaseAssembler(t, BTCUTXO{TxID: sampleTxIDHex, Vout: 0, Value: 100_000})
	spec := func(to string) BTCSpec {
		return BTCSpec{FromAddress: from, FromPubKey: sampleCompressedPubKey, ToAddress: to, ValueSat: 50_000}
	}
	for _, dest := range []string{destP2MR, destV16, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "not-an-address", ""} {
		if _, err := asm.Rules.Destination(BTCMainnet, dest); !errors.Is(err, ErrBTCInvalidRelease) {
			t.Errorf("Destination(%q) = %v, want ErrBTCInvalidRelease", dest, err)
		}
		if _, _, err := asm.PreSign(context.Background(), spec(dest)); !errors.Is(err, ErrBTCInvalidRelease) {
			t.Errorf("PreSign to %q = %v, want ErrBTCInvalidRelease", dest, err)
		}
	}

	// Once the operator records BIP-360 as active, P2MR is payable; a
	// program of another form still is not.
	asm.Rules = BTCRules{BTCMainnet: {P2MR: true}}
	sighashes, unsigned, err := asm.PreSign(context.Background(), spec(destP2MR))
	if err != nil {
		t.Fatalf("PreSign to P2MR with BIP-360 active: %v", err)
	}
	if got := unsigned.Tx.TxOut[0].PkScript; len(got) != 34 || got[0] != 0x52 || got[1] != 0x20 {
		t.Fatalf("P2MR output script = %x", got)
	}
	if _, _, err := asm.Finalize(unsigned, signBTCSighashes(t, sampleKeyOne(), sighashes)); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	if _, _, err := asm.PreSign(context.Background(), spec(destV16)); !errors.Is(err, ErrBTCInvalidRelease) {
		t.Errorf("PreSign to an unlisted witness program = %v, want ErrBTCInvalidRelease", err)
	}
	// The rules are per network: the same Merkle root on testnet, where
	// nothing is recorded as active, stays refused until it is.
	mainnetP2MR, err := pqbtc.DecodeAddress(destP2MR)
	if err != nil {
		t.Fatal(err)
	}
	testnetAddr, err := pqbtc.NewP2MRAddress(pqbtc.NetworkTestnet, mainnetP2MR.Program)
	if err != nil {
		t.Fatal(err)
	}
	testnetP2MR, err := testnetAddr.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := asm.Rules.Destination(BTCTestnet, testnetP2MR); !errors.Is(err, pqbtc.ErrNotEnforced) {
		t.Errorf("testnet has no P2MR rule, got %v", err)
	}
	asm.Rules[BTCTestnet] = pqbtc.Rules{P2MR: true}
	if _, err := asm.Rules.Destination(BTCTestnet, testnetP2MR); err != nil {
		t.Errorf("testnet P2MR with the rule recorded: %v", err)
	}

	// BIP-361 Phase A: change cannot return to a legacy address, so the
	// release wallet must migrate first.
	asm.Rules = BTCRules{BTCMainnet: {P2MR: true, Sunset: pqbtc.PhaseA}}
	if _, _, err := asm.PreSign(context.Background(), spec(destP2MR)); !errors.Is(err, ErrBTCInvalidRelease) {
		t.Errorf("PreSign under Phase A = %v, want ErrBTCInvalidRelease", err)
	}
}

func TestBTCAssembler_PreSign_RejectsUnbuildableReleases(t *testing.T) {
	asm, from, _ := releaseAssembler(t, BTCUTXO{TxID: sampleTxIDHex, Vout: 0, Value: 100_000})
	other := sampleKeyOne().PubKey().SerializeCompressed()
	other[1] ^= 0x01 // a well-formed key that does not own the address
	cases := map[string]BTCSpec{
		"dust":          {FromAddress: from, FromPubKey: sampleCompressedPubKey, ToAddress: destP2WPKH, ValueSat: 545},
		"foreign key":   {FromAddress: from, FromPubKey: other, ToAddress: destP2WPKH, ValueSat: 50_000},
		"wrong network": {FromAddress: bech32AddressFor(t, &chaincfg.TestNet3Params, sampleCompressedPubKey), FromPubKey: sampleCompressedPubKey, ToAddress: destP2WPKH, ValueSat: 50_000},
	}
	for name, spec := range cases {
		if _, _, err := asm.PreSign(context.Background(), spec); !errors.Is(err, ErrBTCInvalidRelease) {
			t.Errorf("%s: got %v, want ErrBTCInvalidRelease", name, err)
		}
	}
}

// TestBTCAssembler_Finalize_RejectsBadSignatures: nothing the MPC returns is
// trusted. A signature under another key, over another digest, or for a
// transaction altered after PreSign does not produce bytes.
func TestBTCAssembler_Finalize_RejectsBadSignatures(t *testing.T) {
	asm, from, _ := releaseAssembler(t,
		BTCUTXO{TxID: sampleTxIDHex, Vout: 0, Value: 60_000},
		BTCUTXO{TxID: sampleTxIDHex, Vout: 1, Value: 60_000})
	sighashes, unsigned, err := asm.PreSign(context.Background(), BTCSpec{
		FromAddress: from, FromPubKey: sampleCompressedPubKey, ToAddress: destP2TR, ValueSat: 100_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sighashes) != 2 {
		t.Fatalf("want 2 inputs, got %d", len(sighashes))
	}
	good := signBTCSighashes(t, sampleKeyOne(), sighashes)
	raw, txid, err := asm.Finalize(unsigned, good)
	if err != nil {
		t.Fatalf("Finalize with valid signatures: %v", err)
	}
	if len(raw) == 0 || len(txid) != 64 {
		t.Fatalf("raw=%d bytes txid=%q", len(raw), txid)
	}
	for i := range unsigned.Tx.TxIn {
		if len(unsigned.Tx.TxIn[i].Witness) != 0 {
			t.Fatal("Finalize modified the unsigned transaction")
		}
	}

	wrongKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x02}, 32))
	swapped := []BTCECDSASig{good[1], good[0]}
	highS := []BTCECDSASig{good[0], {R: good[1].R, S: new(big.Int).Sub(secp256k1N, good[1].S)}}
	for name, sigs := range map[string][]BTCECDSASig{
		"wrong key":      signBTCSighashes(t, wrongKey, sighashes),
		"wrong digest":   signBTCSighashes(t, sampleKeyOne(), [][]byte{sighashes[0], bytes.Repeat([]byte{0x33}, 32)}),
		"swapped inputs": swapped,
		"one bad of two": {good[0], {R: big.NewInt(1), S: big.NewInt(2)}},
	} {
		if _, _, err := asm.Finalize(unsigned, sigs); err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Errorf("%s: Finalize = %v, want a verification failure", name, err)
		}
	}
	// A high-s signature is the same signature; Finalize normalizes it.
	if _, _, err := asm.Finalize(unsigned, highS); err != nil {
		t.Errorf("high-s signature should normalize and verify: %v", err)
	}
	// An output changed after the digests were signed.
	tampered := *unsigned
	tampered.Tx = unsigned.Tx.Copy()
	tampered.Tx.TxOut[0].Value += 1_000
	if _, _, err := asm.Finalize(&tampered, good); err == nil {
		t.Error("Finalize accepted signatures for a different transaction")
	}
}

// TestBTCAssembler_PinnedInputsMakeARealReplacement is the fee-bump case. The
// first attempt sits in the mempool, so the UTXO source no longer lists its
// input and offers another. The rebuild must still spend the first attempt's
// input: only then do the two conflict and at most one confirms.
func TestBTCAssembler_PinnedInputsMakeARealReplacement(t *testing.T) {
	const otherTxID = "00000000000000000000000000000000000000000000000000000000000000aa"
	asm, from, fetch := releaseAssembler(t, BTCUTXO{TxID: sampleTxIDHex, Vout: 0, Value: 100_000})
	spec := BTCSpec{FromAddress: from, FromPubKey: sampleCompressedPubKey, ToAddress: destP2WPKH, ValueSat: 50_000}

	_, first, err := asm.PreSign(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	firstIn := first.Tx.TxIn[0].PreviousOutPoint

	// The mempool now holds the first attempt.
	fetch.utxos[from] = []BTCUTXO{{TxID: otherTxID, Vout: 0, Value: 500_000}}

	// Without the pin the rebuild is an independent second payment.
	_, unpinned, err := asm.PreSign(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if unpinned.Tx.TxIn[0].PreviousOutPoint == firstIn {
		t.Fatal("test premise broken: unpinned rebuild reused the input")
	}

	spec.Inputs = []BTCUTXO{{TxID: first.Inputs[0].TxID, Vout: first.Inputs[0].Vout, Value: first.Inputs[0].PrevValue}}
	spec.MinFeeRateSatPerVB = first.FeeRateSatPerVB * 3
	sighashes, rebuilt, err := asm.PreSign(context.Background(), spec)
	if err != nil {
		t.Fatalf("PreSign rebuild: %v", err)
	}
	if len(rebuilt.Tx.TxIn) != 1 || rebuilt.Tx.TxIn[0].PreviousOutPoint != firstIn {
		t.Fatalf("rebuild spends %v, want exactly the first attempt's input %v", rebuilt.Tx.TxIn, firstIn)
	}
	if rebuilt.FeeSat <= first.FeeSat {
		t.Errorf("rebuild fee %d must exceed the first attempt's %d", rebuilt.FeeSat, first.FeeSat)
	}
	if rebuilt.Tx.TxOut[0].Value != 50_000 {
		t.Errorf("recipient amount changed to %d", rebuilt.Tx.TxOut[0].Value)
	}
	if _, _, err := asm.Finalize(rebuilt, signBTCSighashes(t, sampleKeyOne(), sighashes)); err != nil {
		t.Fatalf("Finalize rebuild: %v", err)
	}

	// When the pinned input cannot carry the new fee, further inputs are
	// added to it, never substituted for it.
	spec.ValueSat = 99_900
	_, topped, err := asm.PreSign(context.Background(), spec)
	if err != nil {
		t.Fatalf("PreSign topped-up rebuild: %v", err)
	}
	if len(topped.Tx.TxIn) != 2 || topped.Tx.TxIn[0].PreviousOutPoint != firstIn {
		t.Fatalf("topped-up rebuild inputs = %v, want the pinned input first plus one more", topped.Tx.TxIn)
	}
}

func TestParseBTCRules(t *testing.T) {
	rules, err := ParseBTCRules(" testnet = p2mr , mainnet=p2mr+sunset-a ")
	if err != nil {
		t.Fatal(err)
	}
	if !rules[BTCTestnet].P2MR || rules[BTCTestnet].Sunset != pqbtc.PhaseNone {
		t.Errorf("testnet = %+v", rules[BTCTestnet])
	}
	if !rules[BTCMainnet].P2MR || rules[BTCMainnet].Sunset != pqbtc.PhaseA {
		t.Errorf("mainnet = %+v", rules[BTCMainnet])
	}
	if empty, err := ParseBTCRules(""); err != nil || len(empty) != 0 {
		t.Errorf("empty = %v, %v", empty, err)
	}
	for _, bad := range []string{"p2mr", "signet=p2mr", "mainnet=taproot2", "mainnet=p2mr,mainnet=p2mr", "mainnet=pqleaf"} {
		if _, err := ParseBTCRules(bad); err == nil {
			t.Errorf("ParseBTCRules(%q) accepted", bad)
		}
	}
}
