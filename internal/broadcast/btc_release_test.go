package broadcast

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
)

// segwitTx is a transaction with witness data, for which the hash of the
// serialized bytes (wtxid) is not the txid.
func segwitTx(t *testing.T) (raw []byte, tx *wire.MsgTx) {
	t.Helper()
	tx = wire.NewMsgTx(2)
	in := wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{0x01}, 0), nil, nil)
	in.Witness = wire.TxWitness{bytes.Repeat([]byte{0x30}, 71), bytes.Repeat([]byte{0x02}, 33)}
	tx.AddTxIn(in)
	tx.AddTxOut(wire.NewTxOut(50_000, append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x11}, 20)...)))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), tx
}

func TestBTCTxID_IsNotTheWitnessHash(t *testing.T) {
	raw, tx := segwitTx(t)
	got, err := BTCTxID(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got != tx.TxHash().String() {
		t.Fatalf("BTCTxID = %s, want txid %s", got, tx.TxHash())
	}
	if got == tx.WitnessHash().String() {
		t.Fatal("BTCTxID returned the wtxid")
	}
	if _, err := BTCTxID([]byte{0xde, 0xad, 0xbe, 0xef}); err == nil {
		t.Error("BTCTxID accepted bytes that are not a transaction")
	}
}

// A release the node already has must come back under the id the status
// endpoint knows it by. Before, the recovery path returned the wtxid, and the
// confirmation watcher then polled an id no node resolves.
func TestBroadcastBTC_AlreadyKnownReturnsTheTxID(t *testing.T) {
	raw, tx := segwitTx(t)
	for _, body := range []string{
		"sendrawtransaction RPC error: txn-already-known",
		// Bitcoin Core 26+: mined, outputs unspent.
		`sendrawtransaction RPC error: {"code":-27,"message":"Transaction outputs already in utxo set"}`,
	} {
		srv := newMempoolSpaceServer(t)
		srv.responseCode = 400
		srv.responseBody = body
		c := &Client{Timeout: time.Second, RPCURLOverrides: map[string]string{"BITCOIN_MAINNET": srv.server.URL}}
		res, err := c.Broadcast(context.Background(), "BITCOIN_MAINNET", hex.EncodeToString(raw))
		if err != nil {
			t.Fatalf("%q: want success, got %v", body, err)
		}
		if res.TxHash != tx.TxHash().String() {
			t.Errorf("%q: TxHash = %s, want txid %s", body, res.TxHash, tx.TxHash())
		}
	}
}

func TestConfirmationStatus(t *testing.T) {
	const txid = "3a1b89b3a9e2d8f0c4b71d1a4e2c8f7b5d3c9a7e6f1b4a2c8d9e5f3a1b6c8d4e"
	code, body := http.StatusOK, `{"confirmed":true,"block_height":800000}`
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	// The operator's node, not the built-in default.
	c := &Client{Timeout: time.Second, RPCURLOverrides: map[string]string{"BITCOIN_TESTNET": srv.URL + "/api/tx"}}

	confirmed, err := c.ConfirmationStatus(context.Background(), "BITCOIN_TESTNET", txid)
	if err != nil || !confirmed {
		t.Fatalf("mined: confirmed=%v err=%v", confirmed, err)
	}
	if path != "/api/tx/"+txid+"/status" {
		t.Fatalf("asked %q, want the override node's status endpoint", path)
	}

	body = `{"confirmed":false}`
	if confirmed, err = c.ConfirmationStatus(context.Background(), "BITCOIN_TESTNET", txid); err != nil || confirmed {
		t.Fatalf("in mempool: confirmed=%v err=%v", confirmed, err)
	}

	// Replaced, evicted or never seen: not confirmed, and not an error,
	// so the caller can fee-bump it.
	code, body = http.StatusNotFound, "Transaction not found"
	if confirmed, err = c.ConfirmationStatus(context.Background(), "BITCOIN_TESTNET", txid); err != nil || confirmed {
		t.Fatalf("unknown tx: confirmed=%v err=%v, want false, nil", confirmed, err)
	}

	// An outage is an error: the caller must not conclude anything.
	code, body = http.StatusServiceUnavailable, "upstream down"
	if _, err = c.ConfirmationStatus(context.Background(), "BITCOIN_TESTNET", txid); err == nil {
		t.Fatal("503 must be an error")
	}
	if _, err = c.ConfirmationStatus(context.Background(), "ETHEREUM_MAINNET", txid); err == nil {
		t.Fatal("non-Bitcoin network must be refused")
	}
}
