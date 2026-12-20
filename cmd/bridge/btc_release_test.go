package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"lux.network/bridge/internal/bchain"
	"lux.network/bridge/internal/broadcast"
	"lux.network/bridge/internal/mchain"
	"lux.network/bridge/internal/pqbtc"
	"lux.network/bridge/internal/txassembler"
)

const btcTestNet = "BITCOIN_TESTNET"

// btcSampleRawTx is a well-formed Bitcoin transaction for tests whose
// broadcaster is a stub.
var btcSampleRawTx = func() string {
	tx := wire.NewMsgTx(2)
	tx.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 1}, nil, nil))
	tx.AddTxOut(wire.NewTxOut(50_000, append([]byte{0x00, 0x14}, bytes.Repeat([]byte{0x11}, 20)...)))
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf.Bytes())
}()

// btcTestChain is a Bitcoin node as the bridge sees one: an Esplora UTXO
// listing that drops an output once a mempool transaction spends it, a
// mempool with replace-by-fee, and blocks. It is the UTXO source, fee
// estimator, broadcaster and confirmation checker of the drivers under test.
type btcTestChain struct {
	mu        sync.Mutex
	outputs   map[wire.OutPoint]*wire.TxOut // every confirmed output ever created
	spent     map[wire.OutPoint]bool        // spent by a confirmed transaction
	mempool   map[string]*wire.MsgTx
	confirmed map[string]*wire.MsgTx
	feeRate   int64
	nextCoin  byte
	// loseAnswers makes that many broadcasts take effect on the node while
	// the caller gets a timeout.
	loseAnswers int
}

func newBTCTestChain() *btcTestChain {
	return &btcTestChain{
		outputs:   map[wire.OutPoint]*wire.TxOut{},
		spent:     map[wire.OutPoint]bool{},
		mempool:   map[string]*wire.MsgTx{},
		confirmed: map[string]*wire.MsgTx{},
		feeRate:   5,
	}
}

func btcTestScript(t *testing.T, address string) []byte {
	t.Helper()
	addr, err := btcutil.DecodeAddress(address, &chaincfg.TestNet3Params)
	if err != nil {
		t.Fatal(err)
	}
	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	return script
}

// fund gives address one confirmed output of value sat.
func (c *btcTestChain) fund(t *testing.T, address string, value int64) wire.OutPoint {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextCoin++
	op := wire.OutPoint{Index: 0}
	op.Hash[0], op.Hash[31] = c.nextCoin, 0xC0
	c.outputs[op] = wire.NewTxOut(value, btcTestScript(t, address))
	return op
}

func (c *btcTestChain) mempoolSpends(op wire.OutPoint) []string {
	var ids []string
	for id, tx := range c.mempool {
		for _, in := range tx.TxIn {
			if in.PreviousOutPoint == op {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (c *btcTestChain) fee(tx *wire.MsgTx) int64 {
	var fee int64
	for _, in := range tx.TxIn {
		fee += c.outputs[in.PreviousOutPoint].Value
	}
	for _, out := range tx.TxOut {
		fee -= out.Value
	}
	return fee
}

func (c *btcTestChain) UTXOs(_ context.Context, _ txassembler.BTCNetwork, address string) ([]txassembler.BTCUTXO, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	addr, err := btcutil.DecodeAddress(address, &chaincfg.TestNet3Params)
	if err != nil {
		return nil, err
	}
	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		return nil, err
	}
	var out []txassembler.BTCUTXO
	for op, txOut := range c.outputs {
		if !bytes.Equal(txOut.PkScript, script) || c.spent[op] || len(c.mempoolSpends(op)) > 0 {
			continue
		}
		out = append(out, txassembler.BTCUTXO{TxID: op.Hash.String(), Vout: op.Index, Value: txOut.Value, BlockHeight: 100})
	}
	return out, nil
}

func (c *btcTestChain) FeeRateSatPerVB(context.Context, txassembler.BTCNetwork) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.feeRate, nil
}

func (c *btcTestChain) Broadcast(_ context.Context, _, rawTxHex string) (*broadcast.BroadcastResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := hex.DecodeString(rawTxHex)
	if err != nil {
		return nil, err
	}
	tx := wire.NewMsgTx(2)
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	id := tx.TxHash().String()
	if c.mempool[id] != nil {
		return &broadcast.BroadcastResult{TxHash: id}, nil // txn-already-known
	}
	if c.confirmed[id] != nil {
		// A node recognises a mined transaction only while one of its
		// outputs is unspent. After that it sees a spend of spent inputs.
		for i := range tx.TxOut {
			if !c.spent[wire.OutPoint{Hash: tx.TxHash(), Index: uint32(i)}] {
				return &broadcast.BroadcastResult{TxHash: id}, nil
			}
		}
	}
	replaced := map[string]bool{}
	for i, in := range tx.TxIn {
		prev, ok := c.outputs[in.PreviousOutPoint]
		if !ok || c.spent[in.PreviousOutPoint] {
			return nil, &broadcast.BTCBroadcastError{Op: "btc_send_rawtx", HTTPStatus: 400, Message: "bad-txns-inputs-missingorspent"}
		}
		// The node runs the script interpreter, as a real one does.
		vm, err := txscript.NewEngine(prev.PkScript, tx, i, txscript.StandardVerifyFlags, nil,
			txscript.NewTxSigHashes(tx, c), prev.Value, c)
		if err == nil {
			err = vm.Execute()
		}
		if err != nil {
			return nil, &broadcast.BTCBroadcastError{Op: "btc_send_rawtx", HTTPStatus: 400, Message: "mandatory-script-verify-flag-failed: " + err.Error()}
		}
		for _, other := range c.mempoolSpends(in.PreviousOutPoint) {
			replaced[other] = true
		}
	}
	// BIP-125: a replacement pays more than everything it evicts.
	var evictedFee int64
	for other := range replaced {
		evictedFee += c.fee(c.mempool[other])
	}
	if len(replaced) > 0 && c.fee(tx) <= evictedFee {
		return nil, &broadcast.BTCBroadcastError{Op: "btc_send_rawtx", HTTPStatus: 400, Message: "insufficient fee, rejecting replacement " + id}
	}
	for other := range replaced {
		delete(c.mempool, other)
	}
	c.mempool[id] = tx
	if c.loseAnswers > 0 {
		c.loseAnswers--
		return nil, context.DeadlineExceeded
	}
	return &broadcast.BroadcastResult{TxHash: id}, nil
}

// spendOutputs marks every output of a mined transaction as spent: the
// recipient moved the payment and a later release used the change.
func (c *btcTestChain) spendOutputs(t *testing.T, txid string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	tx := c.confirmed[txid]
	if tx == nil {
		t.Fatalf("spendOutputs: %s is not mined", txid)
	}
	for i := range tx.TxOut {
		c.spent[wire.OutPoint{Hash: tx.TxHash(), Index: uint32(i)}] = true
	}
}

// FetchPrevOutput lets the chain act as the script engine's prevout source.
func (c *btcTestChain) FetchPrevOutput(op wire.OutPoint) *wire.TxOut { return c.outputs[op] }

func (c *btcTestChain) ConfirmationStatus(_ context.Context, _, txid string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.confirmed[txid] != nil:
		return true, nil
	}
	// In the mempool, or unknown to the node (replaced, evicted, never
	// sent): not confirmed.
	return false, nil
}

// mine confirms one mempool transaction and evicts whatever conflicts with it.
func (c *btcTestChain) mine(t *testing.T, txid string) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	tx := c.mempool[txid]
	if tx == nil {
		t.Fatalf("mine: %s is not in the mempool", txid)
	}
	delete(c.mempool, txid)
	c.confirmed[txid] = tx
	for _, in := range tx.TxIn {
		c.spent[in.PreviousOutPoint] = true
		for _, other := range c.mempoolSpends(in.PreviousOutPoint) {
			delete(c.mempool, other)
		}
	}
	for i, out := range tx.TxOut {
		c.outputs[wire.OutPoint{Hash: tx.TxHash(), Index: uint32(i)}] = out
	}
}

// mineAll confirms everything a miner could include, one transaction at a time.
func (c *btcTestChain) mineAll(t *testing.T) {
	t.Helper()
	for {
		c.mu.Lock()
		var next string
		for id := range c.mempool {
			next = id
			break
		}
		c.mu.Unlock()
		if next == "" {
			return
		}
		c.mine(t, next)
	}
}

// paid sums what address received in transactions matching in.
func btcPaid(t *testing.T, txs map[string]*wire.MsgTx, address string) (total int64, count int) {
	t.Helper()
	script := btcTestScript(t, address)
	for _, tx := range txs {
		for _, out := range tx.TxOut {
			if bytes.Equal(out.PkScript, script) {
				total += out.Value
				count++
			}
		}
	}
	return total, count
}

// btcTestKeys is the MPC cluster: it mints release wallets and signs for them.
type btcTestKeys struct {
	mu    sync.Mutex
	keys  map[string]*btcec.PrivateKey
	chain *btcTestChain
	t     *testing.T
	fund  int64
}

func btcTestAddress(t *testing.T, pub []byte) string {
	t.Helper()
	addr, err := btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(pub), &chaincfg.TestNet3Params)
	if err != nil {
		t.Fatal(err)
	}
	return addr.EncodeAddress()
}

func (k *btcTestKeys) KeygenForDeposit(context.Context, string) (*mchain.Wallet, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	n := len(k.keys) + 1
	priv, _ := btcec.PrivKeyFromBytes(append(make([]byte, 31), byte(n)))
	name := fmt.Sprintf("btc-release-%d", n)
	k.keys[name] = priv
	pub := priv.PubKey().SerializeCompressed()
	address := btcTestAddress(k.t, pub)
	if k.fund > 0 {
		k.chain.fund(k.t, address, k.fund)
	}
	return &mchain.Wallet{Name: name, Address: address, AddressType: mchain.AddressTypeBTC, ECDSAPubKey: pub}, nil
}

func (k *btcTestKeys) SignForWallet(_ context.Context, walletID, msgHex string) (*mchain.SignResult, error) {
	k.mu.Lock()
	priv := k.keys[walletID]
	k.mu.Unlock()
	if priv == nil {
		return nil, errors.New("unknown wallet " + walletID)
	}
	digest, err := hex.DecodeString(strings.TrimPrefix(msgHex, "0x"))
	if err != nil {
		return nil, err
	}
	// Compact form is header || r || s; the bridge wants r || s || v.
	compact := ecdsa.SignCompact(priv, digest, true)
	rsv := append(append([]byte(nil), compact[1:]...), (compact[0]-27)&3)
	return &mchain.SignResult{Signature: "0x" + hex.EncodeToString(rsv), SessionID: "session"}, nil
}

// btcRig is a bridge release pipeline wired to a btcTestChain.
type btcRig struct {
	t         *testing.T
	store     *InMemoryStore
	chain     *btcTestChain
	keys      *btcTestKeys
	pool      *ReleasePool
	signer    *SigningDriver
	bcast     *BroadcastDriver
	recipient string
}

// newBTCRig builds a pool of wallets, each holding one output of fundSat.
func newBTCRig(t *testing.T, wallets int, fundSat int64) *btcRig {
	t.Helper()
	store := NewInMemoryStore()
	chain := newBTCTestChain()
	keys := &btcTestKeys{keys: map[string]*btcec.PrivateKey{}, chain: chain, t: t, fund: fundSat}
	pool := NewReleasePoolForFamily(store, FamilyBTC, btcTestNet, nil)
	if err := pool.Bootstrap(t.Context(), keys, wallets); err != nil {
		t.Fatal(err)
	}
	signer := NewSigningDriver(store, keys, time.Hour, nil)
	signer.SetBTCReleasePool(pool)
	signer.SetBTCAssembler(txassembler.NewBTCAssembler(txassembler.BTCTestnet, chain, chain))
	bcast := NewBroadcastDriver(store, chain, time.Hour, nil)
	bcast.SetConfirmer(chain)

	recipientKey, _ := btcec.PrivKeyFromBytes(bytes.Repeat([]byte{0x77}, 32))
	return &btcRig{t: t, store: store, chain: chain, keys: keys, pool: pool, signer: signer, bcast: bcast,
		recipient: btcTestAddress(t, recipientKey.PubKey().SerializeCompressed())}
}

func (r *btcRig) swap(amount float64) *Swap {
	r.t.Helper()
	sw := &Swap{
		Status: SwapStatusBridgeTransferPending,
		// What was deposited is a number of ETH; what is paid is the quote.
		Amount:             amount * 20,
		ReceiveAmount:      amount,
		SourceNetwork:      "ETHEREUM_SEPOLIA",
		SourceAsset:        "ETH",
		DestinationNetwork: btcTestNet,
		DestinationAsset:   "BTC",
		DestinationAddress: r.recipient,
	}
	if err := r.store.Create(r.t.Context(), sw); err != nil {
		r.t.Fatal(err)
	}
	return sw
}

func (r *btcRig) get(id string) *Swap {
	r.t.Helper()
	sw, err := r.store.Get(r.t.Context(), id)
	if err != nil {
		r.t.Fatal(err)
	}
	return sw
}

func (r *btcRig) want(id string, status SwapStatus) *Swap {
	r.t.Helper()
	sw := r.get(id)
	if sw.Status != status {
		r.t.Fatalf("swap %s: status = %q (%s), want %q", id, sw.Status, sw.LastError, status)
	}
	return sw
}

// expire makes the swap's broadcast old enough for the confirmation watcher
// to bump its fee.
func (r *btcRig) expire(id string) {
	r.t.Helper()
	if _, err := r.store.Patch(r.t.Context(), id, func(s *Swap) { s.BroadcastAt = time.Now().Add(-2 * time.Hour).UTC() }); err != nil {
		r.t.Fatal(err)
	}
}

// broadcastFirst signs and broadcasts the first attempt of a swap.
func (r *btcRig) broadcastFirst(sw *Swap) *Swap {
	r.t.Helper()
	r.signer.Tick(r.t.Context())
	r.want(sw.ID, SwapStatusBroadcasting)
	r.bcast.Tick(r.t.Context())
	return r.want(sw.ID, SwapStatusAwaitingConfirmation)
}

// TestBTCRelease_FeeBumpReplacesInsteadOfPayingTwice is the fund-safety
// property of a fee bump. The first attempt sits unconfirmed, so the UTXO
// source no longer lists its input, and the pool rotation offers another
// funded wallet. The bumped transaction must still spend the first attempt's
// input, so that it replaces the first attempt and a miner can include one of
// them, never both.
func TestBTCRelease_FeeBumpReplacesInsteadOfPayingTwice(t *testing.T) {
	r := newBTCRig(t, 3, 1_000_000)
	sw := r.swap(0.0005)

	first := r.broadcastFirst(sw)
	if len(first.DestTxHashes) != 1 || len(first.ReleaseInputs) != 1 {
		t.Fatalf("after first broadcast: attempts=%v inputs=%v", first.DestTxHashes, first.ReleaseInputs)
	}

	r.expire(sw.ID)
	r.bcast.Tick(t.Context())
	reset := r.want(sw.ID, SwapStatusBridgeTransferPending)
	if reset.ReleaseWalletID != first.ReleaseWalletID || len(reset.ReleaseInputs) != 1 {
		t.Fatalf("fee-bump reset dropped the wallet or inputs: wallet %q→%q inputs=%v",
			first.ReleaseWalletID, reset.ReleaseWalletID, reset.ReleaseInputs)
	}

	r.signer.Tick(t.Context())
	bumped := r.want(sw.ID, SwapStatusBroadcasting)
	if bumped.ReleaseWalletID != first.ReleaseWalletID {
		t.Fatalf("fee bump moved to wallet %q; the first attempt spends from %q", bumped.ReleaseWalletID, first.ReleaseWalletID)
	}
	if bumped.ReleaseInputs[0] != first.ReleaseInputs[0] {
		t.Fatalf("fee bump spends %v; the first attempt spends %v", bumped.ReleaseInputs, first.ReleaseInputs)
	}
	if bumped.LastFeeRate <= first.LastFeeRate {
		t.Fatalf("fee bump pays %d sat/vB, first attempt paid %d", bumped.LastFeeRate, first.LastFeeRate)
	}

	r.bcast.Tick(t.Context())
	second := r.want(sw.ID, SwapStatusAwaitingConfirmation)
	if len(second.DestTxHashes) != 2 {
		t.Fatalf("attempts = %v, want both recorded", second.DestTxHashes)
	}
	if n := len(r.chain.mempool); n != 1 || r.chain.mempool[second.DestTxHash] == nil {
		t.Fatalf("mempool holds %d transactions; want only the replacement", n)
	}

	// Whatever a miner includes, the recipient is paid exactly once.
	r.chain.mineAll(t)
	if total, n := btcPaid(t, r.chain.confirmed, r.recipient); total != 50_000 || n != 1 {
		t.Fatalf("recipient received %d sat in %d outputs, want 50000 in 1", total, n)
	}
	r.bcast.Tick(t.Context())
	if done := r.want(sw.ID, SwapStatusCompleted); done.DestTxHash != second.DestTxHash {
		t.Fatalf("completed on %s, want the confirmed replacement %s", done.DestTxHash, second.DestTxHash)
	}
}

// TestBTCRelease_FirstAttemptConfirmsWhileBumping: the original transaction
// is mined after the watcher gave up on it. The replacement is then refused
// (its input is spent). The swap must complete on the original's txid, not
// fail and not pay again.
func TestBTCRelease_FirstAttemptConfirmsWhileBumping(t *testing.T) {
	r := newBTCRig(t, 3, 1_000_000)
	sw := r.swap(0.0005)
	first := r.broadcastFirst(sw)

	r.expire(sw.ID)
	r.bcast.Tick(t.Context())
	r.want(sw.ID, SwapStatusBridgeTransferPending)
	r.chain.mine(t, first.DestTxHash)

	r.signer.Tick(t.Context())
	r.want(sw.ID, SwapStatusBroadcasting)
	r.bcast.Tick(t.Context()) // refused: bad-txns-inputs-missingorspent
	if got := r.get(sw.ID); got.Status == SwapStatusFailed {
		t.Fatalf("swap failed (%s) although its first release confirmed", got.LastError)
	}
	r.bcast.Tick(t.Context())
	done := r.want(sw.ID, SwapStatusCompleted)
	if done.DestTxHash != first.DestTxHash {
		t.Fatalf("completed on %s, want the mined first attempt %s", done.DestTxHash, first.DestTxHash)
	}
	r.chain.mineAll(t)
	if total, n := btcPaid(t, r.chain.confirmed, r.recipient); total != 50_000 || n != 1 {
		t.Fatalf("recipient received %d sat in %d outputs, want 50000 in 1", total, n)
	}
}

// TestBTCRelease_ReplacedAttemptConfirms: the watcher tracks the latest txid,
// but a miner may include an older attempt. Every attempt is checked.
func TestBTCRelease_ReplacedAttemptConfirms(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	sw := r.swap(0.0005)
	first := r.broadcastFirst(sw)
	firstTx := r.chain.mempool[first.DestTxHash]

	r.expire(sw.ID)
	r.bcast.Tick(t.Context())
	r.signer.Tick(t.Context())
	r.bcast.Tick(t.Context())
	second := r.want(sw.ID, SwapStatusAwaitingConfirmation)

	// A miner that never saw the replacement mines the original.
	r.chain.mu.Lock()
	delete(r.chain.mempool, second.DestTxHash)
	r.chain.mempool[first.DestTxHash] = firstTx
	r.chain.mu.Unlock()
	r.chain.mine(t, first.DestTxHash)

	r.bcast.Tick(t.Context())
	if done := r.want(sw.ID, SwapStatusCompleted); done.DestTxHash != first.DestTxHash {
		t.Fatalf("completed on %s, want the mined attempt %s", done.DestTxHash, first.DestTxHash)
	}
}

// TestBTCRelease_BumpCeilingParksInsteadOfFailing: after the last allowed fee
// bump the release is still in the mempool and can confirm at any time.
// Marking the swap failed would tell the operator to refund a payment that is
// about to arrive.
func TestBTCRelease_BumpCeilingParksInsteadOfFailing(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	sw := r.swap(0.0005)
	r.broadcastFirst(sw)

	for i := 0; i < DefaultBroadcastMaxRebuilds+2; i++ {
		r.expire(sw.ID)
		r.bcast.Tick(t.Context())
		r.signer.Tick(t.Context())
		r.bcast.Tick(t.Context())
		if got := r.get(sw.ID); got.Status == SwapStatusFailed {
			t.Fatalf("round %d: swap failed (%s) with a live release in the mempool", i, got.LastError)
		}
	}
	parked := r.want(sw.ID, SwapStatusAwaitingConfirmation)
	if parked.BroadcastRebuilds != DefaultBroadcastMaxRebuilds {
		t.Fatalf("BroadcastRebuilds = %d, want the ceiling %d", parked.BroadcastRebuilds, DefaultBroadcastMaxRebuilds)
	}
	if !strings.Contains(parked.LastError, "do not refund") {
		t.Fatalf("LastError = %q, want an operator instruction", parked.LastError)
	}
	if len(r.chain.mempool) != 1 {
		t.Fatalf("mempool holds %d transactions, want 1", len(r.chain.mempool))
	}
	if (&RefundDriver{refundAfter: 0}).shouldRefund(parked, time.Now()) {
		t.Fatal("refund driver would refund a swap whose release is in the mempool")
	}

	r.chain.mineAll(t)
	r.bcast.Tick(t.Context())
	r.want(sw.ID, SwapStatusCompleted)
	if total, n := btcPaid(t, r.chain.confirmed, r.recipient); total != 50_000 || n != 1 {
		t.Fatalf("recipient received %d sat in %d outputs, want 50000 in 1", total, n)
	}
}

// TestBTCRelease_ConcurrentSwapsTakeDifferentInputs: two swaps signed before
// either is broadcast both see the wallet's full UTXO list. They must not pick
// the same output, or one release would evict or block the other.
func TestBTCRelease_ConcurrentSwapsTakeDifferentInputs(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	wallet := r.pool.Entries()[0].Address
	r.chain.fund(t, wallet, 900_000)
	a, b := r.swap(0.0005), r.swap(0.0007)

	r.signer.Tick(t.Context())
	sa, sb := r.want(a.ID, SwapStatusBroadcasting), r.want(b.ID, SwapStatusBroadcasting)
	if sa.ReleaseInputs[0] == sb.ReleaseInputs[0] {
		t.Fatalf("both swaps spend %v", sa.ReleaseInputs[0])
	}
	r.bcast.Tick(t.Context())
	r.want(a.ID, SwapStatusAwaitingConfirmation)
	r.want(b.ID, SwapStatusAwaitingConfirmation)
	r.chain.mineAll(t)
	r.bcast.Tick(t.Context())
	r.want(a.ID, SwapStatusCompleted)
	r.want(b.ID, SwapStatusCompleted)
	if total, n := btcPaid(t, r.chain.confirmed, r.recipient); total != 120_000 || n != 2 {
		t.Fatalf("recipient received %d sat in %d outputs, want 120000 in 2", total, n)
	}
}

// TestBTCRelease_AcceptedBroadcastWithLostAnswer: the node accepts the
// release but the bridge never hears it (timeout, crash, failed write). By
// the time the bridge retries, the transaction is mined and its outputs are
// spent, so the node answers "inputs missing or spent", exactly as it would
// for a transaction that can never be valid. The swap must be recognised as
// paid, not re-signed on other inputs.
func TestBTCRelease_AcceptedBroadcastWithLostAnswer(t *testing.T) {
	r := newBTCRig(t, 3, 1_000_000)
	sw := r.swap(0.0005)
	r.signer.Tick(t.Context())
	signed := r.want(sw.ID, SwapStatusBroadcasting)
	if len(signed.DestTxHashes) != 1 {
		t.Fatalf("signed release not on record before broadcast: %v", signed.DestTxHashes)
	}
	paid := signed.DestTxHashes[0]

	r.chain.loseAnswers = 1
	r.bcast.Tick(t.Context())
	r.want(sw.ID, SwapStatusBroadcasting) // the bridge saw a timeout
	r.chain.mine(t, paid)
	r.chain.spendOutputs(t, paid)

	for i := 0; i < 4; i++ {
		r.bcast.Tick(t.Context())
		r.signer.Tick(t.Context())
	}
	done := r.want(sw.ID, SwapStatusCompleted)
	if done.DestTxHash != paid {
		t.Fatalf("completed on %s, want the mined release %s", done.DestTxHash, paid)
	}
	r.chain.mineAll(t)
	if total, n := btcPaid(t, r.chain.confirmed, r.recipient); total != 50_000 || n != 1 {
		t.Fatalf("recipient received %d sat in %d outputs, want 50000 in 1", total, n)
	}
}

// TestBTCRelease_RefusedBroadcastNeverMovesToOtherInputs: the node refuses a
// release because its input is gone. The bridge cannot tell "never valid"
// from "already paid", so it must not sign a release on different inputs, at
// the first refusal or on any later fee bump. The swap waits for an operator.
func TestBTCRelease_RefusedBroadcastNeverMovesToOtherInputs(t *testing.T) {
	r := newBTCRig(t, 2, 1_000_000)
	sw := r.swap(0.0005)
	r.signer.Tick(t.Context())
	signed := r.want(sw.ID, SwapStatusBroadcasting)

	// Someone else spends the input and it confirms.
	r.chain.mu.Lock()
	for op := range r.chain.outputs {
		if op.Hash.String() == signed.ReleaseInputs[0].TxID {
			r.chain.spent[op] = true
		}
	}
	r.chain.mu.Unlock()

	// Each fee bump takes two rounds: time out, then re-sign and be refused.
	for i := 0; i < 3*DefaultBroadcastMaxRebuilds; i++ {
		r.bcast.Tick(t.Context())
		r.signer.Tick(t.Context())
		got := r.get(sw.ID)
		if got.Status == SwapStatusFailed {
			t.Fatalf("round %d: swap failed: %s", i, got.LastError)
		}
		if got.ReleaseWalletID != signed.ReleaseWalletID || len(got.ReleaseInputs) == 0 || got.ReleaseInputs[0] != signed.ReleaseInputs[0] {
			t.Fatalf("round %d: release moved to wallet %q inputs %v", i, got.ReleaseWalletID, got.ReleaseInputs)
		}
		if got.Status == SwapStatusAwaitingConfirmation {
			r.expire(sw.ID)
		}
	}
	r.bcast.Tick(t.Context())
	parked := r.want(sw.ID, SwapStatusAwaitingConfirmation)
	if parked.BroadcastRebuilds != DefaultBroadcastMaxRebuilds || !strings.Contains(parked.LastError, "do not refund") {
		t.Fatalf("rebuilds = %d, LastError = %q; want the ceiling and the operator instruction", parked.BroadcastRebuilds, parked.LastError)
	}
	r.chain.mineAll(t)
	if total, _ := btcPaid(t, r.chain.confirmed, r.recipient); total != 0 {
		t.Fatalf("recipient received %d sat from a release on other inputs", total)
	}
}

// TestBTCRelease_EvictedReleaseIsRebuilt: a low-fee release dropped from the
// mempool is unknown to the node. That is the case fee bumps exist for.
func TestBTCRelease_EvictedReleaseIsRebuilt(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	sw := r.swap(0.0005)
	first := r.broadcastFirst(sw)
	r.chain.mu.Lock()
	delete(r.chain.mempool, first.DestTxHash)
	r.chain.mu.Unlock()

	r.expire(sw.ID)
	r.bcast.Tick(t.Context())
	r.want(sw.ID, SwapStatusBridgeTransferPending)
	r.signer.Tick(t.Context())
	r.bcast.Tick(t.Context())
	second := r.want(sw.ID, SwapStatusAwaitingConfirmation)
	if second.ReleaseInputs[0] != first.ReleaseInputs[0] {
		t.Fatalf("rebuild spends %v, want the evicted release's input %v", second.ReleaseInputs, first.ReleaseInputs)
	}
	r.chain.mineAll(t)
	r.bcast.Tick(t.Context())
	r.want(sw.ID, SwapStatusCompleted)
	if total, n := btcPaid(t, r.chain.confirmed, r.recipient); total != 50_000 || n != 1 {
		t.Fatalf("recipient received %d sat in %d outputs, want 50000 in 1", total, n)
	}
}

// TestBTCRelease_ConfirmsWhileReSignIsHeld: the swap was reset for a fee bump
// and the signing driver is held (kill-switch, pool or fee-source trouble).
// The earlier release confirms. The swap completes without the signer.
func TestBTCRelease_ConfirmsWhileReSignIsHeld(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	sw := r.swap(0.0005)
	first := r.broadcastFirst(sw)
	r.expire(sw.ID)
	r.bcast.Tick(t.Context())
	r.want(sw.ID, SwapStatusBridgeTransferPending)

	r.chain.mine(t, first.DestTxHash)
	r.bcast.Tick(t.Context()) // the signing driver never runs
	if done := r.want(sw.ID, SwapStatusCompleted); done.DestTxHash != first.DestTxHash {
		t.Fatalf("completed on %q, want %s", done.DestTxHash, first.DestTxHash)
	}
	r.signer.Tick(t.Context())
	if len(r.chain.mempool) != 0 {
		t.Fatal("a release was signed for a completed swap")
	}
}

// TestBTCRelease_SwapsFromAnOlderBuildAreNotReSigned: a swap signed before
// release inputs were recorded has a transaction that may be on the network
// and nothing to pin a replacement to. Signing it again would pick whatever
// the wallet holds now. It is parked for an operator instead.
func TestBTCRelease_SwapsFromAnOlderBuildAreNotReSigned(t *testing.T) {
	r := newBTCRig(t, 2, 1_000_000)

	// Parked awaiting confirmation by the older build: txid, no inputs.
	awaiting := r.swap(0.0005)
	// Reset for a fee bump by the older build, which dropped the txid.
	bumped := r.swap(0.0005)
	for _, patch := range []struct {
		id string
		fn func(*Swap)
	}{
		{awaiting.ID, func(s *Swap) {
			*s = Swap{ID: s.ID, CreatedAt: s.CreatedAt, Amount: s.Amount, ReceiveAmount: s.ReceiveAmount, SourceNetwork: s.SourceNetwork, SourceAsset: s.SourceAsset,
				DestinationNetwork: s.DestinationNetwork, DestinationAsset: s.DestinationAsset, DestinationAddress: s.DestinationAddress,
				Status: SwapStatusAwaitingConfirmation, DestTxHash: strings.Repeat("11", 32), LastFeeRate: 5,
				BroadcastAt: time.Now().Add(-2 * time.Hour).UTC()}
		}},
		{bumped.ID, func(s *Swap) {
			*s = Swap{ID: s.ID, CreatedAt: s.CreatedAt, Amount: s.Amount, ReceiveAmount: s.ReceiveAmount, SourceNetwork: s.SourceNetwork, SourceAsset: s.SourceAsset,
				DestinationNetwork: s.DestinationNetwork, DestinationAsset: s.DestinationAsset, DestinationAddress: s.DestinationAddress,
				Status: SwapStatusBridgeTransferPending, LastFeeRate: 5, BroadcastRebuilds: 1}
		}},
	} {
		if _, err := r.store.Patch(t.Context(), patch.id, patch.fn); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 3; i++ {
		r.bcast.Tick(t.Context())
		r.signer.Tick(t.Context())
	}
	for _, id := range []string{awaiting.ID, bumped.ID} {
		got := r.want(id, SwapStatusAwaitingConfirmation)
		if !strings.Contains(got.LastError, "do not refund") || !strings.Contains(got.LastError, "Operator action needed") {
			t.Errorf("swap %s: LastError = %q, want the operator instruction", id, got.LastError)
		}
	}
	if len(r.chain.mempool) != 0 {
		t.Fatalf("%d releases were signed and broadcast for swaps with unknown earlier inputs", len(r.chain.mempool))
	}
}

// TestBTCRelease_InjectedBytesAreRecordedBeforePosting: bytes that were not
// signed here (operator inject, older build) still get their txid on record
// before they reach a node, and the swap is not re-signed afterwards.
func TestBTCRelease_InjectedBytesAreRecordedBeforePosting(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	sw := r.swap(0.0005)
	r.signer.Tick(t.Context())
	signed := r.want(sw.ID, SwapStatusBroadcasting)
	// Present the same bytes as an inject would: no history, no inputs.
	if _, err := r.store.Patch(t.Context(), sw.ID, func(s *Swap) {
		s.DestTxHashes, s.ReleaseInputs, s.LastFeeRate = nil, nil, 0
	}); err != nil {
		t.Fatal(err)
	}
	r.chain.loseAnswers = 1
	r.bcast.Tick(t.Context())
	got := r.want(sw.ID, SwapStatusBroadcasting)
	if len(got.DestTxHashes) != 1 || got.DestTxHashes[0] != signed.DestTxHashes[0] {
		t.Fatalf("DestTxHashes = %v, want the posted transaction %s", got.DestTxHashes, signed.DestTxHashes[0])
	}
	if (&RefundDriver{}).shouldRefund(got, time.Now()) {
		t.Fatal("refundable although its release may be on the network")
	}
}

// TestBTCRelease_UnpayableDestinationFails: a destination Bitcoin does not
// enforce can never be paid. The swap says so instead of retrying forever.
func TestBTCRelease_UnpayableDestinationFails(t *testing.T) {
	r := newBTCRig(t, 1, 1_000_000)
	sw := r.swap(0.0005)
	// A BIP-360 P2MR output: witness v2, 32-byte program. Unactivated.
	addr, err := pqbtc.NewP2MRAddress(pqbtc.NetworkTestnet, [pqbtc.P2MRProgramSize]byte{0x42})
	if err != nil {
		t.Fatal(err)
	}
	p2mr, err := addr.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.Patch(t.Context(), sw.ID, func(s *Swap) { s.DestinationAddress = p2mr }); err != nil {
		t.Fatal(err)
	}
	r.signer.Tick(t.Context())
	failed := r.want(sw.ID, SwapStatusFailed)
	if !strings.Contains(failed.LastError, "cannot be built") {
		t.Fatalf("LastError = %q", failed.LastError)
	}
	if len(r.chain.mempool) != 0 {
		t.Fatal("a transaction was broadcast")
	}
}

func TestBTCSats(t *testing.T) {
	for amount, want := range map[float64]int64{
		0.29: 29_000_000, 0.57: 57_000_000, 1.13: 113_000_000, 0.0005: 50_000, 1: 100_000_000, 0.00000001: 1, 20_999_999.9769: 2_099_999_997_690_000,
	} {
		if got, ok := btcSats(amount); !ok || got != want {
			t.Errorf("btcSats(%v) = %d, %v; want %d", amount, got, ok, want)
		}
	}
	for _, bad := range []float64{0, -1, 0.000000001, 21_000_001} {
		if got, ok := btcSats(bad); ok {
			t.Errorf("btcSats(%v) = %d, want refusal", bad, got)
		}
	}
	// The conversion this replaces lost a satoshi on amounts like these.
	for _, amount := range []float64{0.29, 0.57, 1.13} {
		want, _ := btcSats(amount)
		if truncated := int64(amount * 1e8); truncated != want-1 {
			t.Errorf("int64(%v * 1e8) = %d; expected the truncation to %d this test documents", amount, truncated, want-1)
		}
	}
}

// TestSwapsCreate_BTC_RefusesUnpayableDestinations: a Bitcoin destination the
// release could not pay is refused when the swap is created, before the user
// has deposited anything.
func TestSwapsCreate_BTC_RefusesUnpayableDestinations(t *testing.T) {
	// Bitcoin is a default-deny family: withdrawals need an explicit row.
	cfg, _ := LoadConfig("")
	yes := true
	cfg.Tokens = append(cfg.Tokens, Token{Network: btcTestNet, Asset: "BTC", IsDepositEnabled: &yes, IsWithdrawalEnabled: &yes})
	rig := newRigCfg(t, cfg, nil)
	addr, err := pqbtc.NewP2MRAddress(pqbtc.NetworkTestnet, [pqbtc.P2MRProgramSize]byte{0x42})
	if err != nil {
		t.Fatal(err)
	}
	p2mr, err := addr.Encode()
	if err != nil {
		t.Fatal(err)
	}
	create := func(address string, amount float64) (int, string) {
		t.Helper()
		reqBody, _ := json.Marshal(createSwapReq{
			Amount:             amount,
			SourceNetwork:      "ETHEREUM_SEPOLIA",
			SourceAsset:        "ETH",
			DestinationNetwork: btcTestNet,
			DestinationAsset:   "BTC",
			DestinationAddress: address,
		})
		status, body := fireRequest(t, rig.app, http.MethodPost, "/v1/bridge/swaps", reqBody)
		return status, string(body)
	}
	const segwit = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"

	for name, address := range map[string]string{
		"not an address":      "tb1qrecipient",
		"mainnet address":     "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
		"P2MR before BIP-360": p2mr,
		"unknown witness v16": "tb1sw50qgdz25j",
	} {
		if status, body := create(address, 0.001); status != http.StatusBadRequest || !strings.Contains(body, "bad_destination") {
			t.Errorf("%s: status %d body %s, want 400 bad_destination", name, status, body)
		}
	}
	if status, body := create(segwit, 0.00000545); status != http.StatusBadRequest || !strings.Contains(body, "bad_amount") {
		t.Errorf("dust amount: status %d body %s, want 400 bad_amount", status, body)
	}
	if status, body := create(segwit, 0.001); strings.Contains(body, "bad_destination") || strings.Contains(body, "bad_amount") {
		t.Errorf("payable destination refused: status %d body %s", status, body)
	}

	// With BIP-360 recorded as active on the network, P2MR is payable.
	rig.api.SetBTCRules(txassembler.BTCRules{txassembler.BTCTestnet: {P2MR: true}})
	if status, body := create(p2mr, 0.001); strings.Contains(body, "bad_destination") {
		t.Errorf("P2MR with BIP-360 active refused: status %d body %s", status, body)
	}
}

// TestSwapsInject_BTC_DropsRecordedInputs: injected bytes were not built
// from the recorded inputs, so a later fee bump could not be pinned to them.
// The inject keeps the swap's earlier releases on watch and stops re-signing.
func TestSwapsInject_BTC_DropsRecordedInputs(t *testing.T) {
	cfg, _ := LoadConfig("")
	yes := true
	cfg.Tokens = append(cfg.Tokens, Token{Network: btcTestNet, Asset: "BTC", IsDepositEnabled: &yes, IsWithdrawalEnabled: &yes})
	rig := newRigCfg(t, cfg, nil)
	earlier := strings.Repeat("ab", 32)
	sw := &Swap{
		Status:             SwapStatusAwaitingConfirmation,
		DestinationNetwork: btcTestNet,
		DestinationAsset:   "BTC",
		DestinationAddress: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
		DestTxHash:         earlier,
		DestTxHashes:       []string{earlier},
		ReleaseWalletID:    "btc-release-1",
		ReleaseInputs:      []ReleaseInput{{TxID: strings.Repeat("cd", 32), Vout: 1, ValueSat: 90_000}},
		LastFeeRate:        5,
	}
	if err := rig.store.Create(t.Context(), sw); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"dest_raw_tx": "0200000001deadbeef"})
	if status, resp := fireRequest(t, rig.admin, http.MethodPost, "/admin/swaps/"+sw.ID+"/inject-raw-tx", body); status != http.StatusOK {
		t.Fatalf("inject: status %d body %s", status, resp)
	}
	got, _ := rig.store.Get(t.Context(), sw.ID)
	if len(got.ReleaseInputs) != 0 {
		t.Errorf("ReleaseInputs = %v, want cleared", got.ReleaseInputs)
	}
	if len(got.DestTxHashes) != 1 || got.DestTxHashes[0] != earlier {
		t.Errorf("DestTxHashes = %v, want the earlier release kept", got.DestTxHashes)
	}
	// With a release on record and no inputs, the signing driver refuses.
	if _, err := (&SigningDriver{}).btcReleaseEntry(t.Context(), got); err == nil {
		t.Error("a swap with injected bytes could be re-signed")
	}
}

// TestResyncStatus_BitcoinReleaseIsNotOverridden: a chain reconcile may not
// fail, or send back for signing, a swap whose Bitcoin release is on record.
func TestResyncStatus_BitcoinReleaseIsNotOverridden(t *testing.T) {
	released := &Swap{Status: SwapStatusAwaitingConfirmation, DestinationNetwork: btcTestNet, DestTxHashes: []string{strings.Repeat("ab", 32)}}
	for _, cs := range []bchain.BridgeRequestStatus{bchain.StatusFailed, bchain.StatusSigning, bchain.StatusDeposited, bchain.StatusCancelled, bchain.StatusSigned} {
		if got := resyncStatus(released, cs); got != "" {
			t.Errorf("chain status %v would move a released swap to %q", cs, got)
		}
	}
	if got := resyncStatus(released, bchain.StatusCompleted); got != SwapStatusCompleted {
		t.Errorf("chain completion = %q, want completed", got)
	}
	// So is one signed by an older build, which recorded only a feerate.
	legacy := &Swap{Status: SwapStatusBridgeTransferPending, DestinationNetwork: btcTestNet, LastFeeRate: 5}
	if got := resyncStatus(legacy, bchain.StatusFailed); got != "" {
		t.Errorf("chain failure would move a signed legacy swap to %q", got)
	}
	// Other swaps reconcile as before.
	plain := &Swap{Status: SwapStatusBridgeTransferPending, DestinationNetwork: btcTestNet}
	if got := resyncStatus(plain, bchain.StatusFailed); got != SwapStatusFailed {
		t.Errorf("unreleased swap: %q, want failed", got)
	}
	if got := resyncStatus(plain, bchain.StatusDeposited); got != "" {
		t.Errorf("same status: %q, want no change", got)
	}
}
