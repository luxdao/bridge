package main

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"lux.network/bridge/internal/mchain"
	"lux.network/bridge/internal/tokens"
	"lux.network/bridge/internal/txassembler"
	"zap-proto.io/zip"
	"zap-proto.io/zip/middleware"
)

func TestConfigureHanzoSaleFromEnv_AndGasPrecheckOnlyRequiresGas(t *testing.T) {
	routerAddr := "0x91263d4D3CB4882029B7447D985FcA2725D0FA8A"
	wluxAddr := "0x2222222222222222222222222222222222222222"
	lbtcAddr := "0x3333333333333333333333333333333333333333"
	t.Setenv("BRIDGE_HANZO_SALE_CONTRACT", routerAddr)
	t.Setenv("BRIDGE_HANZO_SALE_NETWORK", "HANZO_TESTNET")
	t.Setenv("BRIDGE_HANZO_SALE_ASSETS", "LUX="+wluxAddr+":18,BTC="+lbtcAddr+":8")

	prov := &txassembler.StaticProvider{
		Nonces:   map[string]uint64{},
		GasPrice: map[string]*big.Int{"HANZO_TESTNET": big.NewInt(1_000_000_000)}, // 1 gwei
	}
	asm := txassembler.New(prov)
	asm.SetNetwork("HANZO_TESTNET", txassembler.PerNetwork{ChainID: big.NewInt(36962), NativeDecimals: 18})

	saleNet, saleAssets, err := configureHanzoSaleFromEnv(asm, nil)
	if err != nil {
		t.Fatalf("configureHanzoSaleFromEnv: %v", err)
	}
	if saleNet != "HANZO_TESTNET" {
		t.Fatalf("saleNet = %q, want HANZO_TESTNET", saleNet)
	}
	if len(saleAssets) != 2 {
		t.Fatalf("len(saleAssets) = %d, want 2", len(saleAssets))
	}

	// Gas pre-check verification:
	// Swap quotes 4000 AI for 2000 LUX deposit, while release wallet holds ONLY 0.01 AI
	// (1e16 wei), which easily covers gasLimit*gasPrice (500,000 * 1 gwei = 5e14 wei)
	// and would have failed if ReceiveAmount (4000 AI = 4e21 wei) were required!
	//
	// The sale contract is credited with the deposit and prices it, so a
	// sale swap stored without a quote settles the same way.
	for _, quoted := range []float64{4000, 0} {
		saleSettles(t, asm, quoted)
	}
}

func saleSettles(t *testing.T, asm *txassembler.Assembler, quoted float64) {
	t.Helper()
	store := NewInMemoryStore()
	signer := newFakeSigner()
	probe := newFakeProbe()

	walletID := "pool-hanzo-1"
	releaseAddr := "0x5555555555555555555555555555555555555555"
	pool := mintSinglePool(t, store, walletID, releaseAddr)
	probe.set(releaseAddr, 10_000_000_000_000_000) // 0.01 AI

	sw := &Swap{
		Status:             SwapStatusBridgeTransferPending,
		Amount:             2000,
		ReceiveAmount:      quoted,
		SourceNetwork:      "LUX_TESTNET",
		SourceAsset:        "LUX",
		DestinationNetwork: "HANZO_TESTNET",
		DestinationAsset:   "AI",
		DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
		DepositAddress:     "deposit-w###0xDepositAddr",
		AppName:            "hanzo-token-sale",
		UseDepositAddress:  true,
	}
	if err := store.Create(context.Background(), sw); err != nil {
		t.Fatal(err)
	}
	signer.ok(walletID, "0x"+repeatHex("11", 32)+repeatHex("22", 32)+"00", "sess-hanzo")

	d := NewSigningDriver(store, signer, time.Hour, nil)
	d.SetAssembler(asm)
	d.SetReleasePool(pool)
	d.SetGasProbe(probe)

	d.Tick(context.Background())

	got, err := store.Get(context.Background(), sw.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != SwapStatusBroadcasting {
		t.Fatalf("status = %q, want broadcasting (last_error=%q)", got.Status, got.LastError)
	}
	if got.DestRawTx == "" {
		t.Fatal("expected DestRawTx to be assembled for onBridgeDeposit")
	}
	if d.Stats().ShortCircuited != 0 {
		t.Errorf("ShortCircuited = %d, want 0", d.Stats().ShortCircuited)
	}
}

func TestStandaloneQuoteAndSwapsWithoutBChain(t *testing.T) {
	cfg, err := LoadConfig("networks.testnet.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	mpc := mpcMock(t, "0x7777777777777777777777777777777777777777", "tb1qtest", "SolTest")
	mc := &mchain.Client{APIURL: mpc.URL, OrgID: "bridge", Timeout: 2 * time.Second}
	store := NewInMemoryStore()
	// Both backend == "" AND bchain == nil (standalone MPC deployment!)
	api := NewAPI(cfg, "", nil, mc, nil, store)
	api.prices.market = luxMarket
	public, admin := listeners(api)

	// 1. Cross-ticker quote into AI: 2000 LUX ($40 @ $0.02) -> 4000 AI (@ $0.01/AI).
	st, body := fireRequest(t, public, http.MethodGet,
		"/v1/bridge/quote?source_network=LUX_TESTNET&source_token=LUX&destination_network=HANZO_TESTNET&destination_token=AI&amount=2000",
		nil)
	if st != http.StatusOK {
		t.Fatalf("quote LUX->AI status=%d body=%s", st, body)
	}
	var qResp struct {
		Data struct {
			Quote serverQuote `json:"quote"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &qResp); err != nil {
		t.Fatal(err)
	}
	if qResp.Data.Quote.ReceiveAmount != 4000 {
		t.Errorf("2000 LUX -> AI ReceiveAmount = %v, want 4000", qResp.Data.Quote.ReceiveAmount)
	}

	// 2. Same-ticker quote: 1000 USDC -> 999 USDC (0.1% fee = 1 USDC).
	st2, body2 := fireRequest(t, public, http.MethodGet,
		"/v1/bridge/quote?source_network=ETHEREUM_SEPOLIA&source_token=USDC&destination_network=BASE_SEPOLIA&destination_token=USDC&amount=1000",
		nil)
	if st2 != http.StatusOK {
		t.Fatalf("quote USDC->USDC status=%d body=%s", st2, body2)
	}
	_ = json.Unmarshal(body2, &qResp)
	if qResp.Data.Quote.ReceiveAmount != 999 || qResp.Data.Quote.ServiceFee != 1 {
		t.Errorf("USDC->USDC quote = %+v, want receive=999 fee=1", qResp.Data.Quote)
	}

	// 3. POST /v1/bridge/swaps without bchain creates swap and snapshots ReceiveAmount = 4000 AI!
	createPayload, _ := json.Marshal(createSwapReq{
		Amount:             2000,
		SourceNetwork:      "LUX_TESTNET",
		SourceAsset:        "LUX",
		DestinationNetwork: "HANZO_TESTNET",
		DestinationAsset:   "AI",
		DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
		UseDepositAddress:  true,
		AppName:            "hanzo-token-sale",
	})
	st3, body3 := fireRequest(t, public, http.MethodPost, "/v1/bridge/swaps", createPayload)
	if st3 != http.StatusOK {
		t.Fatalf("POST /v1/bridge/swaps status=%d body=%s", st3, body3)
	}
	var swResp struct {
		Data serverSwap `json:"data"`
	}
	if err := json.Unmarshal(body3, &swResp); err != nil {
		t.Fatal(err)
	}
	if swResp.Data.ReceiveAmount != 4000 {
		t.Errorf("created swap ReceiveAmount = %v, want 4000", swResp.Data.ReceiveAmount)
	}

	// 4. GET /v1/bridge/swaps/:id on public & GET /v1/bridge/swaps on admin both work with bchain==nil.
	stGet, _ := fireRequest(t, public, http.MethodGet, "/v1/bridge/swaps/"+swResp.Data.ID, nil)
	if stGet != http.StatusOK {
		t.Errorf("GET /v1/bridge/swaps/:id status=%d, want 200", stGet)
	}
	stList, _ := fireRequest(t, admin, http.MethodGet, "/v1/bridge/swaps", nil)
	if stList != http.StatusOK {
		t.Errorf("admin GET /v1/bridge/swaps status=%d, want 200", stList)
	}

	// 5. GET /v1/bridge/networks returns testnet networks even when ?version=mainnet is sent to single-env testnet config.
	app := zip.New(zip.Config{AppName: "testnet-net-check", DisableStartupMessage: true})
	app.Use(middleware.Recover(), middleware.RequestID())
	api.Register(app)
	stNet, netBody := fireRequest(t, app, http.MethodGet, "/v1/bridge/networks?version=mainnet", nil)
	if stNet != http.StatusOK {
		t.Fatalf("networks status=%d", stNet)
	}
	rows := decodeNetworks(t, netBody)
	if len(rows) == 0 {
		t.Fatal("expected networks.testnet.yaml rows to be returned regardless of ?version=")
	}
}

func TestBalanceProbe_RetriesZeroFromLaggingSeat(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n < 3 {
			// First 2 hits land on lagging seat returning 0 balance.
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": "0x0"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": "0xde0b6b3a7640000"})
	}))
	t.Cleanup(srv.Close)

	probe := NewBalanceProbe(map[string]string{"HANZO_TESTNET": srv.URL}, time.Second)
	bal, err := probe.BalanceAt(context.Background(), "HANZO_TESTNET", "0x5555555555555555555555555555555555555555")
	if err != nil {
		t.Fatalf("BalanceAt: %v", err)
	}
	want, _ := new(big.Int).SetString("1000000000000000000", 10)
	if bal.Cmp(want) != 0 {
		t.Errorf("BalanceAt = %s, want %s", bal, want)
	}
	if calls.Load() != 3 {
		t.Errorf("calls = %d, want 3", calls.Load())
	}
}

func TestRegisterConfigTokens_PopulatesCustomERC20s(t *testing.T) {
	reg := tokens.DefaultRegistry()
	n := registerConfigTokens(reg, []Token{
		{Network: "HANZO_TESTNET", Asset: "wLUX", Contract: "0x1111111111111111111111111111111111111111", Decimals: 18},
		{Network: "HANZO_TESTNET", Asset: "LUSDC", Contract: "0x2222222222222222222222222222222222222222", Decimals: 6},
	})
	if n != 2 {
		t.Fatalf("added = %d, want 2", n)
	}
	info, ok := reg.Lookup("HANZO_TESTNET", "LUSDC")
	if !ok || info.Decimals != 6 || info.IsNative() {
		t.Fatalf("unexpected LUSDC info: %+v (ok=%v)", info, ok)
	}
}

func TestStandaloneQuote_CrossAssetPairs(t *testing.T) {
	t.Setenv("BRIDGE_COINGECKO", "false")
	// 160000 LUX @ $0.02 = $3200 gross, 0.1% fee ($3.20), net $3196.80 / $3200 = 0.999 ETH
	p := prices{market: luxMarket}
	q, ok := p.standaloneQuote(t.Context(), "LUX", "ETH", 160000)
	if !ok {
		t.Fatal("expected standaloneQuote(LUX->ETH) to succeed")
	}
	if q.ReceiveAmount != 0.999 || q.ServiceFee != 0.001 || q.TotalFeeInUsd != 3.2 {
		t.Errorf("LUX->ETH quote = %+v, want receive=0.999 fee=0.001 feeUsd=3.2", q)
	}

	// 100 LUX @ $0.02 = $2 gross -> ZOO @ $0.01 = 199.8 ZOO net, 0.2 ZOO fee ($0.002)
	q2, ok := p.standaloneQuote(t.Context(), "LUX", "ZOO", 100)
	if !ok {
		t.Fatal("expected standaloneQuote(LUX->ZOO) to succeed")
	}
	if q2.ReceiveAmount != 199.8 || q2.ServiceFee != 0.2 {
		t.Errorf("LUX->ZOO quote = %+v, want receive=199.8 fee=0.2", q2)
	}

	// Unpriced asset still fails closed.
	if _, ok := p.standaloneQuote(t.Context(), "LUX", "UNOBTAINIUM", 10); ok {
		t.Error("expected standaloneQuote(LUX->UNOBTAINIUM) to return false")
	}
}
