package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"lux.network/bridge/internal/tokens"
	"lux.network/bridge/internal/txassembler"
)

// standaloneRig is the bridge as production runs it today: no B-Chain, prices
// from the built-in table.
func standaloneRig(t *testing.T, cfg Config) *testRig {
	t.Helper()
	store := NewInMemoryStore()
	api := NewAPI(cfg, "", nil, nil, nil, store)
	api.prices.market = luxMarket
	app, admin := listeners(api)
	return &testRig{app: app, admin: admin, store: store, api: api}
}

// unknownRoutes name an asset that has a price and does not exist on the
// network it is named on. Each was accepted, priced by its name, and settled
// as the network's native coin:
//
//   - 1 "BTC" on Zoo was confirmed by a deposit of 1 ZOO and paid 1 BTC's worth.
//   - 5000 "LUX" on Ethereum was paid as 5000 ETH.
var unknownRoutes = []struct {
	name                               string
	srcNet, srcAsset, dstNet, dstAsset string
	detail                             string
}{
	{"source", "ZOO_MAINNET", "BTC", "LUX_MAINNET", "LUX", "BTC is not an asset on ZOO_MAINNET"},
	{"destination", "ETHEREUM_MAINNET", "USDC", "ETHEREUM_MAINNET", "LUX", "LUX is not an asset on ETHEREUM_MAINNET"},
	{"no source asset", "ETHEREUM_MAINNET", "", "LUX_MAINNET", "LUX", " is not an asset on ETHEREUM_MAINNET"},
	{"no destination asset", "ETHEREUM_MAINNET", "ETH", "LUX_MAINNET", "", " is not an asset on LUX_MAINNET"},
}

func TestQuote_RefusesAssetsUnknownOnTheNetwork(t *testing.T) {
	cfg, _ := LoadConfig("")
	for mode, rig := range map[string]*testRig{"chain quote": newRig(t, nil, nil, nil), "standalone quote": standaloneRig(t, cfg)} {
		for _, r := range unknownRoutes {
			if r.srcAsset == "" || r.dstAsset == "" {
				continue // the quote endpoint already requires both
			}
			q := url.Values{"source_network": {r.srcNet}, "source_token": {r.srcAsset}, "destination_network": {r.dstNet}, "destination_token": {r.dstAsset}, "amount": {"1"}}
			status, body := fireRequest(t, rig.app, http.MethodGet, "/v1/bridge/quote?"+q.Encode(), nil)
			if status != http.StatusBadRequest || !strings.Contains(string(body), "unknown_asset") || !strings.Contains(string(body), r.detail) {
				t.Errorf("%s, unknown %s: status %d body %s, want 400 unknown_asset (%s)", mode, r.name, status, body, r.detail)
			}
		}
	}
}

func TestSwapsCreate_RefusesAssetsUnknownOnTheNetwork(t *testing.T) {
	cfg, _ := LoadConfig("")
	for mode, rig := range map[string]*testRig{"chain quote": newRig(t, nil, nil, nil), "standalone quote": standaloneRig(t, cfg)} {
		for _, r := range unknownRoutes {
			reqBody, _ := json.Marshal(createSwapReq{
				Amount:             1,
				SourceNetwork:      r.srcNet,
				SourceAsset:        r.srcAsset,
				DestinationNetwork: r.dstNet,
				DestinationAsset:   r.dstAsset,
				DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
			})
			status, body := fireRequest(t, rig.app, http.MethodPost, "/v1/bridge/swaps", reqBody)
			if status != http.StatusBadRequest || !strings.Contains(string(body), "unknown_asset") || !strings.Contains(string(body), r.detail) {
				t.Errorf("%s, unknown %s: status %d body %s, want 400 unknown_asset (%s)", mode, r.name, status, body, r.detail)
			}
		}
		if swaps, _ := rig.store.List(t.Context(), SwapFilter{}); len(swaps) != 0 {
			t.Errorf("%s: %d swaps were stored for routes that do not exist", mode, len(swaps))
		}
	}
}

// A swap is created at the amount it will pay. Without a price there is no
// such amount, and the swap is refused before the user deposits.
func TestSwapsCreate_RefusesWhenThereIsNoPrice(t *testing.T) {
	cfg, _ := LoadConfig("")
	// An asset the operator lists and no price source knows.
	cfg.Tokens = append(cfg.Tokens, Token{Network: "LUX_TESTNET", Asset: "UNOBTAINIUM"})
	rig := standaloneRig(t, cfg)
	create := func(dstAsset string) (int, string) {
		reqBody, _ := json.Marshal(createSwapReq{
			Amount:             1,
			SourceNetwork:      "ETHEREUM_SEPOLIA",
			SourceAsset:        "ETH",
			DestinationNetwork: "LUX_TESTNET",
			DestinationAsset:   dstAsset,
			DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
		})
		status, body := fireRequest(t, rig.app, http.MethodPost, "/v1/bridge/swaps", reqBody)
		return status, string(body)
	}

	if status, body := create("UNOBTAINIUM"); status != http.StatusServiceUnavailable || !strings.Contains(body, "price_unknown") {
		t.Errorf("unpriced asset: status %d body %s, want 503 price_unknown", status, body)
	}
	if swaps, _ := rig.store.List(t.Context(), SwapFilter{}); len(swaps) != 0 {
		t.Fatalf("%d swaps were stored with nothing to pay", len(swaps))
	}

	// A priced route is created at its quote: 1 ETH is not 1 LUX.
	status, body := create("LUX")
	if status != http.StatusOK {
		t.Fatalf("priced route: status %d body %s", status, body)
	}
	swaps, _ := rig.store.List(t.Context(), SwapFilter{})
	if len(swaps) != 1 {
		t.Fatalf("stored %d swaps, want 1", len(swaps))
	}
	want, _ := rig.api.prices.standaloneQuote(t.Context(), "ETH", "LUX", 1)
	if got := swaps[0].ReceiveAmount; got != want.ReceiveAmount || got <= 1 {
		t.Errorf("receive amount = %v, want the quote %v", got, want.ReceiveAmount)
	}
}

// A stored swap with no quote is not paid the deposited number of units in
// the destination asset. It signs nothing and fails.
func TestSigning_SwapWithoutAQuoteIsFailedNotPaid(t *testing.T) {
	store := NewInMemoryStore()
	signer := newFakeSigner()
	signer.ok("bridge-wallet-1", "0xsig", "sess_1")
	sw := &Swap{
		Status:             SwapStatusBridgeTransferPending,
		Amount:             100, // 100 LUX deposited
		SourceNetwork:      "LUX_TESTNET",
		SourceAsset:        "LUX",
		DestinationNetwork: "ETHEREUM_SEPOLIA",
		DestinationAsset:   "ETH",
		DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
		DepositAddress:     "bridge-wallet-1###0xdepositaddr",
		UseDepositAddress:  true,
	}
	if err := store.Create(t.Context(), sw); err != nil {
		t.Fatal(err)
	}

	d := NewSigningDriver(store, signer, time.Hour, nil)
	d.Tick(t.Context())

	got, _ := store.Get(t.Context(), sw.ID)
	if got.Status != SwapStatusFailed || !strings.Contains(got.LastError, "No quoted amount") {
		t.Errorf("status = %q (%s), want failed with no quoted amount", got.Status, got.LastError)
	}
	if n := signer.calls.Load(); n != 0 {
		t.Errorf("the signer was asked %d times for a swap with nothing to pay", n)
	}
	if got.Signature != "" || got.DestRawTx != "" {
		t.Errorf("a release was produced: signature %q raw %q", got.Signature, got.DestRawTx)
	}
}

// The registry production builds is the built-in table plus the config's
// rows. An asset with no contract is read and paid as the network's native
// coin, so in each shipped config a network has at most one.
func TestShippedConfigs_OneNativeCoinPerNetwork(t *testing.T) {
	for _, path := range []string{"networks.mainnet.yaml", "networks.testnet.yaml", "networks.example.yaml"} {
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(cfg.Tokens) == 0 {
			t.Fatalf("%s: no tokens loaded", path)
		}
		reg := tokens.DefaultRegistry()
		registerConfigTokens(reg, cfg.Tokens)
		seen := map[string]bool{}
		for _, tok := range cfg.Tokens {
			if seen[tok.Network] {
				continue
			}
			seen[tok.Network] = true
			var native []string
			for _, info := range reg.ForNetwork(tok.Network) {
				if info.Contract == "" {
					native = append(native, info.Asset)
				}
			}
			if len(native) > 1 {
				t.Errorf("%s: %s has %d contract-less assets %v; only the native coin may have none", path, tok.Network, len(native), native)
			}
		}
	}
}

// A swap stored before create refused unregistered assets is not paid: its
// deposit was read as the network's native coin, not the asset it was priced
// as, and a destination no signer knows would be paid as one. The second holds
// for every chain family, not only the EVM assembler.
func TestSigning_StoredSwapWithAnUnregisteredAssetIsNotPaid(t *testing.T) {
	for name, sw := range map[string]*Swap{
		"BTC is not an asset the bridge reads on ZOO_MAINNET": {
			Amount:             1, // the deposit of 1 ZOO was accepted
			ReceiveAmount:      4_750_000,
			SourceNetwork:      "ZOO_MAINNET",
			SourceAsset:        "BTC",
			DestinationNetwork: "LUX_MAINNET",
			DestinationAsset:   "LUX",
			DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
		},
		"USDC is not an asset the bridge pays on SOLANA_DEVNET": {
			Amount:             1000,
			ReceiveAmount:      1000, // a signer would pay 1000 SOL
			SourceNetwork:      "ETHEREUM_SEPOLIA",
			SourceAsset:        "ETH",
			DestinationNetwork: "SOLANA_DEVNET",
			DestinationAsset:   "USDC",
			DestinationAddress: "11111111111111111111111111111111",
		},
	} {
		store := NewInMemoryStore()
		signer := newFakeSigner()
		signer.ok("bridge-wallet-1", "0xsig", "sess_1")
		sw.Status = SwapStatusBridgeTransferPending
		sw.DepositAddress = "bridge-wallet-1###0xdepositaddr"
		sw.UseDepositAddress = true
		if err := store.Create(t.Context(), sw); err != nil {
			t.Fatal(err)
		}

		asm := txassembler.New(&txassembler.StaticProvider{})
		asm.Tokens = tokens.DefaultRegistry()
		d := NewSigningDriver(store, signer, time.Hour, nil)
		d.SetAssembler(asm)
		d.Tick(t.Context())

		got, _ := store.Get(t.Context(), sw.ID)
		if got.Status != SwapStatusFailed || !strings.Contains(got.LastError, name) {
			t.Errorf("status = %q (%s), want failed: %s", got.Status, got.LastError, name)
		}
		if n := signer.calls.Load(); n != 0 {
			t.Errorf("%s: the signer was asked %d times", name, n)
		}
	}
}
