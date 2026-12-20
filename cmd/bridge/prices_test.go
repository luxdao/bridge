package main

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"lux.network/bridge/internal/depositcheck"
	"lux.network/bridge/internal/market"
)

// flatVenue is a market that pays a fixed dollar rate per asset, up to depth
// dollars a trade when depth is set, and nothing at all when down.
type flatVenue struct {
	rates map[string]float64
	depth float64
	down  bool
}

func (v flatVenue) Has(asset string) bool { _, ok := v.rates[asset]; return ok }

func (v flatVenue) cap(usd float64) float64 {
	if v.depth > 0 {
		return math.Min(usd, v.depth)
	}
	return usd
}

func (v flatVenue) Sell(_ context.Context, asset string, amount float64) (float64, error) {
	if v.down {
		return 0, errors.New("no average")
	}
	return v.cap(amount * v.rates[asset]), nil
}

func (v flatVenue) Buy(_ context.Context, asset string, usd float64) (float64, error) {
	if v.down {
		return 0, errors.New("no average")
	}
	return v.cap(usd) / v.rates[asset], nil
}

func (v flatVenue) Swap(_ context.Context, from, to string, amount float64) (float64, error) {
	if v.down {
		return 0, errors.New("no average")
	}
	return v.cap(amount*v.rates[from]) / v.rates[to], nil
}

// luxMarket prices LUX at $0.02 and ZOO at $0.01.
var luxMarket = flatVenue{rates: map[string]float64{"LUX": 0.02, "ZOO": 0.01}}

// LUX and ZOO are priced by the market and by nothing else: no market, or a
// market with no answer, is no price. There is no table to fall back to.
func TestPrices_MarketAssetsHaveNoOtherPrice(t *testing.T) {
	t.Setenv("BRIDGE_COINGECKO", "false")
	ctx := context.Background()
	down := luxMarket
	down.down = true

	for _, asset := range []string{"LUX", "WLUX", "ZOO", "WZOO"} {
		for name, p := range map[string]prices{"no market": {}, "market down": {market: down}} {
			if usd, ok := p.sell(ctx, asset, 1000); ok {
				t.Errorf("%s: %s sold for %v dollars", name, asset, usd)
			}
			if n, ok := p.buy(ctx, asset, 1000); ok {
				t.Errorf("%s: 1000 dollars bought %v %s", name, n, asset)
			}
			if q, ok := p.standaloneQuote(ctx, asset, "ETH", 1000); ok {
				t.Errorf("%s: %s to ETH quoted %+v", name, asset, q)
			}
			if q, ok := p.standaloneQuote(ctx, "ETH", asset, 1); ok {
				t.Errorf("%s: ETH to %s quoted %+v", name, asset, q)
			}
		}
	}
	// A same-asset bridge needs no price.
	if q, ok := (prices{}).standaloneQuote(ctx, "LUX", "WLUX", 100); !ok || q.ReceiveAmount != 99.9 {
		t.Errorf("LUX to WLUX = %+v, %v; want 99.9", q, ok)
	}
	// Assets the market has no route for keep their own source.
	if usd, ok := (prices{market: down}).sell(ctx, "ETH", 1); !ok || usd != 3200 {
		t.Errorf("ETH = %v, %v; want the reference 3200", usd, ok)
	}
}

// A quote is what the market would pay for the amount, so it stops growing at
// the market's depth: a million LUX is not worth more than the pools hold.
func TestStandaloneQuote_IsBoundedByTheMarketsDepth(t *testing.T) {
	t.Setenv("BRIDGE_COINGECKO", "false")
	ctx := context.Background()
	p := prices{market: flatVenue{rates: luxMarket.rates, depth: 6}}

	small, ok := p.standaloneQuote(ctx, "LUX", "ETH", 100) // 2 dollars
	if !ok || small.ReceiveAmount != roundQuoteFloat(2.0/3200*0.999) {
		t.Fatalf("100 LUX = %+v, %v", small, ok)
	}
	big, ok := p.standaloneQuote(ctx, "LUX", "ETH", 1_000_000) // 20,000 dollars at the rate
	if !ok || big.ReceiveAmount != roundQuoteFloat(6.0/3200*0.999) {
		t.Errorf("a million LUX = %v ETH, want the 6 dollars the market holds", big.ReceiveAmount)
	}
	in, ok := p.standaloneQuote(ctx, "ETH", "LUX", 1) // 3200 dollars
	if !ok || in.ReceiveAmount != roundQuoteFloat(6/0.02*0.999) {
		t.Errorf("1 ETH = %v LUX, want what 6 dollars buys", in.ReceiveAmount)
	}
}

// The quote endpoint and swap create price LUX from the market.
func TestQuoteAndCreate_PriceLUXFromTheMarket(t *testing.T) {
	t.Setenv("BRIDGE_COINGECKO", "false")
	cfg, err := LoadConfig("networks.testnet.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rig := standaloneRig(t, cfg)
	q := url.Values{"source_network": {"LUX_TESTNET"}, "source_token": {"LUX"}, "destination_network": {"ETHEREUM_SEPOLIA"}, "destination_token": {"ETH"}, "amount": {"160000"}}

	rig.api.prices.market = nil
	if status, body := fireRequest(t, rig.app, http.MethodGet, "/v1/bridge/quote?"+q.Encode(), nil); status != http.StatusServiceUnavailable {
		t.Errorf("no market: status %d body %s, want 503", status, body)
	}
	rig.api.prices.market = luxMarket
	status, body := fireRequest(t, rig.app, http.MethodGet, "/v1/bridge/quote?"+q.Encode(), nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"receive_amount":0.999`) {
		t.Errorf("market: status %d body %s, want receive_amount 0.999", status, body)
	}
}

func TestNewMarket(t *testing.T) {
	const wlux, lusd, lzoo = "0x4888E4a2Ee0F03051c72D2BD3ACf755eD3498B3E", "0x848Cff46eb323f323b6Bbe1Df274E40793d7f2c2", "0x5E5290f350352768bD2bfC59c2DA15DD04A7cB88"
	good := MarketConfig{
		Network: "LUX_MAINNET", Factory: "0x80bBc7C4C7a59C899D1B37BC14539A22D5830a84", Quoter: "0x15C729fdd833Ba675edd466Dfc63E1B737925A4c", Window: "10m",
		Routes: map[string]string{"lux": wlux + "/3000/" + lusd, "ZOO": lzoo + "/3000/" + wlux + "/3000/" + lusd},
	}
	m, err := newMarket(good, map[string]string{"LUX_MAINNET": "http://node:9650/rpc"})
	if err != nil || m.RPC != "http://node:9650/rpc" || !m.Has("LUX") || !m.Has("ZOO") || m.Window.Minutes() != 10 {
		t.Fatalf("market = %+v, %v", m, err)
	}
	if m, err := newMarket(good, nil); err != nil || m.RPC == "" {
		t.Errorf("default endpoint: %+v, %v", m, err)
	}
	if _, err := newMarkets([]MarketConfig{good, good}, nil); err == nil {
		t.Error("an asset with a route on two venues was accepted")
	}
	for name, edit := range map[string]func(*MarketConfig){
		"unknown network": func(c *MarketConfig) { c.Network = "NOWHERE" },
		"no quoter":       func(c *MarketConfig) { c.Quoter = "" },
		"bad window":      func(c *MarketConfig) { c.Window = "soon" },
		"bad route":       func(c *MarketConfig) { c.Routes = map[string]string{"LUX": wlux} },
		"two dollar coins": func(c *MarketConfig) {
			c.Routes = map[string]string{"LUX": wlux + "/3000/" + lusd, "ZOO": lzoo + "/3000/" + wlux}
		},
	} {
		c := good
		edit(&c)
		if _, err := newMarket(c, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The shipped mainnet config prices LUX on the Lux mainnet market and ZOO on
// the Zoo mainnet market.
func TestShippedMainnetConfig_PricesLUXAndZOOOnTheirOwnMarkets(t *testing.T) {
	cfg, err := LoadConfig("networks.mainnet.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := newMarkets(cfg.Markets, nil)
	if err != nil {
		t.Fatal(err)
	}
	for asset, network := range map[string]string{"LUX": "LUX_MAINNET", "ZOO": "ZOO_MAINNET"} {
		i := ms.of(asset)
		if i < 0 {
			t.Errorf("no market has a route for %s", asset)
			continue
		}
		if got, want := ms[i].(*market.Market).RPC, depositcheck.RPCURLFor(network); got != want {
			t.Errorf("%s is priced through %s, want %s (%s)", asset, got, want, network)
		}
	}
}

// Two assets on one venue trade through its pools; on two, through dollars.
func TestMarkets_SwapAcrossVenuesGoesThroughDollars(t *testing.T) {
	ctx := context.Background()
	rates := map[string]float64{"LUX": 0.02, "LBTC": 100_000}
	// The Lux venue trades LUX and LBTC to any size; its dollar pool, and the
	// Zoo venue, hold 6 dollars.
	lux := swapDeep{flatVenue{rates: rates, depth: 6}}
	zoo := flatVenue{rates: map[string]float64{"ZOO": 0.01}, depth: 6}
	ms := markets{lux, zoo}

	// One venue: through its pools, past the depth of its dollar pool.
	if got, err := ms.Swap(ctx, "LBTC", "LUX", 1); err != nil || got != 5_000_000 {
		t.Errorf("LBTC to LUX = %v, %v; want 5,000,000 through the pools", got, err)
	}
	// Two venues: sold for dollars on one, bought on the other.
	if got, err := ms.Swap(ctx, "LUX", "ZOO", 1_000_000); err != nil || got != 600 {
		t.Errorf("LUX to ZOO = %v, %v; want the 600 ZOO that 6 dollars buy", got, err)
	}
	for _, pair := range [][2]string{{"LUX", "PARS"}, {"PARS", "ZOO"}} {
		if got, err := ms.Swap(ctx, pair[0], pair[1], 1); !errors.Is(err, market.ErrNoRoute) {
			t.Errorf("%v: %v, %v; want ErrNoRoute", pair, got, err)
		}
	}
	if got, err := ms.Sell(ctx, "PARS", 1); !errors.Is(err, market.ErrNoRoute) {
		t.Errorf("Sell PARS: %v, %v; want ErrNoRoute", got, err)
	}
	if got, err := ms.Buy(ctx, "PARS", 1); !errors.Is(err, market.ErrNoRoute) {
		t.Errorf("Buy PARS: %v, %v; want ErrNoRoute", got, err)
	}
	if ms.Has("PARS") || !ms.Has("ZOO") || (markets{}).Has("LUX") {
		t.Error("Has is wrong")
	}
}

// swapDeep is a venue whose pools between two of its assets have no limit.
type swapDeep struct{ flatVenue }

func (v swapDeep) Swap(_ context.Context, from, to string, amount float64) (float64, error) {
	return amount * v.rates[from] / v.rates[to], nil
}
