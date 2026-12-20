package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"lux.network/bridge/internal/depositcheck"
	"lux.network/bridge/internal/market"
	"lux.network/bridge/internal/txassembler"
)

// prices values assets for standalone quotes. An asset the market has a route
// for is priced by the market's pools and by nothing else: when they give no
// answer it has no price. Every other asset is priced by the sale
// configuration, the spot feed, then the reference table.
type prices struct {
	market venue
	sale   map[string]txassembler.SaleAsset
}

// venue is the market side of a quote; markets is the one in use.
type venue interface {
	Has(asset string) bool
	Sell(ctx context.Context, asset string, amount float64) (float64, error)
	Buy(ctx context.Context, asset string, usd float64) (float64, error)
	Swap(ctx context.Context, from, to string, amount float64) (float64, error)
}

// traded returns the ticker the market knows asset by, if it prices it.
func (p prices) traded(asset string) (string, bool) {
	t := normalizeUnderlyingTicker(asset)
	return t, p.market != nil && p.market.Has(t)
}

// sell returns the dollars amount of asset is worth.
func (p prices) sell(ctx context.Context, asset string, amount float64) (float64, bool) {
	if t, ok := p.traded(asset); ok {
		usd, err := p.market.Sell(ctx, t, amount)
		return usd, err == nil && usd > 0
	}
	rate := resolveStandaloneRateUSD(asset, p.sale)
	return amount * rate, rate > 0
}

// buy returns the units of asset that usd dollars buy.
func (p prices) buy(ctx context.Context, asset string, usd float64) (float64, bool) {
	if t, ok := p.traded(asset); ok {
		n, err := p.market.Buy(ctx, t, usd)
		return n, err == nil && n > 0
	}
	rate := resolveStandaloneRateUSD(asset, p.sale)
	if !(rate > 0) {
		return 0, false
	}
	return usd / rate, true
}

// convert returns the units of dst that amount of src is worth, and the
// dollar value of amount when the conversion went through dollars. Two assets
// of the market trade through its pools directly.
func (p prices) convert(ctx context.Context, src, dst string, amount float64) (out, usd float64, ok bool) {
	s, sok := p.traded(src)
	d, dok := p.traded(dst)
	if sok && dok {
		n, err := p.market.Swap(ctx, s, d, amount)
		return n, 0, err == nil && n > 0
	}
	if usd, ok = p.sell(ctx, src, amount); !ok {
		return 0, 0, false
	}
	out, ok = p.buy(ctx, dst, usd)
	return out, usd, ok
}

// markets prices each asset on the venue that has a route for it.
type markets []venue

// of returns the index of the venue that prices asset, or -1.
func (ms markets) of(asset string) int {
	for i, m := range ms {
		if m.Has(asset) {
			return i
		}
	}
	return -1
}

func (ms markets) Has(asset string) bool { return ms.of(asset) >= 0 }

func (ms markets) Sell(ctx context.Context, asset string, amount float64) (float64, error) {
	i := ms.of(asset)
	if i < 0 {
		return 0, fmt.Errorf("%w: %q", market.ErrNoRoute, asset)
	}
	return ms[i].Sell(ctx, asset, amount)
}

func (ms markets) Buy(ctx context.Context, asset string, usd float64) (float64, error) {
	i := ms.of(asset)
	if i < 0 {
		return 0, fmt.Errorf("%w: %q", market.ErrNoRoute, asset)
	}
	return ms[i].Buy(ctx, asset, usd)
}

// Swap trades through one venue's pools when it prices both assets, and
// through dollars when they are on two.
func (ms markets) Swap(ctx context.Context, from, to string, amount float64) (float64, error) {
	a, b := ms.of(from), ms.of(to)
	if a < 0 || b < 0 {
		return 0, fmt.Errorf("%w: %q to %q", market.ErrNoRoute, from, to)
	}
	if a == b {
		return ms[a].Swap(ctx, from, to, amount)
	}
	usd, err := ms[a].Sell(ctx, from, amount)
	if err != nil {
		return 0, err
	}
	return ms[b].Buy(ctx, to, usd)
}

// newMarkets builds the configured venues. An asset is priced on one.
func newMarkets(cfgs []MarketConfig, rpcOverrides map[string]string) (markets, error) {
	var ms markets
	for _, c := range cfgs {
		m, err := newMarket(c, rpcOverrides)
		if err != nil {
			return nil, err
		}
		for asset := range m.Routes {
			if ms.Has(asset) {
				return nil, fmt.Errorf("market: %s has a route on two venues", asset)
			}
		}
		ms = append(ms, m)
	}
	return ms, nil
}

// newMarket builds one venue. Its chain is read through the same endpoint as
// that network's deposits.
func newMarket(c MarketConfig, rpcOverrides map[string]string) (*market.Market, error) {
	rpc := rpcOverrides[c.Network]
	if rpc == "" {
		rpc = depositcheck.RPCURLFor(c.Network)
	}
	if rpc == "" {
		return nil, fmt.Errorf("market: no RPC endpoint for network %q", c.Network)
	}
	if c.Factory == "" || c.Quoter == "" || len(c.Routes) == 0 {
		return nil, fmt.Errorf("market: factory, quoter and routes are required")
	}
	m := &market.Market{RPC: rpc, Factory: c.Factory, Quoter: c.Quoter, Routes: map[string]market.Route{}}
	if c.Window != "" {
		w, err := time.ParseDuration(c.Window)
		if err != nil || w <= 0 {
			return nil, fmt.Errorf("market: window %q", c.Window)
		}
		m.Window = w
	}
	dollar := ""
	for asset, path := range c.Routes {
		r, err := market.ParseRoute(path)
		if err != nil {
			return nil, err
		}
		last := r.Tokens[len(r.Tokens)-1]
		if dollar != "" && last != dollar {
			return nil, fmt.Errorf("market: routes end at different dollar tokens (%s, %s)", dollar, last)
		}
		dollar = last
		m.Routes[strings.ToUpper(strings.TrimSpace(asset))] = r
	}
	return m, nil
}
