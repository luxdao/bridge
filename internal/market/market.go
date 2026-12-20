// Package market prices an asset from the concentrated-liquidity pools it
// trades in on a Lux chain.
//
// A price here is an amount, not a rate: what the pools would pay now for the
// amount offered, held to their time-weighted average. The lesser of the two
// is returned, so the answer shrinks with the depth of the pools and a trade
// that has just moved one cannot raise it.
package market

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultWindow is the averaging window when Market.Window is zero.
const DefaultWindow = 30 * time.Minute

// ErrNoRoute is returned for an asset the market has no route for.
var ErrNoRoute = errors.New("market: asset has no route")

// Route is a path through pools: Tokens[i] trades with Tokens[i+1] in the pool
// whose fee is Fees[i], in hundredths of a basis point. A configured route
// starts at the asset and ends at the token counted as one US dollar.
type Route struct {
	Tokens []string
	Fees   []uint32
}

// ParseRoute reads "0xToken/fee/0xToken", with further "/fee/0xToken" hops.
func ParseRoute(s string) (Route, error) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if len(parts) < 3 || len(parts)%2 == 0 {
		return Route{}, fmt.Errorf("market: route %q is not token/fee/token", s)
	}
	var r Route
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if i%2 == 0 {
			a, err := address(p)
			if err != nil {
				return Route{}, fmt.Errorf("market: route %q: %w", s, err)
			}
			// One spelling per token: pool order is read by comparing them.
			r.Tokens = append(r.Tokens, "0x"+hex.EncodeToString(a))
			continue
		}
		fee, err := strconv.ParseUint(p, 10, 24)
		if err != nil {
			return Route{}, fmt.Errorf("market: route %q: fee %q", s, p)
		}
		r.Fees = append(r.Fees, uint32(fee))
	}
	return r, nil
}

// reverse returns the same pools walked the other way.
func (r Route) reverse() Route {
	out := Route{Tokens: make([]string, len(r.Tokens)), Fees: make([]uint32, len(r.Fees))}
	for i, t := range r.Tokens {
		out.Tokens[len(r.Tokens)-1-i] = t
	}
	for i, f := range r.Fees {
		out.Fees[len(r.Fees)-1-i] = f
	}
	return out
}

// join returns the path from the start of a to the start of b. Both end at the
// dollar token; the pools they share before it are walked by neither.
func join(a, b Route) Route {
	at, af := a.Tokens, a.Fees
	bt, bf := b.Tokens, b.Fees
	for len(at) > 1 && len(bt) > 1 &&
		at[len(at)-2] == bt[len(bt)-2] && af[len(af)-1] == bf[len(bf)-1] {
		at, af = at[:len(at)-1], af[:len(af)-1]
		bt, bf = bt[:len(bt)-1], bf[:len(bf)-1]
	}
	back := Route{Tokens: bt, Fees: bf}.reverse()
	return Route{
		Tokens: append(append([]string{}, at...), back.Tokens[1:]...),
		Fees:   append(append([]uint32{}, af...), back.Fees...),
	}
}

// Market reads the pools of one venue over JSON-RPC.
type Market struct {
	RPC     string           // endpoint of the chain the pools are on
	Factory string           // getPool(tokenA, tokenB, fee)
	Quoter  string           // quoteExactInput(path, amountIn)
	Window  time.Duration    // averaging window; DefaultWindow when zero
	Routes  map[string]Route // by asset ticker, upper case
	HTTP    *http.Client

	mu       sync.Mutex
	pools    map[string]string
	decimals map[string]int
}

// Has reports whether asset is priced by this market.
func (m *Market) Has(asset string) bool {
	if m == nil {
		return false
	}
	_, ok := m.Routes[strings.ToUpper(strings.TrimSpace(asset))]
	return ok
}

// Sell returns the dollars the market pays for amount of asset.
func (m *Market) Sell(ctx context.Context, asset string, amount float64) (float64, error) {
	r, err := m.route(asset)
	if err != nil {
		return 0, err
	}
	return m.trade(ctx, r, amount)
}

// Buy returns the units of asset the market gives for usd dollars.
func (m *Market) Buy(ctx context.Context, asset string, usd float64) (float64, error) {
	r, err := m.route(asset)
	if err != nil {
		return 0, err
	}
	return m.trade(ctx, r.reverse(), usd)
}

// Swap returns the units of to the market gives for amount of from.
func (m *Market) Swap(ctx context.Context, from, to string, amount float64) (float64, error) {
	a, err := m.route(from)
	if err != nil {
		return 0, err
	}
	b, err := m.route(to)
	if err != nil {
		return 0, err
	}
	r := join(a, b)
	if len(r.Tokens) < 2 {
		return 0, fmt.Errorf("market: %s and %s are the same token", from, to)
	}
	return m.trade(ctx, r, amount)
}

func (m *Market) route(asset string) (Route, error) {
	if m != nil {
		if r, ok := m.Routes[strings.ToUpper(strings.TrimSpace(asset))]; ok {
			return r, nil
		}
	}
	return Route{}, fmt.Errorf("%w: %q", ErrNoRoute, asset)
}

// trade returns what in of the route's first token becomes at its last.
func (m *Market) trade(ctx context.Context, r Route, in float64) (float64, error) {
	if !(in > 0) || math.IsInf(in, 0) {
		return 0, fmt.Errorf("market: amount %v", in)
	}
	now, err := m.quote(ctx, r, in)
	if err != nil {
		return 0, err
	}
	mean, err := m.mean(ctx, r)
	if err != nil {
		return 0, err
	}
	return math.Min(now, in*mean), nil
}

// quote asks the venue's quoter what the pools pay for in right now.
func (m *Market) quote(ctx context.Context, r Route, in float64) (float64, error) {
	dIn, err := m.decimalsOf(ctx, r.Tokens[0])
	if err != nil {
		return 0, err
	}
	dOut, err := m.decimalsOf(ctx, r.Tokens[len(r.Tokens)-1])
	if err != nil {
		return 0, err
	}
	var path []byte
	for i, t := range r.Tokens {
		a, _ := address(t)
		path = append(path, a...)
		if i < len(r.Fees) {
			path = append(path, byte(r.Fees[i]>>16), byte(r.Fees[i]>>8), byte(r.Fees[i]))
		}
	}
	amount := units(in, dIn)
	if amount.Sign() <= 0 || amount.BitLen() > 255 {
		return 0, fmt.Errorf("market: amount %v is out of range", in)
	}
	// quoteExactInput(bytes path, uint256 amountIn)
	data := []byte{0xcd, 0xca, 0x17, 0x53}
	data = append(data, word(big.NewInt(64))...)
	data = append(data, word(amount)...)
	data = append(data, word(big.NewInt(int64(len(path))))...)
	data = append(data, path...)
	data = append(data, make([]byte, (32-len(path)%32)%32)...)
	out, err := m.call(ctx, m.Quoter, data)
	if err != nil {
		return 0, fmt.Errorf("market: quote: %w", err)
	}
	if len(out) < 32 {
		return 0, errors.New("market: quote: short answer")
	}
	return human(new(big.Int).SetBytes(out[:32]), dOut), nil
}

// mean returns the route's price, last token per first token, averaged over
// the window. A pool that cannot answer for the whole window has no price:
// one holding a single observation cannot for Window after each trade.
func (m *Market) mean(ctx context.Context, r Route) (float64, error) {
	window := m.Window
	if window <= 0 {
		window = DefaultWindow
	}
	secs := int64(window / time.Second)
	price := 1.0
	for i, fee := range r.Fees {
		in, out := r.Tokens[i], r.Tokens[i+1]
		pool, err := m.pool(ctx, in, out, fee)
		if err != nil {
			return 0, err
		}
		// observe(uint32[] secondsAgos) with [window, 0]
		data := []byte{0x88, 0x3b, 0xdb, 0xfd}
		data = append(data, word(big.NewInt(32))...)
		data = append(data, word(big.NewInt(2))...)
		data = append(data, word(big.NewInt(secs))...)
		data = append(data, word(big.NewInt(0))...)
		res, err := m.call(ctx, pool, data)
		if err != nil {
			return 0, fmt.Errorf("market: no %s average for pool %s: %w", window, pool, err)
		}
		// (int56[] tickCumulatives, uint160[] ...): the first array sits at
		// the offset in word 0, as a length then its elements.
		if len(res) < 32 {
			return 0, errors.New("market: observe: short answer")
		}
		at := new(big.Int).SetBytes(res[:32])
		if !at.IsInt64() || at.Int64() < 0 || int64(len(res)) < at.Int64()+96 {
			return 0, errors.New("market: observe: short answer")
		}
		o := at.Int64()
		then, last := signed(res[o+32:o+64]), signed(res[o+64:o+96])
		ticks := new(big.Float).SetInt(new(big.Int).Sub(last, then))
		tick, _ := new(big.Float).Quo(ticks, new(big.Float).SetInt64(secs)).Float64()
		// 1.0001^tick is token1 per token0 in base units; token0 is the
		// lower address.
		p := math.Pow(1.0001, tick)
		if in > out {
			p = 1 / p
		}
		dIn, err := m.decimalsOf(ctx, in)
		if err != nil {
			return 0, err
		}
		dOut, err := m.decimalsOf(ctx, out)
		if err != nil {
			return 0, err
		}
		price *= p * math.Pow10(dIn-dOut)
	}
	if !(price > 0) || math.IsInf(price, 0) {
		return 0, fmt.Errorf("market: average price %v", price)
	}
	return price, nil
}

func (m *Market) pool(ctx context.Context, a, b string, fee uint32) (string, error) {
	key := a + "/" + b + "/" + strconv.FormatUint(uint64(fee), 10)
	m.mu.Lock()
	p, ok := m.pools[key]
	m.mu.Unlock()
	if ok {
		return p, nil
	}
	aa, _ := address(a)
	ba, _ := address(b)
	// getPool(address,address,uint24)
	data := []byte{0x16, 0x98, 0xee, 0x82}
	data = append(data, word(new(big.Int).SetBytes(aa))...)
	data = append(data, word(new(big.Int).SetBytes(ba))...)
	data = append(data, word(big.NewInt(int64(fee)))...)
	out, err := m.call(ctx, m.Factory, data)
	if err != nil {
		return "", fmt.Errorf("market: getPool: %w", err)
	}
	if len(out) < 32 || new(big.Int).SetBytes(out[:32]).Sign() == 0 {
		return "", fmt.Errorf("market: no pool for %s/%s at fee %d", a, b, fee)
	}
	p = "0x" + hex.EncodeToString(out[12:32])
	m.mu.Lock()
	if m.pools == nil {
		m.pools = map[string]string{}
	}
	m.pools[key] = p
	m.mu.Unlock()
	return p, nil
}

func (m *Market) decimalsOf(ctx context.Context, token string) (int, error) {
	m.mu.Lock()
	d, ok := m.decimals[token]
	m.mu.Unlock()
	if ok {
		return d, nil
	}
	out, err := m.call(ctx, token, []byte{0x31, 0x3c, 0xe5, 0x67}) // decimals()
	if err != nil {
		return 0, fmt.Errorf("market: decimals of %s: %w", token, err)
	}
	n := new(big.Int).SetBytes(out)
	if len(out) < 32 || !n.IsInt64() || n.Int64() > 36 {
		return 0, fmt.Errorf("market: decimals of %s: bad answer", token)
	}
	d = int(n.Int64())
	m.mu.Lock()
	if m.decimals == nil {
		m.decimals = map[string]int{}
	}
	m.decimals[token] = d
	m.mu.Unlock()
	return d, nil
}

// call is eth_call at the latest block.
func (m *Market) call(ctx context.Context, to string, data []byte) ([]byte, error) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "eth_call",
		"params": []any{map[string]string{"to": to, "data": "0x" + hex.EncodeToString(data)}, "latest"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.RPC, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := m.HTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Result string `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("rpc status %d: %w", resp.StatusCode, err)
	}
	if out.Error != nil {
		return nil, errors.New(out.Error.Message)
	}
	return hex.DecodeString(strings.TrimPrefix(out.Result, "0x"))
}

func address(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if err != nil || len(b) != 20 {
		return nil, fmt.Errorf("%q is not an address", s)
	}
	return b, nil
}

func word(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }

// signed reads a 32-byte two's-complement integer.
func signed(b []byte) *big.Int {
	n := new(big.Int).SetBytes(b)
	if len(b) > 0 && b[0]&0x80 != 0 {
		n.Sub(n, new(big.Int).Lsh(big.NewInt(1), uint(8*len(b))))
	}
	return n
}

// units converts a human amount to base units, rounding down.
func units(amount float64, decimals int) *big.Int {
	f := new(big.Float).SetPrec(256).SetFloat64(amount)
	f.Mul(f, new(big.Float).SetPrec(256).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil)))
	n, _ := f.Int(nil)
	return n
}

// human converts base units to a human amount.
func human(n *big.Int, decimals int) float64 {
	f := new(big.Float).SetPrec(256).SetInt(n)
	f.Quo(f, new(big.Float).SetPrec(256).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(decimals)), nil)))
	v, _ := f.Float64()
	return v
}
