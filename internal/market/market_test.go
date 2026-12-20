package market

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	wlux    = "0x4888e4a2ee0f03051c72d2bd3acf755ed3498b3e"
	lusd    = "0x848cff46eb323f323b6bbe1df274e40793d7f2c2"
	lzoo    = "0x5e5290f350352768bd2bfc59c2da15dd04a7cb88"
	factory = "0x80bbc7c4c7a59c899d1b37bc14539a22d5830a84"
	quoter  = "0x15c729fdd833ba675edd466dfc63e1b737925a4c"
)

// venue is a JSON-RPC node holding a factory, a quoter and pools.
type venue struct {
	t        *testing.T
	decimals map[string]int
	// ticks is each pool's average tick over the window, keyed "low/high".
	ticks map[string]int64
	// young lists pools whose only observation is newer than the window.
	young map[string]bool
	// pays answers the quoter: base units out for base units in along path.
	pays  func(path []string, in *big.Int) *big.Int
	paths [][]string
}

func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return a + "/" + b
}

// poolAddr gives each pair a distinct address the venue can map back.
func (v *venue) poolAddr(key string) string {
	i := 1
	for k := range v.ticks {
		if k < key {
			i++
		}
	}
	return "0x" + strings.Repeat("0", 38) + hex.EncodeToString([]byte{byte(0xa0 + i)})
}

func (v *venue) poolKey(addr string) string {
	for k := range v.ticks {
		if v.poolAddr(k) == addr {
			return k
		}
	}
	return ""
}

func (v *venue) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Params []json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	var call struct{ To, Data string }
	_ = json.Unmarshal(req.Params[0], &call)
	data, _ := hex.DecodeString(strings.TrimPrefix(call.Data, "0x"))
	to := strings.ToLower(call.To)
	answer := func(b []byte) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": "0x" + hex.EncodeToString(b)})
	}
	revert := func(msg string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": 3, "message": msg}})
	}
	sel := hex.EncodeToString(data[:4])
	switch {
	case sel == "313ce567": // decimals()
		answer(word(big.NewInt(int64(v.decimals[to]))))
	case to == factory && sel == "1698ee82": // getPool
		a := "0x" + hex.EncodeToString(data[4+12:4+32])
		b := "0x" + hex.EncodeToString(data[36+12:36+32])
		key := pairKey(a, b)
		if _, ok := v.ticks[key]; !ok {
			answer(word(big.NewInt(0)))
			return
		}
		p, _ := address(v.poolAddr(key))
		answer(word(new(big.Int).SetBytes(p)))
	case sel == "883bdbfd": // observe([window, 0])
		key := v.poolKey(to)
		if v.young[key] {
			revert("execution reverted: OLD")
			return
		}
		window := new(big.Int).SetBytes(data[4+64 : 4+96]).Int64()
		start := big.NewInt(-123456789)
		end := new(big.Int).Add(start, big.NewInt(v.ticks[key]*window))
		var out []byte
		out = append(out, word(big.NewInt(64))...)
		out = append(out, word(big.NewInt(160))...)
		out = append(out, word(big.NewInt(2))...)
		out = append(out, twos(start)...)
		out = append(out, twos(end)...)
		out = append(out, word(big.NewInt(2))...)
		out = append(out, word(big.NewInt(0))...)
		out = append(out, word(big.NewInt(0))...)
		answer(out)
	case to == quoter && sel == "cdca1753": // quoteExactInput(path, amountIn)
		in := new(big.Int).SetBytes(data[4+32 : 4+64])
		n := int(new(big.Int).SetBytes(data[4+64 : 4+96]).Int64())
		raw := data[4+96 : 4+96+n]
		var path []string
		for i := 0; i+20 <= len(raw); i += 23 {
			path = append(path, "0x"+hex.EncodeToString(raw[i:i+20]))
		}
		v.paths = append(v.paths, path)
		answer(word(v.pays(path, in)))
	default:
		v.t.Errorf("unexpected call to %s: %s", to, sel)
		revert("unexpected")
	}
}

func twos(n *big.Int) []byte {
	if n.Sign() >= 0 {
		return word(n)
	}
	return word(new(big.Int).Add(n, new(big.Int).Lsh(big.NewInt(1), 256)))
}

// tickFor is the tick at which one whole low token is worth price whole high
// tokens.
func tickFor(price float64, decLow, decHigh int) int64 {
	return int64(math.Round(math.Log(price*math.Pow10(decHigh-decLow)) / math.Log(1.0001)))
}

func newVenue(t *testing.T) (*venue, *Market) {
	t.Helper()
	v := &venue{
		t:        t,
		decimals: map[string]int{wlux: 18, lusd: 18, lzoo: 18},
		ticks: map[string]int64{
			pairKey(wlux, lusd): tickFor(0.5, 18, 18), // 1 WLUX = 0.5 LUSD
			pairKey(wlux, lzoo): tickFor(20, 18, 18),  // 1 WLUX = 20 LZOO
		},
		young: map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(v.serve))
	t.Cleanup(srv.Close)
	lux, _ := ParseRoute(wlux + "/3000/" + lusd)
	zoo, _ := ParseRoute(lzoo + "/3000/" + wlux + "/3000/" + lusd)
	return v, &Market{
		RPC: srv.URL, Factory: factory, Quoter: quoter, Window: 10 * time.Minute,
		Routes: map[string]Route{"LUX": lux, "ZOO": zoo},
	}
}

// rate makes the quoter pay a fixed rate, out per in, up to a depth in whole
// units of the last token.
func rate(perIn, depth float64) func([]string, *big.Int) *big.Int {
	return func(_ []string, in *big.Int) *big.Int {
		out := human(in, 18) * perIn
		return units(math.Min(out, depth), 18)
	}
}

// near allows for the average being a whole tick, one basis point.
func near(got, want float64) bool { return math.Abs(got-want) <= 1e-4*math.Abs(want) }

func TestSell_IsTheLesserOfNowAndTheAverage(t *testing.T) {
	v, m := newVenue(t)
	ctx := context.Background()

	// The pools pay the average: the answer is that.
	v.pays = rate(0.5, 1e9)
	if got, err := m.Sell(ctx, "LUX", 1000); err != nil || !near(got, 500) {
		t.Fatalf("Sell = %v, %v; want 500", got, err)
	}
	// A trade has just pushed the price up 100 times. The average holds.
	v.pays = rate(50, 1e9)
	if got, err := m.Sell(ctx, "LUX", 1000); err != nil || !near(got, 500) {
		t.Errorf("after a pump Sell = %v, %v; want the average, 500", got, err)
	}
	// The pools hold 6 dollars. A million LUX is worth 6 dollars to them.
	v.pays = rate(0.5, 6)
	if got, err := m.Sell(ctx, "LUX", 1_000_000); err != nil || !near(got, 6) {
		t.Errorf("past the depth Sell = %v, %v; want 6", got, err)
	}
}

func TestBuy_WalksTheRouteBackwards(t *testing.T) {
	v, m := newVenue(t)
	ctx := context.Background()

	v.pays = rate(2, 1e9) // 1 LUSD buys 2 WLUX
	if got, err := m.Buy(ctx, "LUX", 100); err != nil || !near(got, 200) {
		t.Fatalf("Buy = %v, %v; want 200", got, err)
	}
	if p := v.paths[len(v.paths)-1]; len(p) != 2 || p[0] != lusd || p[1] != wlux {
		t.Errorf("quoted path %v, want LUSD to WLUX", p)
	}
	// A trade has just crashed the price: the pools would give 100 times
	// more. The average holds.
	v.pays = rate(200, 1e9)
	if got, err := m.Buy(ctx, "LUX", 100); err != nil || !near(got, 200) {
		t.Errorf("after a dump Buy = %v, %v; want the average, 200", got, err)
	}
	// Two hops: 100 dollars is 200 WLUX is 4000 LZOO.
	v.pays = rate(40, 1e9)
	if got, err := m.Buy(ctx, "ZOO", 100); err != nil || !near(got, 4000) {
		t.Errorf("Buy ZOO = %v, %v; want 4000", got, err)
	}
}

func TestSwap_SkipsThePoolsBothRoutesShare(t *testing.T) {
	v, m := newVenue(t)
	v.pays = rate(20, 1e9)
	got, err := m.Swap(context.Background(), "LUX", "ZOO", 10)
	if err != nil || !near(got, 200) {
		t.Fatalf("Swap = %v, %v; want 200", got, err)
	}
	if p := v.paths[len(v.paths)-1]; len(p) != 2 || p[0] != wlux || p[1] != lzoo {
		t.Errorf("quoted path %v, want WLUX to LZOO and no dollar pool", p)
	}
	v.pays = rate(0.05, 1e9)
	if got, err := m.Swap(context.Background(), "ZOO", "LUX", 200); err != nil || !near(got, 10) {
		t.Errorf("Swap back = %v, %v; want 10", got, err)
	}
}

func TestMean_UsesEachTokensDecimals(t *testing.T) {
	v, m := newVenue(t)
	const lbtc = "0x1e48d32a4f5e9f08db9ae4959163300faf8a6c8e" // sorts below WLUX
	v.decimals[lbtc] = 8
	v.ticks[pairKey(lbtc, wlux)] = tickFor(100_000, 8, 18) // 1 LBTC = 100,000 WLUX
	btc, _ := ParseRoute(lbtc + "/3000/" + wlux + "/3000/" + lusd)
	m.Routes["BTC"] = btc
	v.pays = func(_ []string, in *big.Int) *big.Int { return units(human(in, 8)*1e12, 18) }
	got, err := m.Sell(context.Background(), "BTC", 2)
	if err != nil || math.Abs(got-100_000) > 20 { // a tick is one basis point
		t.Errorf("Sell 2 BTC = %v, %v; want 100000 dollars", got, err)
	}
}

func TestTrade_NoAverageNoPrice(t *testing.T) {
	v, m := newVenue(t)
	v.pays = rate(0.5, 1e9)
	v.young[pairKey(wlux, lusd)] = true
	if got, err := m.Sell(context.Background(), "LUX", 1); err == nil {
		t.Errorf("Sell = %v with no average for the window, want an error", got)
	}
	if _, err := m.Sell(context.Background(), "PARS", 1); !errors.Is(err, ErrNoRoute) {
		t.Errorf("err = %v, want ErrNoRoute", err)
	}
	if m.Has("PARS") || !m.Has(" lux ") || (*Market)(nil).Has("LUX") {
		t.Error("Has is wrong")
	}
}

// An amount that does not fit the quoter's argument is refused, not sent.
func TestTrade_AmountOutOfRange(t *testing.T) {
	v, m := newVenue(t)
	v.pays = rate(0.5, 1e9)
	for _, amount := range []float64{1e80, 1e-30, 0, -1, math.Inf(1), math.NaN()} {
		if got, err := m.Sell(context.Background(), "LUX", amount); err == nil {
			t.Errorf("Sell(%v) = %v, want an error", amount, got)
		}
	}
	if len(v.paths) != 0 {
		t.Errorf("the quoter was asked %d times", len(v.paths))
	}
}

func TestTrade_NoPoolNoPrice(t *testing.T) {
	v, m := newVenue(t)
	v.pays = rate(1, 1e9)
	gone, _ := ParseRoute(wlux + "/500/" + "0x00000000000000000000000000000000000000aa")
	v.decimals["0x00000000000000000000000000000000000000aa"] = 18
	m.Routes["GONE"] = gone
	if got, err := m.Sell(context.Background(), "GONE", 1); err == nil {
		t.Errorf("Sell = %v through a pool the factory does not have, want an error", got)
	}
}

func TestParseRoute(t *testing.T) {
	r, err := ParseRoute(" " + strings.ToUpper(lzoo[:2]) + lzoo[2:] + "/3000/" + wlux + " / 500 / " + lusd)
	if err != nil || len(r.Tokens) != 3 || r.Fees[0] != 3000 || r.Fees[1] != 500 || r.Tokens[2] != lusd {
		t.Fatalf("route = %+v, %v", r, err)
	}
	// Tokens have one spelling however they are written: pool order is read
	// by comparing them, and a bare-hex address would invert the price.
	bare, err := ParseRoute(strings.ToUpper(wlux[2:]) + "/3000/" + lusd)
	if err != nil || bare.Tokens[0] != wlux || bare.Tokens[1] != lusd {
		t.Errorf("bare-hex route = %+v, %v; want %s then %s", bare, err, wlux, lusd)
	}
	for _, bad := range []string{"", wlux, wlux + "/3000", wlux + "/x/" + lusd, "0x12/3000/" + lusd, wlux + "/99999999/" + lusd} {
		if _, err := ParseRoute(bad); err == nil {
			t.Errorf("ParseRoute(%q) succeeded", bad)
		}
	}
}
