package depositcheck

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lux.network/bridge/internal/tokens"
)

// An asset the registry has no record of on a network is not that network's
// native coin: 5 ZOO at the deposit address does not confirm a swap that names
// 1 BTC on Zoo as its source.
func TestCheck_EVM_UnknownAssetIsNotTheNativeCoin(t *testing.T) {
	// The node reports 5 native coins (5e18) at any address.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x4563918244f40000"}`))
	}))
	t.Cleanup(srv.Close)
	c := &Client{
		Timeout:         time.Second,
		RPCURLOverrides: map[string]string{"ZOO_MAINNET": srv.URL},
		Tokens:          tokens.DefaultRegistry(),
	}
	check := func(asset string) (bool, error) {
		return c.Check(context.Background(), CheckParams{
			NetworkInternalName: "ZOO_MAINNET",
			Address:             "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
			Asset:               asset,
			RequiredAmount:      1,
		})
	}

	if ok, err := check("ZOO"); err != nil || !ok {
		t.Fatalf("native coin: confirmed=%v err=%v, want confirmed", ok, err)
	}
	for _, asset := range []string{"BTC", "USDC", "NOSUCHTOKEN", ""} {
		ok, err := check(asset)
		if ok {
			t.Errorf("%q: a native balance confirmed a deposit of an asset the registry does not have on this network", asset)
		}
		if !errors.Is(err, ErrUnknownAsset) {
			t.Errorf("%q: err = %v, want ErrUnknownAsset", asset, err)
		}
	}
}
