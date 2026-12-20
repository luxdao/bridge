package txassembler

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"lux.network/bridge/internal/tokens"
)

// A destination asset the registry has no record of on a network is not paid
// as that network's native coin: 5000 "LUX" on Ethereum is not 5000 ETH.
func TestPreSign_UnknownAssetIsNotTheNativeCoin(t *testing.T) {
	const net = "ETHEREUM_MAINNET"
	a := New(&StaticProvider{GasPrice: map[string]*big.Int{net: big.NewInt(20_000_000_000)}})
	a.SetNetwork(net, txAsmNetwork(1))
	a.Tokens = tokens.DefaultRegistry()
	intent := func(asset string) SwapIntent {
		return SwapIntent{
			DestinationNetwork: net,
			DestinationAsset:   asset,
			DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
			Amount:             5000,
			SenderAddress:      "0x3535353535353535353535353535353535353535",
		}
	}

	if _, err := a.PreSign(context.Background(), intent("ETH")); err != nil {
		t.Fatalf("native coin: %v", err)
	}
	for _, asset := range []string{"LUX", "ZOO", "NOSUCHTOKEN"} {
		u, err := a.PreSign(context.Background(), intent(asset))
		if err == nil {
			t.Errorf("%q: built a transaction paying %s wei of the native coin", asset, u.Value)
			continue
		}
		if !errors.Is(err, ErrUnknownAsset) {
			t.Errorf("%q: err = %v, want ErrUnknownAsset", asset, err)
		}
	}

	// The bridge-contract release takes no token argument, so it cannot pay
	// an asset the registry cannot name either.
	cfg := txAsmNetwork(1)
	cfg.BridgeContract = "0x1111111111111111111111111111111111111111"
	a.SetNetwork(net, cfg)
	if _, err := a.PreSign(context.Background(), intent("LUX")); !errors.Is(err, ErrUnknownAsset) {
		t.Errorf("bridge-contract release of an unknown asset: err = %v, want ErrUnknownAsset", err)
	}
}
