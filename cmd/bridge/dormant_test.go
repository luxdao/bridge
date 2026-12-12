package main

import (
	"strings"
	"testing"
)

// A token declared before its contract exists must be off in both
// directions and absent from the registry. An empty contract reads as
// the native coin, so an enabled row without one would move gas.
func TestUndeployedTokensAreDormant(t *testing.T) {
	for _, file := range []string{"networks.mainnet.yaml", "networks.testnet.yaml"} {
		cfg, err := LoadConfig(file)
		if err != nil {
			t.Fatalf("load %s: %v", file, err)
		}
		native := map[string]string{}
		for _, n := range cfg.Networks {
			native[strings.ToUpper(n.InternalName)] = n.NativeCurrency
		}
		kept := map[string]bool{}
		for _, tk := range cfg.Deployable() {
			kept[strings.ToUpper(tk.Network+"|"+tk.Asset)] = true
		}
		for _, tk := range cfg.Tokens {
			coin, known := native[strings.ToUpper(tk.Network)]
			if tk.Contract != "" || !known || strings.EqualFold(tk.Asset, coin) {
				continue
			}
			if tk.IsDepositEnabled == nil || *tk.IsDepositEnabled ||
				tk.IsWithdrawalEnabled == nil || *tk.IsWithdrawalEnabled {
				t.Errorf("%s: %s on %s has no contract and is not disabled both ways", file, tk.Asset, tk.Network)
			}
			if cfg.DepositEnabled(tk.Network, tk.Asset) || cfg.WithdrawalEnabled(tk.Network, tk.Asset) {
				t.Errorf("%s: %s on %s has no contract and the gate lets it move", file, tk.Asset, tk.Network)
			}
			if kept[strings.ToUpper(tk.Network+"|"+tk.Asset)] {
				t.Errorf("%s: %s on %s has no contract and would be registered as native", file, tk.Asset, tk.Network)
			}
		}
	}
}

// The Hanzo corridor is declared on both ends: AI native and WAI, SI on
// Hanzo; the bridged AI and SI on Lux.
func TestHanzoCorridorDeclared(t *testing.T) {
	cfg, err := LoadConfig("networks.mainnet.yaml")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, want := range []struct{ network, asset string }{
		{"HANZO_MAINNET", "AI"}, {"HANZO_MAINNET", "WAI"}, {"HANZO_MAINNET", "SI"},
		{"LUX_MAINNET", "AI"}, {"LUX_MAINNET", "SI"},
	} {
		tk, ok := cfg.findToken(want.network, want.asset)
		if !ok {
			t.Errorf("%s on %s is not declared", want.asset, want.network)
			continue
		}
		if tk.Decimals != 18 {
			t.Errorf("%s on %s: decimals %d, want 18", want.asset, want.network, tk.Decimals)
		}
	}
}
