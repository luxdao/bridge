package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luxfi/bridge/internal/tokens"
	"github.com/luxfi/bridge/internal/txassembler"
	luxlog "github.com/luxfi/log"
)

// hanzoAISalePriceUSD is the reference sale price ($0.01 / AI = 100 AI per $1).
const hanzoAISalePriceUSD = 0.01

// hanzoSaleReferenceRates maps uppercase source/destination asset tickers to
// reference USD rates for standalone quotes when --bchain-url is not configured.
var hanzoSaleReferenceRates = map[string]float64{
	"BTC":   95000,
	"WBTC":  95000,
	"LBTC":  95000,
	"ETH":   3200,
	"WETH":  3200,
	"LETH":  3200,
	"SOL":   190,
	"TON":   5.5,
	"USDC":  1,
	"LUSDC": 1,
	"USDT":  1,
	"LUSDT": 1,
	"DAI":   1,
	"XDAI":  1,
	"LUX":   0.02,
	"WLUX":  0.02,
	"ZOO":   0.01,
	"WZOO":  0.01,
	"AI":    hanzoAISalePriceUSD,
	"PARS":  0.01,
	"OSG":   0.01,
	"BNB":   600,
	"MATIC": 0.45,
	"POL":   0.45,
	"AVAX":  35,
	"XRP":   2.2,
	"DOT":   6.5,
	"ADA":   0.85,
	"CELO":  0.65,
	"FTM":   0.7,
}

var coinGeckoIDs = map[string]string{
	"BTC":   "bitcoin",
	"ETH":   "ethereum",
	"SOL":   "solana",
	"TON":   "the-open-network",
	"USDC":  "usd-coin",
	"USDT":  "tether",
	"DAI":   "dai",
	"BNB":   "binancecoin",
	"MATIC": "matic-network",
	"POL":   "matic-network",
	"AVAX":  "avalanche-2",
	"XRP":   "ripple",
	"DOT":   "polkadot",
	"ADA":   "cardano",
	"CELO":  "celo",
	"FTM":   "fantom",
}

const coinGeckoCacheTTL = 2 * time.Minute

var spotCache = struct {
	mu        sync.Mutex
	fetchedAt time.Time
	rates     map[string]float64
}{}

var spotHTTPClient = &http.Client{Timeout: 3 * time.Second}

func coinGeckoEnabled() bool {
	v := strings.TrimSpace(os.Getenv("BRIDGE_COINGECKO"))
	return strings.EqualFold(v, "true") || v == "1"
}

func fetchCoinGeckoSpotRates() map[string]float64 {
	if !coinGeckoEnabled() {
		return nil
	}
	spotCache.mu.Lock()
	if time.Since(spotCache.fetchedAt) < coinGeckoCacheTTL && spotCache.rates != nil {
		out := spotCache.rates
		spotCache.mu.Unlock()
		return out
	}
	spotCache.mu.Unlock()

	seen := make(map[string]struct{}, len(coinGeckoIDs))
	ids := make([]string, 0, len(coinGeckoIDs))
	for _, id := range coinGeckoIDs {
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	url := "https://api.coingecko.com/api/v3/simple/price?ids=" + strings.Join(ids, ",") + "&vs_currencies=usd"
	resp, err := spotHTTPClient.Get(url)
	if err != nil {
		spotCache.mu.Lock()
		spotCache.fetchedAt = time.Now().Add(-coinGeckoCacheTTL + 30*time.Second)
		out := spotCache.rates
		spotCache.mu.Unlock()
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		spotCache.mu.Lock()
		spotCache.fetchedAt = time.Now().Add(-coinGeckoCacheTTL + 30*time.Second)
		out := spotCache.rates
		spotCache.mu.Unlock()
		return out
	}
	var payload map[string]struct {
		USD float64 `json:"usd"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil
	}
	next := make(map[string]float64, len(coinGeckoIDs))
	for sym, id := range coinGeckoIDs {
		if entry, ok := payload[id]; ok && entry.USD > 0 {
			next[sym] = entry.USD
		}
	}
	spotCache.mu.Lock()
	spotCache.rates = next
	spotCache.fetchedAt = time.Now()
	spotCache.mu.Unlock()
	return next
}

func resolveStandaloneRateUSD(symbol string, saleAssets map[string]txassembler.SaleAsset) float64 {
	up := strings.ToUpper(strings.TrimSpace(symbol))
	canon := normalizeUnderlyingTicker(up)
	if saleAssets != nil {
		if sa, ok := saleAssets[up]; ok && sa.UsdRate > 0 {
			return sa.UsdRate
		}
		if sa, ok := saleAssets[canon]; ok && sa.UsdRate > 0 {
			return sa.UsdRate
		}
	}
	if live := fetchCoinGeckoSpotRates(); live != nil {
		if r, ok := live[up]; ok && r > 0 {
			return r
		}
		if r, ok := live[canon]; ok && r > 0 {
			return r
		}
	}
	if r, ok := hanzoSaleReferenceRates[up]; ok && r > 0 {
		return r
	}
	return hanzoSaleReferenceRates[canon]
}

var canonicalBridgeTicker = map[string]string{
	"WLUX":  "LUX",
	"WZOO":  "ZOO",
	"WETH":  "ETH",
	"LETH":  "ETH",
	"WBTC":  "BTC",
	"LBTC":  "BTC",
	"LUSDC": "USDC",
	"LUSDT": "USDT",
}

func normalizeUnderlyingTicker(symbol string) string {
	up := strings.ToUpper(strings.TrimSpace(symbol))
	if canon, ok := canonicalBridgeTicker[up]; ok {
		return canon
	}
	return up
}

func roundQuoteFloat(v float64) float64 {
	return math.Round(v*1e8) / 1e8
}

// standaloneQuote computes a quote without B-Chain for:
//  1. Same-ticker bridges (e.g. LUX->LUX, USDC->USDC, LUX->wLUX): receive = amount*0.999, fee = amount*0.001.
//  2. Cross-ticker into AI (destination_asset == "AI"): USD value / $0.01 per AI (100 AI per $1).
//  3. Cross-ticker between priced assets (e.g. LUX->ETH, ETH->LUX, LUX->ZOO): 0.1% bridge fee via USD spot/reference rates.
func standaloneQuote(srcAsset, dstAsset string, amount float64, saleAssets map[string]txassembler.SaleAsset) (serverQuote, bool) {
	if amount <= 0 || math.IsNaN(amount) || math.IsInf(amount, 0) {
		return serverQuote{}, false
	}
	srcCanon := normalizeUnderlyingTicker(srcAsset)
	dstCanon := normalizeUnderlyingTicker(dstAsset)
	if srcCanon != "" && srcCanon == dstCanon {
		fee := roundQuoteFloat(amount * 0.001)
		net := roundQuoteFloat(amount * 0.999)
		min := roundQuoteFloat(net * (1 - DefaultSlippage))
		feeUSD := 0.0
		if rate := resolveStandaloneRateUSD(srcAsset, saleAssets); rate > 0 {
			feeUSD = roundQuoteFloat(fee * rate)
		}
		return serverQuote{
			ReceiveAmount:    net,
			MinReceiveAmount: min,
			ServiceFee:       fee,
			TotalFee:         fee,
			TotalFeeInUsd:    feeUSD,
			Slippage:         DefaultSlippage,
			AvgCompletion:    DefaultAvgCompletion,
		}, true
	}

	if strings.EqualFold(strings.TrimSpace(dstAsset), "AI") {
		usdRate := resolveStandaloneRateUSD(srcAsset, saleAssets)
		if usdRate <= 0 {
			return serverQuote{}, false
		}
		usdValue := amount * usdRate
		net := roundQuoteFloat(usdValue / hanzoAISalePriceUSD)
		min := roundQuoteFloat(net * (1 - DefaultSlippage))
		return serverQuote{
			ReceiveAmount:    net,
			MinReceiveAmount: min,
			ServiceFee:       0,
			TotalFee:         0,
			Slippage:         DefaultSlippage,
			AvgCompletion:    "00:00:30",
		}, true
	}

	srcRate := resolveStandaloneRateUSD(srcAsset, saleAssets)
	dstRate := resolveStandaloneRateUSD(dstAsset, saleAssets)
	if srcRate > 0 && dstRate > 0 {
		grossUSD := amount * srcRate
		feeUSD := grossUSD * 0.001
		netUSD := grossUSD - feeUSD
		net := roundQuoteFloat(netUSD / dstRate)
		fee := roundQuoteFloat(feeUSD / dstRate)
		min := roundQuoteFloat(net * (1 - DefaultSlippage))
		return serverQuote{
			ReceiveAmount:    net,
			MinReceiveAmount: min,
			ServiceFee:       fee,
			TotalFee:         fee,
			TotalFeeInUsd:    roundQuoteFloat(feeUSD),
			Slippage:         DefaultSlippage,
			AvgCompletion:    DefaultAvgCompletion,
		}, true
	}

	return serverQuote{}, false
}

// registerConfigTokens populates tokenRegistry from cfg.Tokens (networks.yaml) so
// custom ERC-20 tokens (wLUX, wZOO, LUSDC, etc.) work automatically for both
// depositcheck and txassembler.
func registerConfigTokens(reg *tokens.Registry, cfgTokens []Token) int {
	if reg == nil {
		return 0
	}
	added := 0
	for _, t := range cfgTokens {
		if t.Network == "" || t.Asset == "" {
			continue
		}
		decimals := t.Decimals
		if decimals <= 0 {
			if existing, ok := reg.Lookup(t.Network, t.Asset); ok {
				decimals = existing.Decimals
			} else {
				decimals = 18
			}
		}
		if err := reg.Register(tokens.Info{
			Network:  t.Network,
			Asset:    t.Asset,
			Contract: t.Contract,
			Decimals: decimals,
		}); err == nil {
			added++
		}
	}
	return added
}

// parseHanzoSaleAssets parses BRIDGE_HANZO_SALE_ASSETS:
// comma-separated SYMBOL=0xAddr:Decimals (or SYMBOL=0xAddr:Decimals:UsdRate).
func parseHanzoSaleAssets(raw string) (map[string]txassembler.SaleAsset, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return map[string]txassembler.SaleAsset{}, nil
	}
	out := map[string]txassembler.SaleAsset{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 || eq == len(entry)-1 {
			return nil, fmt.Errorf("malformed sale asset %q (want SYMBOL=0xAddr:Decimals)", entry)
		}
		sym := strings.ToUpper(strings.TrimSpace(entry[:eq]))
		rhs := strings.TrimSpace(entry[eq+1:])
		parts := strings.Split(rhs, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return nil, fmt.Errorf("malformed sale asset %q (want SYMBOL=0xAddr:Decimals)", entry)
		}
		addr := strings.TrimSpace(parts[0])
		if err := validateEVMAddressHex(addr); err != nil {
			return nil, fmt.Errorf("sale asset %s invalid address %q: %w", sym, addr, err)
		}
		decimals, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || decimals < 0 || decimals > 30 {
			return nil, fmt.Errorf("sale asset %s invalid decimals %q", sym, parts[1])
		}
		usdRate := hanzoSaleReferenceRates[sym]
		if len(parts) == 3 && strings.TrimSpace(parts[2]) != "" {
			r, rerr := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
			if rerr != nil || r <= 0 {
				return nil, fmt.Errorf("sale asset %s invalid usd rate %q", sym, parts[2])
			}
			usdRate = r
		}
		out[sym] = txassembler.SaleAsset{
			Address:  addr,
			Decimals: decimals,
			UsdRate:  usdRate,
		}
	}
	return out, nil
}

func validateEVMAddressHex(addr string) error {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(addr, "0x"), "0X")
	if len(trimmed) != 40 {
		return fmt.Errorf("want 40 hex chars, got %d", len(trimmed))
	}
	if _, err := hex.DecodeString(trimmed); err != nil {
		return err
	}
	return nil
}

// configureHanzoSaleFromEnv wires BRIDGE_HANZO_SALE_CONTRACT, BRIDGE_HANZO_SALE_NETWORK
// (default "HANZO_TESTNET"), and BRIDGE_HANZO_SALE_ASSETS onto asm.Networks[saleNet].
func configureHanzoSaleFromEnv(asm *txassembler.Assembler, logger luxlog.Logger) (string, map[string]txassembler.SaleAsset, error) {
	saleContract := strings.TrimSpace(os.Getenv("BRIDGE_HANZO_SALE_CONTRACT"))
	if saleContract == "" {
		return "", nil, nil
	}
	if err := validateEVMAddressHex(saleContract); err != nil {
		return "", nil, fmt.Errorf("BRIDGE_HANZO_SALE_CONTRACT invalid: %w", err)
	}
	saleNet := strings.ToUpper(strings.TrimSpace(os.Getenv("BRIDGE_HANZO_SALE_NETWORK")))
	if saleNet == "" {
		saleNet = "HANZO_TESTNET"
	}
	assets, err := parseHanzoSaleAssets(os.Getenv("BRIDGE_HANZO_SALE_ASSETS"))
	if err != nil {
		return "", nil, fmt.Errorf("BRIDGE_HANZO_SALE_ASSETS: %w", err)
	}

	if asm != nil {
		perNet, ok := asm.Networks[saleNet]
		if !ok || perNet.ChainID == nil || perNet.ChainID.Sign() <= 0 {
			chainID := int64(36962)
			if cid, found := evmChainIDs[saleNet]; found {
				chainID = cid
			}
			perNet = txassembler.PerNetwork{
				ChainID:        big.NewInt(chainID),
				NativeDecimals: 18,
			}
		}
		perNet.SaleContract = saleContract
		perNet.SaleBridgedAssets = assets
		asm.SetNetwork(saleNet, perNet)
	}
	if logger != nil {
		logger.Info("hanzo AISale deposit-to-contract enabled",
			"network", saleNet,
			"sale_contract", saleContract,
			"bridged_assets", len(assets),
		)
	}
	return saleNet, assets, nil
}

func buildSwapIntentForEVM(sw *Swap, senderAddr string) txassembler.SwapIntent {
	srcTxRef := sw.SourceTxHash
	if srcTxRef == "" {
		srcTxRef = sw.ID
	}
	return txassembler.SwapIntent{
		DestinationNetwork: sw.DestinationNetwork,
		DestinationAsset:   sw.DestinationAsset,
		DestinationAddress: sw.DestinationAddress,
		Amount:             releaseAmount(sw),
		SenderAddress:      senderAddr,
		SourceNetwork:      sw.SourceNetwork,
		SourceAsset:        sw.SourceAsset,
		SourceAmount:       sw.Amount,
		SourceTxHash:       srcTxRef,
		AppName:            sw.AppName,
	}
}

func isSaleContractSettlement(asm *txassembler.Assembler, sw *Swap) bool {
	if asm == nil || sw == nil {
		return false
	}
	cfg, ok := asm.Networks[sw.DestinationNetwork]
	if !ok || cfg.SaleContract == "" {
		return false
	}
	return strings.EqualFold(sw.DestinationAsset, "AI") ||
		strings.EqualFold(sw.AppName, "hanzo-token-sale")
}
