package txassembler

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// SaleAsset configures one accepted source asset for AISale.onBridgeDeposit.
type SaleAsset struct {
	Address  string
	Decimals int
	UsdRate  float64
}

// saleDepositGasLimit is the default gas limit for AISale.onBridgeDeposit calls.
const saleDepositGasLimit uint64 = 500_000

// OnBridgeDepositSignature is the canonical Solidity signature on AISale.
const OnBridgeDepositSignature = "onBridgeDeposit(uint256,bytes32,address,uint256,address,bytes32)"

var onBridgeDepositSelector = FunctionSelector(OnBridgeDepositSignature)

// saleSourceChainIDs maps bridge source network internal names to the canonical
// uint256 srcChainId expected by AISale.onBridgeDeposit.
var saleSourceChainIDs = map[string]uint64{
	"LUX_TESTNET":      96368,
	"ZOO_TESTNET":      200201,
	"HANZO_TESTNET":    36962,
	"ETHEREUM_SEPOLIA": 11155111,
	"BASE_SEPOLIA":     84532,
	"ARBITRUM_SEPOLIA": 421614,
	"OPTIMISM_SEPOLIA": 11155420,
	"HOLESKY_TESTNET":  17000,
	"POLYGON_AMOY":     80002,
	"BSC_TESTNET":      97,
	"AVALANCHE_FUJI":   43113,
	"BITCOIN_TESTNET":  1,
	"SOLANA_DEVNET":    901,
	"TON_TESTNET":      608,
	"XRP_TESTNET":      1440002,

	"LUX_MAINNET":      96369,
	"ZOO_MAINNET":      200200,
	"HANZO_MAINNET":    36963,
	"ETHEREUM_MAINNET": 1,
	"BASE_MAINNET":     8453,
	"ARBITRUM_MAINNET": 42161,
	"OPTIMISM_MAINNET": 10,
	"POLYGON_MAINNET":  137,
	"BSC_MAINNET":      56,
	"AVAX_MAINNET":     43114,
	"BITCOIN_MAINNET":  0,
	"SOLANA_MAINNET":   900,
	"TON_MAINNET":      607,
	"XRP_MAINNET":      1440000,
}

// IsSaleDepositIntent reports whether a swap intent settles via AISale.onBridgeDeposit.
func IsSaleDepositIntent(cfg PerNetwork, in SwapIntent) bool {
	return cfg.SaleContract != "" &&
		(strings.EqualFold(in.DestinationAsset, "AI") ||
			strings.EqualFold(in.AppName, "hanzo-token-sale"))
}

// ResolveSaleSourceChainID resolves a source network internal name to its uint256 chain ID.
func (a *Assembler) ResolveSaleSourceChainID(sourceNetwork string) (*big.Int, error) {
	key := strings.ToUpper(strings.TrimSpace(sourceNetwork))
	if key == "" {
		return nil, errors.New("txassembler: SourceNetwork required for sale deposit")
	}
	if id, ok := saleSourceChainIDs[key]; ok {
		return new(big.Int).SetUint64(id), nil
	}
	if a != nil {
		if netCfg, ok := a.Networks[key]; ok && netCfg.ChainID != nil && netCfg.ChainID.Sign() >= 0 {
			return new(big.Int).Set(netCfg.ChainID), nil
		}
	}
	return nil, fmt.Errorf("txassembler: unsupported SourceNetwork %q for sale deposit", sourceNetwork)
}

// ParseSourceTxHash converts a source-chain transaction identifier into a 32-byte hash.
// If raw is a 0x-prefixed 32-byte hex string, it is decoded verbatim; otherwise
// keccak256([]byte(raw)) maps non-EVM txids deterministically to bytes32.
func ParseSourceTxHash(raw string) [32]byte {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 66 && (strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X")) {
		if decoded, err := hex.DecodeString(trimmed[2:]); err == nil && len(decoded) == 32 {
			var out [32]byte
			copy(out[:], decoded)
			return out
		}
	}
	return keccak256([]byte(trimmed))
}

// EncodeOnBridgeDeposit ABI-encodes:
//
//	onBridgeDeposit(uint256 srcChainId, bytes32 srcTxHash, address bridgedAsset, uint256 amount, address beneficiary, bytes32 referralCode)
func EncodeOnBridgeDeposit(
	srcChainID *big.Int,
	srcTxHash [32]byte,
	bridgedAsset []byte,
	amount *big.Int,
	beneficiary []byte,
	referralCode [32]byte,
) ([]byte, error) {
	if srcChainID == nil || srcChainID.Sign() < 0 {
		return nil, errors.New("txassembler: srcChainId must be non-negative")
	}
	if len(bridgedAsset) != 20 {
		return nil, fmt.Errorf("txassembler: bridgedAsset must be 20 bytes, got %d", len(bridgedAsset))
	}
	if amount == nil || amount.Sign() <= 0 {
		return nil, errors.New("txassembler: sale deposit amount must be > 0")
	}
	if len(beneficiary) != 20 {
		return nil, fmt.Errorf("txassembler: beneficiary must be 20 bytes, got %d", len(beneficiary))
	}
	chainBytes := srcChainID.Bytes()
	if len(chainBytes) > 32 {
		return nil, errors.New("txassembler: srcChainId overflows uint256")
	}
	amtBytes := amount.Bytes()
	if len(amtBytes) > 32 {
		return nil, errors.New("txassembler: amount overflows uint256")
	}

	out := make([]byte, 4+6*32)
	copy(out[0:4], onBridgeDepositSelector[:])
	copy(out[4+(32-len(chainBytes)):36], chainBytes)
	copy(out[36:68], srcTxHash[:])
	copy(out[68+12:100], bridgedAsset)
	copy(out[100+(32-len(amtBytes)):132], amtBytes)
	copy(out[132+12:164], beneficiary)
	copy(out[164:196], referralCode[:])
	return out, nil
}

func (a *Assembler) buildSaleDepositTx(cfg PerNetwork, in SwapIntent) (to []byte, data []byte, err error) {
	to, err = parseAddress(cfg.SaleContract)
	if err != nil {
		return nil, nil, fmt.Errorf("SaleContract: %w", err)
	}
	srcChainID, err := a.ResolveSaleSourceChainID(in.SourceNetwork)
	if err != nil {
		return nil, nil, err
	}
	assetTicker := strings.ToUpper(strings.TrimSpace(in.SourceAsset))
	saleAsset, ok := cfg.SaleBridgedAssets[assetTicker]
	if !ok {
		return nil, nil, fmt.Errorf("txassembler: source asset %q is not configured in SaleBridgedAssets for %s",
			in.SourceAsset, in.DestinationNetwork)
	}
	bridgedAssetAddr, err := parseAddress(saleAsset.Address)
	if err != nil {
		return nil, nil, fmt.Errorf("SaleBridgedAssets[%s] address: %w", assetTicker, err)
	}
	beneficiary, err := parseAddress(in.DestinationAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("DestinationAddress: %w", err)
	}

	srcAmt := in.SourceAmount
	if srcAmt <= 0 {
		srcAmt = in.Amount
	}
	if srcAmt <= 0 {
		return nil, nil, errors.New("txassembler: sale deposit source amount must be > 0")
	}
	scaledAmt, err := floatToWei(srcAmt, saleAsset.Decimals)
	if err != nil {
		return nil, nil, fmt.Errorf("scale source amount: %w", err)
	}

	srcTxHash := ParseSourceTxHash(in.SourceTxHash)
	var referralCode [32]byte
	data, err = EncodeOnBridgeDeposit(srcChainID, srcTxHash, bridgedAssetAddr, scaledAmt, beneficiary, referralCode)
	if err != nil {
		return nil, nil, err
	}
	return to, data, nil
}
