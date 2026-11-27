package txassembler

import (
	"bytes"
	"context"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

func TestPreSign_SaleDeposit_EVMAndNonEVM(t *testing.T) {
	prov := &StaticProvider{
		Nonces:   map[string]uint64{},
		GasPrice: map[string]*big.Int{"HANZO_TESTNET": big.NewInt(1_000_000_000)},
	}
	asm := New(prov)
	saleAddr := "0x1111111111111111111111111111111111111111"
	luxAssetAddr := "0x2222222222222222222222222222222222222222"
	btcAssetAddr := "0x3333333333333333333333333333333333333333"
	beneficiaryAddr := "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473"
	senderAddr := "0x4444444444444444444444444444444444444444"

	asm.SetNetwork("HANZO_TESTNET", PerNetwork{
		ChainID:        big.NewInt(36962),
		NativeDecimals: 18,
		SaleContract:   saleAddr,
		SaleBridgedAssets: map[string]SaleAsset{
			"LUX": {Address: luxAssetAddr, Decimals: 18, UsdRate: 0.02},
			"BTC": {Address: btcAssetAddr, Decimals: 8, UsdRate: 95000},
		},
	})

	// Case 1: EVM 32-byte source tx hash + LUX deposit (2000 LUX -> 4000 AI).
	evmTxHash := "0x" + strings.Repeat("ab", 32)
	u1, err := asm.PreSign(context.Background(), SwapIntent{
		SourceNetwork:      "LUX_TESTNET",
		SourceAsset:        "LUX",
		SourceAmount:       2000,
		SourceTxHash:       evmTxHash,
		DestinationNetwork: "HANZO_TESTNET",
		DestinationAsset:   "AI",
		DestinationAddress: beneficiaryAddr,
		Amount:             4000, // quoted AI receive amount; sale deposit must scale SourceAmount (2000 LUX)!
		SenderAddress:      senderAddr,
	})
	if err != nil {
		t.Fatalf("PreSign LUX->AI: %v", err)
	}
	if u1.Value.Sign() != 0 {
		t.Fatalf("Value = %s, want 0", u1.Value)
	}
	if u1.GasLimit != 500_000 {
		t.Fatalf("GasLimit = %d, want 500000", u1.GasLimit)
	}
	wantTo, _ := parseAddress(saleAddr)
	if !bytes.Equal(u1.To, wantTo) {
		t.Fatalf("To = %x, want %x", u1.To, wantTo)
	}
	if len(u1.Data) != 4+6*32 {
		t.Fatalf("Data len = %d, want %d", len(u1.Data), 4+6*32)
	}
	wantSel := FunctionSelector("onBridgeDeposit(uint256,bytes32,address,uint256,address,bytes32)")
	if !bytes.Equal(u1.Data[:4], wantSel[:]) {
		t.Fatalf("selector = %x, want %x", u1.Data[:4], wantSel[:])
	}
	// Word 0: srcChainId = 96368
	gotChainID := new(big.Int).SetBytes(u1.Data[4:36])
	if gotChainID.Cmp(big.NewInt(96368)) != 0 {
		t.Errorf("srcChainId = %s, want 96368", gotChainID)
	}
	// Word 1: srcTxHash decoded directly
	if hex.EncodeToString(u1.Data[36:68]) != strings.Repeat("ab", 32) {
		t.Errorf("srcTxHash = %x, want %s", u1.Data[36:68], strings.Repeat("ab", 32))
	}
	// Word 2: bridgedAsset = luxAssetAddr
	wantLuxAddr, _ := parseAddress(luxAssetAddr)
	if !bytes.Equal(u1.Data[68+12:100], wantLuxAddr) {
		t.Errorf("bridgedAsset = %x, want %x", u1.Data[68+12:100], wantLuxAddr)
	}
	// Word 3: amount = 2000 * 10^18
	wantAmt, _ := new(big.Int).SetString("2000000000000000000000", 10)
	gotAmt := new(big.Int).SetBytes(u1.Data[100:132])
	if gotAmt.Cmp(wantAmt) != 0 {
		t.Errorf("amount = %s, want %s", gotAmt, wantAmt)
	}
	// Word 4: beneficiary
	wantBen, _ := parseAddress(beneficiaryAddr)
	if !bytes.Equal(u1.Data[132+12:164], wantBen) {
		t.Errorf("beneficiary = %x, want %x", u1.Data[132+12:164], wantBen)
	}
	// Word 5: referralCode = [32]byte{}
	var zero32 [32]byte
	if !bytes.Equal(u1.Data[164:196], zero32[:]) {
		t.Errorf("referralCode = %x, want all zeros", u1.Data[164:196])
	}

	// Case 2: Non-EVM txid (Bitcoin testnet -> Hanzo AI via AppName="hanzo-token-sale").
	btcTxID := "btc-testnet-txid-abc123"
	u2, err := asm.PreSign(context.Background(), SwapIntent{
		SourceNetwork:      "BITCOIN_TESTNET",
		SourceAsset:        "BTC",
		SourceAmount:       0.5, // 50,000,000 sats
		SourceTxHash:       btcTxID,
		DestinationNetwork: "HANZO_TESTNET",
		DestinationAsset:   "AI",
		DestinationAddress: beneficiaryAddr,
		AppName:            "hanzo-token-sale",
		SenderAddress:      senderAddr,
	})
	if err != nil {
		t.Fatalf("PreSign BTC->AI: %v", err)
	}
	gotBtcChain := new(big.Int).SetBytes(u2.Data[4:36])
	if gotBtcChain.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("BTC testnet srcChainId = %s, want 1", gotBtcChain)
	}
	wantHash := keccak256([]byte(btcTxID))
	if !bytes.Equal(u2.Data[36:68], wantHash[:]) {
		t.Errorf("non-EVM srcTxHash = %x, want keccak256 %x", u2.Data[36:68], wantHash[:])
	}
	gotBtcAmt := new(big.Int).SetBytes(u2.Data[100:132])
	if gotBtcAmt.Cmp(big.NewInt(50_000_000)) != 0 {
		t.Errorf("BTC amount = %s, want 50000000", gotBtcAmt)
	}
}

func TestPreSign_SaleDeposit_HigherDefaultGasLimitPreserved(t *testing.T) {
	prov := &StaticProvider{
		Nonces:   map[string]uint64{},
		GasPrice: map[string]*big.Int{"HANZO_TESTNET": big.NewInt(1_000_000_000)},
	}
	asm := New(prov)
	asm.SetNetwork("HANZO_TESTNET", PerNetwork{
		ChainID:         big.NewInt(36962),
		DefaultGasLimit: 750_000,
		NativeDecimals:  18,
		SaleContract:    "0x1111111111111111111111111111111111111111",
		SaleBridgedAssets: map[string]SaleAsset{
			"ETH": {Address: "0x2222222222222222222222222222222222222222", Decimals: 18},
		},
	})
	u, err := asm.PreSign(context.Background(), SwapIntent{
		SourceNetwork:      "ETHEREUM_SEPOLIA",
		SourceAsset:        "ETH",
		SourceAmount:       1.25,
		SourceTxHash:       "swap_001",
		DestinationNetwork: "HANZO_TESTNET",
		DestinationAsset:   "AI",
		DestinationAddress: "0xa28fAE14eB42e7A5C36Ad2D774a2b7Eb293c4473",
		SenderAddress:      "0x4444444444444444444444444444444444444444",
	})
	if err != nil {
		t.Fatalf("PreSign: %v", err)
	}
	if u.GasLimit != 750_000 {
		t.Errorf("GasLimit = %d, want 750000", u.GasLimit)
	}
}
