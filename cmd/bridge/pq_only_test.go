// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"context"
	"errors"
	"testing"

	"lux.network/bridge"
	"lux.network/bridge/internal/mchain"
)

type stubPQProtocolSigner struct {
	classicalCalls int
	curveCalls     int
	protocolCalls  int
	lastCurve      mchain.Curve
	lastProtocol   mchain.Protocol
}

func (s *stubPQProtocolSigner) SignForWallet(_ context.Context, _, _ string) (*mchain.SignResult, error) {
	s.classicalCalls++
	return &mchain.SignResult{Signature: "classical-ecdsa", SessionID: "s-classical"}, nil
}

func (s *stubPQProtocolSigner) SignForWalletOnCurve(_ context.Context, _, _ string, curve mchain.Curve) (*mchain.SignResult, error) {
	s.curveCalls++
	s.lastCurve = curve
	return &mchain.SignResult{Signature: "classical-curve", SessionID: "s-curve"}, nil
}

func (s *stubPQProtocolSigner) SignForWalletOnProtocol(_ context.Context, _, _ string, curve mchain.Curve, proto mchain.Protocol) (*mchain.SignResult, error) {
	s.protocolCalls++
	s.lastCurve = curve
	s.lastProtocol = proto
	return &mchain.SignResult{Signature: "pq-sig", SessionID: "s-pq"}, nil
}

type stubClassicalOnlySigner struct {
	calls int
}

func (s *stubClassicalOnlySigner) SignForWallet(_ context.Context, _, _ string) (*mchain.SignResult, error) {
	s.calls++
	return &mchain.SignResult{Signature: "classical-only", SessionID: "s-only"}, nil
}

func TestSelectProfile_PQOnlyAndPQHybrid(t *testing.T) {
	pOnly, err := selectProfile("pq-only")
	if err != nil {
		t.Fatalf("selectProfile(pq-only): %v", err)
	}
	if !pOnly.IsPostQuantumEndToEnd() || pOnly.ClassicalECAllowed() {
		t.Fatalf("pq-only posture wrong: pq_e2e=%v classical=%v", pOnly.IsPostQuantumEndToEnd(), pOnly.ClassicalECAllowed())
	}

	pHybrid, err := selectProfile("pq-hybrid")
	if err != nil {
		t.Fatalf("selectProfile(pq-hybrid): %v", err)
	}
	if pHybrid.IsPostQuantumEndToEnd() || !pHybrid.ClassicalECAllowed() {
		t.Fatalf("pq-hybrid posture wrong: pq_e2e=%v classical=%v", pHybrid.IsPostQuantumEndToEnd(), pHybrid.ClassicalECAllowed())
	}
	pEdge, err := selectProfile("pq-edge")
	if err != nil {
		t.Fatalf("selectProfile(pq-edge): %v", err)
	}
	if pEdge.ProfileID != pHybrid.ProfileID || pEdge.Name != pHybrid.Name {
		t.Fatalf("pq-edge must resolve to BridgePQHybridProfile: got %+v", pEdge)
	}

	if err := applyPQProtocolOverride(pOnly, "corona"); err != nil {
		t.Fatalf("applyPQProtocolOverride(corona): %v", err)
	}
	if got := protocolForLabel(pOnly); got != "corona" {
		t.Fatalf("protocolForLabel = %q, want corona", got)
	}
	if err := applyPQProtocolOverride(pOnly, "magnetar"); err != nil {
		t.Fatalf("applyPQProtocolOverride(magnetar): %v", err)
	}
	if got := protocolForLabel(pOnly); got != "magnetar" {
		t.Fatalf("protocolForLabel = %q, want magnetar", got)
	}
	if err := applyPQProtocolOverride(pOnly, "x-wing"); err == nil {
		t.Fatal("applyPQProtocolOverride(x-wing) = nil, want refusal (x-wing excluded from strict-PQ)")
	}
}

func TestSigningDriver_PQOnly_CallsPQProtocolAndFailsClosedOnClassical(t *testing.T) {
	pOnly := bridge.BridgePQOnlyProfile
	stub := &stubPQProtocolSigner{}
	driver := &SigningDriver{
		signer:      stub,
		Profile:     &pOnly,
		ProtocolFor: profileProtocolFor(&pOnly),
	}

	// Native Lux / Hanzo / Zoo destination routes through ProtocolSigner with pulsar-m-65.
	res, err := driver.signForNetwork(context.Background(), "HANZO_MAINNET", "w-hanzo", "0xabcd", mchain.CurveSecp256k1)
	if err != nil {
		t.Fatalf("signForNetwork(HANZO_MAINNET) failed: %v", err)
	}
	if res.Signature != "pq-sig" || stub.protocolCalls != 1 || stub.lastProtocol != mchain.ProtocolPulsarM65 || stub.lastCurve != mchain.CurvePulsar {
		t.Fatalf("unexpected PQ dispatch: calls=(proto=%d curve=%d cls=%d) proto=%q curve=%q",
			stub.protocolCalls, stub.curveCalls, stub.classicalCalls, stub.lastProtocol, stub.lastCurve)
	}

	// External classical destination MUST fail closed under pq-only.
	if _, err := driver.signForNetwork(context.Background(), "ETHEREUM_MAINNET", "w-eth", "0xabcd", mchain.CurveSecp256k1); !errors.Is(err, bridge.ErrBridgeProfileForbidden) {
		t.Fatalf("signForNetwork(ETHEREUM_MAINNET) under pq-only = %v, want ErrBridgeProfileForbidden", err)
	}

	// A signer without ProtocolSigner MUST fail closed (never fall back to SignForWallet).
	classicalOnly := &stubClassicalOnlySigner{}
	driverNoProto := &SigningDriver{
		signer:      classicalOnly,
		Profile:     &pOnly,
		ProtocolFor: profileProtocolFor(&pOnly),
	}
	if _, err := driverNoProto.signForNetwork(context.Background(), "LUX_MAINNET", "w-lux", "0xabcd", mchain.CurveSecp256k1); !errors.Is(err, bridge.ErrBridgeProfileForbidden) {
		t.Fatalf("classical-only signer under pq-only = %v, want ErrBridgeProfileForbidden", err)
	}
	if classicalOnly.calls != 0 {
		t.Fatalf("classical-only signer was invoked %d times under pq-only, want 0", classicalOnly.calls)
	}
}

func TestSigningDriver_PQHybrid_SplitsNativePQAndExternalClassical(t *testing.T) {
	pHybrid := bridge.BridgePQHybridProfile
	stub := &stubPQProtocolSigner{}
	driver := &SigningDriver{
		signer:      stub,
		Profile:     &pHybrid,
		ProtocolFor: profileProtocolFor(&pHybrid),
	}

	// Native Zoo uses PQ protocol.
	if _, err := driver.signForNetwork(context.Background(), "ZOO_MAINNET", "w-zoo", "0xabcd", mchain.CurveSecp256k1); err != nil {
		t.Fatalf("pq-hybrid ZOO_MAINNET failed: %v", err)
	}
	if stub.protocolCalls != 1 || stub.lastProtocol != mchain.ProtocolPulsarM65 {
		t.Fatalf("expected PQ protocol call for ZOO_MAINNET, got protoCalls=%d proto=%q", stub.protocolCalls, stub.lastProtocol)
	}

	// External Ethereum uses classical edge curve signing.
	if _, err := driver.signForNetwork(context.Background(), "ETHEREUM_MAINNET", "w-eth", "0xabcd", mchain.CurveSecp256k1); err != nil {
		t.Fatalf("pq-hybrid ETHEREUM_MAINNET failed: %v", err)
	}
	if stub.curveCalls != 1 || stub.lastCurve != mchain.CurveSecp256k1 {
		t.Fatalf("expected classical edge curve call for ETHEREUM_MAINNET, got curveCalls=%d curve=%q", stub.curveCalls, stub.lastCurve)
	}

	// Native Lux/Hanzo/Zoo under pq-edge MUST NEVER downgrade to classical if ProtocolSigner is absent.
	classicalOnly := &stubClassicalOnlySigner{}
	driverNoProto := &SigningDriver{
		signer:      classicalOnly,
		Profile:     &pHybrid,
		ProtocolFor: profileProtocolFor(&pHybrid),
	}
	if _, err := driverNoProto.signForNetwork(context.Background(), "LUX_MAINNET", "w-lux", "0xabcd", mchain.CurveSecp256k1); !errors.Is(err, bridge.ErrBridgeProfileForbidden) {
		t.Fatalf("pq-edge native LUX_MAINNET without ProtocolSigner = %v, want ErrBridgeProfileForbidden", err)
	}
	if classicalOnly.calls != 0 {
		t.Fatalf("classical signer called %d times for native LUX_MAINNET under pq-edge, want 0", classicalOnly.calls)
	}
}
