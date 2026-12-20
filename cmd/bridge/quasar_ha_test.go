package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lux.network/bridge/internal/broadcast"
	"lux.network/bridge/internal/depositcheck"
	"lux.network/bridge/internal/mchain"
	"lux.network/bridge/internal/txassembler"
	"hanzo.ai/ha"
	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
	"zap-proto.io/zip"
	"zap-proto.io/zip/middleware"
)

// =============================================================================
// Test helpers
// =============================================================================

func buildBridgeTestQuasarAuthority(t *testing.T, domain quasarha.Domain) ([]*quasarha.LocalVoter, *quasarha.Authority) {
	t.Helper()
	locals := make([]*quasarha.LocalVoter, 3)
	signers := make([]quasarha.VoterSigner, 3)
	for i := 0; i < 3; i++ {
		v, err := quasarha.GenerateVoter(fmt.Sprintf("quasar-voter-%d", i+1), fmt.Sprintf("zone-%d", i+1), 1)
		if err != nil {
			t.Fatalf("GenerateVoter(%d): %v", i+1, err)
		}
		locals[i] = v
		signers[i] = v
	}
	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  domain,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	if err != nil {
		t.Fatalf("NewAuthority(%s): %v", domain, err)
	}
	return locals, auth
}

func writeMLDSA65KeyPairPEM(t *testing.T, dir, prefix, cn string) (certPath, keyPath string, tlsCert tls.Certificate, parsed *x509.Certificate) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(MLDSA65): %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(MLDSA65): %v", err)
	}
	parsed, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate(MLDSA65): %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey(MLDSA65): %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert %s: %v", certPath, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key %s: %v", keyPath, err)
	}
	tlsCert = tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}
	return certPath, keyPath, tlsCert, parsed
}

func writeECDSAP256KeyPairPEM(t *testing.T, dir, prefix, cn string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(202),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate(P256): %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey(P256): %v", err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type countingDepositChecker struct {
	calls atomic.Int64
}

func (f *countingDepositChecker) Check(_ context.Context, _ depositcheck.CheckParams) (bool, error) {
	f.calls.Add(1)
	return true, nil
}

type countingMPCSigner struct {
	calls atomic.Int64
}

func (f *countingMPCSigner) SignForWallet(_ context.Context, walletID, _ string) (*mchain.SignResult, error) {
	n := f.calls.Add(1)
	return &mchain.SignResult{
		SessionID: fmt.Sprintf("sess-%s-%d", walletID, n),
		Signature: "0x" + strings.Repeat("11", 32) + strings.Repeat("22", 32) + "1b",
	}, nil
}

type countingBroadcaster struct {
	calls atomic.Int64
}

func (f *countingBroadcaster) Broadcast(_ context.Context, _, _ string) (*broadcast.BroadcastResult, error) {
	n := f.calls.Add(1)
	return &broadcast.BroadcastResult{
		TxHash: fmt.Sprintf("0x%064x", n),
	}, nil
}

func buildProbeApp(coord *QuasarWriterCoordinator, api *API) *zip.App {
	app := zip.New(zip.Config{AppName: "bridge-ha-test", DisableStartupMessage: true})
	app.Use(middleware.Recover(), middleware.RequestID())
	probe := func(kind string) zip.Handler {
		return func(c *zip.Ctx) error {
			st := coord.Status()
			code, label := probeStatusFor(kind, st)
			return c.JSON(code, map[string]any{
				"status": label,
				"ready":  st.Ready,
				"role":   st.Role,
				"ha":     st,
			})
		}
	}
	registerOperationalProbeRoutes(app, probe("liveness"), probe("readiness"), probe("health"))
	if api != nil {
		api.Register(app)
	}
	return app
}

// =============================================================================
// 1. Canonical plane, opt-in standalone mode, and Pure-PQ TLS configuration
// =============================================================================

func TestBridgeQuasarHA_CanonicalPlaneAndEnvConfig(t *testing.T) {
	if got := CanonicalBridgeLeaseKey(); got != "/hanzo/ha/bridge/writer" {
		t.Fatalf("CanonicalBridgeLeaseKey() = %q, want /hanzo/ha/bridge/writer", got)
	}
	if got := CanonicalBridgeDomain(); got != quasarha.DomainBridge {
		t.Fatalf("CanonicalBridgeDomain() = %q, want %q", got, quasarha.DomainBridge)
	}

	// Empty HANZO_HA_ENDPOINTS preserves standalone local dev mode.
	envEmpty := map[string]string{}
	cfg, err := LoadHAConfigFromEnv(func(k string) string { return envEmpty[k] }, ":8080")
	if err != nil {
		t.Fatalf("LoadHAConfigFromEnv(empty): %v", err)
	}
	if cfg.Enabled() {
		t.Fatalf("expected HA disabled when HANZO_HA_ENDPOINTS is unset")
	}
	if cfg.LeaseKey != "/hanzo/ha/bridge/writer" {
		t.Fatalf("default LeaseKey = %q, want /hanzo/ha/bridge/writer", cfg.LeaseKey)
	}

	standalone, err := NewQuasarWriterCoordinator(CoordinatorConfig{
		Enabled: false,
		Self:    ha.Member{ID: "dev-node", Addr: ":8080"},
	})
	if err != nil {
		t.Fatalf("NewQuasarWriterCoordinator(standalone): %v", err)
	}
	tok, ok := standalone.FencingToken()
	if !ok || tok != 1 {
		t.Fatalf("standalone FencingToken = (%d, %t), want (1, true)", tok, ok)
	}
	st := standalone.Status()
	if st.Enabled || st.Role != RoleStandalone || !st.Leader || !st.Ready {
		t.Fatalf("unexpected standalone status: %+v", st)
	}

	// Configured HANZO_HA_ENDPOINTS parses cleanly with canonical defaults.
	envHA := map[string]string{
		"HANZO_HA_ENDPOINTS":          "https://kine-0:2379, https://kine-1:2379",
		"POD_NAME":                    "lux-bridge-0",
		"POD_IP":                      "10.42.0.10",
		"HANZO_HA_LEASE_TTL":          "20s",
		"HANZO_HA_RENEW_INTERVAL":     "5s",
		"HANZO_HA_RECONCILE_INTERVAL": "2s",
		"HANZO_HA_PEERS":              "lux-bridge-0=10.42.0.10:8080,lux-bridge-1=10.42.0.11:8080",
	}
	haCfg, err := LoadHAConfigFromEnv(func(k string) string { return envHA[k] }, ":8080")
	if err != nil {
		t.Fatalf("LoadHAConfigFromEnv(HA): %v", err)
	}
	if !haCfg.Enabled() || len(haCfg.Endpoints) != 2 || haCfg.NodeID != "lux-bridge-0" || haCfg.AdvertiseAddr != "10.42.0.10:8080" {
		t.Fatalf("unexpected parsed HA config: %+v", haCfg)
	}
	if len(haCfg.Peers) != 2 {
		t.Fatalf("expected 2 peers, got %+v", haCfg.Peers)
	}

	// Invalid renew >= ttl fails closed.
	envBad := map[string]string{
		"HANZO_HA_ENDPOINTS":      "127.0.0.1:2379",
		"HANZO_HA_LEASE_TTL":      "5s",
		"HANZO_HA_RENEW_INTERVAL": "5s",
	}
	if _, err := LoadHAConfigFromEnv(func(k string) string { return envBad[k] }, ":8080"); !errors.Is(err, ErrInvalidHAConfig) {
		t.Fatalf("expected ErrInvalidHAConfig when renew >= ttl, got %v", err)
	}
}

func TestBridgeQuasarHA_PurePQTLSConfigMLKEM1024AndMLDSA65(t *testing.T) {
	dir := t.TempDir()
	srvCertPath, _, srvTLSCert, _ := writeMLDSA65KeyPairPEM(t, dir, "server-mldsa", "kine.hanzo.internal")
	cliCertPath, cliKeyPath, _, cliParsed := writeMLDSA65KeyPairPEM(t, dir, "client-mldsa", "bridge-client.hanzo.internal")
	ecdsaCertPath, ecdsaKeyPath := writeECDSAP256KeyPairPEM(t, dir, "client-ecdsa", "bridge-ecdsa.hanzo.internal")

	// 1. Valid ML-DSA-65 CA + client cert auto-pins PurePQTLSConfig (MLKEM1024 + ML-DSA).
	kineCfg, err := BuildKineConfig(HAConfig{
		Endpoints:     []string{"https://kine.hanzo.internal:2379"},
		TLSCA:         srvCertPath,
		TLSCert:       cliCertPath,
		TLSKey:        cliKeyPath,
		TLSServerName: "kine.hanzo.internal",
	})
	if err != nil {
		t.Fatalf("BuildKineConfig(ML-DSA-65): %v", err)
	}
	if !kineCfg.PurePQ || !kineCfg.RequirePQ || kineCfg.TLSConfig == nil {
		t.Fatalf("expected PurePQ=true RequirePQ=true non-nil TLSConfig, got %+v", kineCfg)
	}
	if kineCfg.TLSConfig.MinVersion != tls.VersionTLS13 ||
		len(kineCfg.TLSConfig.CurvePreferences) != 1 ||
		kineCfg.TLSConfig.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("expected TLS 1.3 + MLKEM1024 only, got min=%#x curves=%v",
			kineCfg.TLSConfig.MinVersion, kineCfg.TLSConfig.CurvePreferences)
	}

	// Perform a real Pure-PQ mTLS handshake using the generated kine.Store TLSConfig.
	st := kine.NewStore(kineCfg)
	defer st.Close()
	cliTLS := st.TLSConfig()
	clientPool := x509.NewCertPool()
	clientPool.AddCert(cliParsed)
	srvTLS := kine.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	var (
		wg     sync.WaitGroup
		srvErr error
		cliErr error
		cs     tls.ConnectionState
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		conn, aerr := ln.Accept()
		if aerr != nil {
			srvErr = aerr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		s := tls.Server(conn, srvTLS)
		srvErr = s.Handshake()
		if srvErr == nil {
			var b [1]byte
			_, _ = s.Read(b[:])
		}
	}()
	go func() {
		defer wg.Done()
		conn, derr := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if derr != nil {
			cliErr = derr
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		c := tls.Client(conn, cliTLS)
		cliErr = c.Handshake()
		if cliErr == nil {
			cs = c.ConnectionState()
		}
	}()
	wg.Wait()
	if cliErr != nil || srvErr != nil {
		t.Fatalf("Pure-PQ mTLS handshake failed: cliErr=%v srvErr=%v", cliErr, srvErr)
	}
	if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.MLKEM1024 {
		t.Fatalf("negotiated version=%#x curve=%v, want TLS 1.3 + MLKEM1024", cs.Version, cs.CurveID)
	}

	// 2. Classical ECDSA P-256 cert MUST fail closed under Pure-PQ (default when certs set).
	if _, err := BuildKineConfig(HAConfig{
		Endpoints: []string{"https://kine.hanzo.internal:2379"},
		TLSCA:     srvCertPath,
		TLSCert:   ecdsaCertPath,
		TLSKey:    ecdsaKeyPath,
	}); !errors.Is(err, kine.ErrNonPQCertificate) {
		t.Fatalf("expected kine.ErrNonPQCertificate for classical ECDSA cert, got %v", err)
	}

	// 3. PurePQ=true without TLS material MUST fail closed with kine.ErrPQConfigRequired.
	if _, err := BuildKineConfig(HAConfig{
		Endpoints: []string{"127.0.0.1:2379"},
		PurePQ:    true,
		purePQSet: true,
	}); !errors.Is(err, kine.ErrPQConfigRequired) {
		t.Fatalf("expected kine.ErrPQConfigRequired when PurePQ=true without TLS, got %v", err)
	}
}

// =============================================================================
// 2. Single-writer acquisition & monotonic fencing token (Quasar ML-DSA-65)
// =============================================================================

func TestBridgeQuasarHA_SingleWriterAcquisitionAndMonotonicity(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 17, 8, 0, 0, 0, time.UTC))

	p1 := lease.NewMemoryStore("quasar-1")
	p2 := lease.NewMemoryStore("quasar-2")
	p3 := lease.NewMemoryStore("quasar-3")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, bridgeAuth := buildBridgeTestQuasarAuthority(t, quasarha.DomainBridge)
	_, wrongAuth := buildBridgeTestQuasarAuthority(t, quasarha.DomainCloud)

	// Cross-domain authority MUST fail closed.
	if _, err := NewQuasarWriterCoordinator(CoordinatorConfig{
		Enabled:   true,
		Store:     qs,
		Self:      ha.Member{ID: "bridge-0", Addr: "10.0.0.1:8080"},
		Authority: wrongAuth,
	}); !errors.Is(err, quasarha.ErrCertInvalid) {
		t.Fatalf("expected quasarha.ErrCertInvalid for non-bridge domain, got %v", err)
	}

	var promotedEpochs []uint64
	var demotedEpochs []uint64
	coord, err := NewQuasarWriterCoordinator(CoordinatorConfig{
		Enabled:       true,
		Store:         qs,
		LeaseKey:      CanonicalBridgeLeaseKey(),
		Self:          ha.Member{ID: "bridge-0", Addr: "10.0.0.1:8080"},
		LeaseTTL:      15 * time.Second,
		RenewInterval: 4 * time.Second,
		Authority:     bridgeAuth,
		Now:           clk.Now,
		OnPromote: func(_ context.Context, epoch uint64) error {
			promotedEpochs = append(promotedEpochs, epoch)
			return nil
		},
		OnDemote: func(epoch uint64) {
			demotedEpochs = append(demotedEpochs, epoch)
		},
	})
	if err != nil {
		t.Fatalf("NewQuasarWriterCoordinator: %v", err)
	}

	// Before first reconcile: fail-closed standby with no token.
	if tok, ok := coord.FencingToken(); ok || tok != 0 {
		t.Fatalf("expected no fencing token before reconcile, got (%d, %t)", tok, ok)
	}

	// Initial acquisition -> epoch 1.
	st1, err := coord.ReconcileOnce(ctx)
	if err != nil || !st1.Leader || !st1.Ready || st1.Epoch != 1 {
		t.Fatalf("initial reconcile: st=%+v err=%v", st1, err)
	}
	tok1, ok := coord.FencingToken()
	if !ok || tok1 != 1 {
		t.Fatalf("FencingToken after bootstrap = (%d, %t), want (1, true)", tok1, ok)
	}
	if err := coord.VerifyEpoch(1); err != nil {
		t.Fatalf("VerifyEpoch(1): %v", err)
	}
	if err := coord.VerifyEpoch(0); !errors.Is(err, ErrStaleFencingEpoch) {
		t.Fatalf("VerifyEpoch(0) = %v, want ErrStaleFencingEpoch", err)
	}

	// Renewal within TTL keeps epoch 1 stable.
	clk.Advance(5 * time.Second)
	stRenew, err := coord.ReconcileOnce(ctx)
	if err != nil || !stRenew.Leader || stRenew.Epoch != 1 || stRenew.Source != "quorum-renew" {
		t.Fatalf("renew reconcile: st=%+v err=%v", stRenew, err)
	}

	// Local TTL safety guard: advancing clock past LeaseExpiresAt immediately
	// revokes FencingToken() even before ReconcileOnce runs!
	clk.Advance(20 * time.Second)
	if tok, ok := coord.FencingToken(); ok || tok != 0 {
		t.Fatalf("FencingToken must fail closed past local lease TTL, got (%d, %t)", tok, ok)
	}
	if expiredSt := coord.Status(); expiredSt.Leader || expiredSt.Ready {
		t.Fatalf("Status() must report non-ready after local TTL expiry: %+v", expiredSt)
	}

	// Reconciling after expiry re-acquires with strictly higher epoch 2.
	st2, err := coord.ReconcileOnce(ctx)
	if err != nil || !st2.Leader || !st2.Ready || st2.Epoch != 2 {
		t.Fatalf("re-acquire reconcile: st=%+v err=%v", st2, err)
	}
	if err := coord.VerifyEpoch(1); !errors.Is(err, ErrStaleFencingEpoch) {
		t.Fatalf("stale epoch 1 must be rejected after rollover to epoch 2, got %v", err)
	}
	if err := coord.VerifyEpoch(2); err != nil {
		t.Fatalf("VerifyEpoch(2): %v", err)
	}
	if len(promotedEpochs) != 2 || promotedEpochs[0] != 1 || promotedEpochs[1] != 2 {
		t.Fatalf("promotedEpochs = %v, want [1 2]", promotedEpochs)
	}
	if len(demotedEpochs) != 1 || demotedEpochs[0] != 1 {
		t.Fatalf("demotedEpochs = %v, want [1]", demotedEpochs)
	}
}

// =============================================================================
// 3 & 4. Two-instance contention + leader lease loss -> demotion -> takeover
// =============================================================================

func TestBridgeQuasarHA_TwoInstanceContentionAndFailover(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC))

	p1 := lease.NewMemoryStore("quasar-1")
	p2 := lease.NewMemoryStore("quasar-2")
	p3 := lease.NewMemoryStore("quasar-3")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}
	_, bridgeAuth := buildBridgeTestQuasarAuthority(t, quasarha.DomainBridge)

	// Both replicas point at the SAME zapdb directory to prove that standby
	// never holds the exclusive directory lock while leader is active, and that
	// clean leader demotion releases zapdb so the promoted standby takes over
	// with zero corruption and full swap persistence!
	sharedDataDir := t.TempDir()

	type replicaRig struct {
		id         string
		coord      *QuasarWriterCoordinator
		store      *FencedSwapStore
		depCheck   *countingDepositChecker
		signerMock *countingMPCSigner
		bcastMock  *countingBroadcaster
		watcher    *DepositWatcher
		signer     *SigningDriver
		bcast      *BroadcastDriver
		refund     *RefundDriver
		api        *API
		app        *zip.App
		admin      *zip.App
	}

	peers := []ha.Member{
		{ID: "bridge-0", Addr: "10.42.0.10:8080"},
		{ID: "bridge-1", Addr: "10.42.0.11:8080"},
	}

	makeReplica := func(self ha.Member) *replicaRig {
		r := &replicaRig{
			id:         self.ID,
			depCheck:   &countingDepositChecker{},
			signerMock: &countingMPCSigner{},
			bcastMock:  &countingBroadcaster{},
		}
		r.store = NewFencedSwapStore(nil, nil, CanonicalBridgeLeaseKey(), self.ID)
		r.watcher = NewDepositWatcher(r.store, r.depCheck, 50*time.Millisecond, nil)
		r.signer = NewSigningDriver(r.store, r.signerMock, 50*time.Millisecond, nil)
		r.bcast = NewBroadcastDriver(r.store, r.bcastMock, 50*time.Millisecond, nil)
		r.refund = NewRefundDriver(r.store, r.signerMock, r.bcastMock, txassembler.New(nil), 50*time.Millisecond, time.Second, nil, nil)

		coord, err := NewQuasarWriterCoordinator(CoordinatorConfig{
			Enabled:       true,
			Store:         qs,
			LeaseKey:      CanonicalBridgeLeaseKey(),
			Self:          self,
			Peers:         peers,
			LeaseTTL:      15 * time.Second,
			RenewInterval: 4 * time.Second,
			Authority:     bridgeAuth,
			Now:           clk.Now,
			OnPromote: func(_ context.Context, _ uint64) error {
				return r.store.OpenZapStore(sharedDataDir)
			},
			OnDemote: func(_ uint64) {
				_ = r.store.CloseZapStore()
			},
		})
		if err != nil {
			t.Fatalf("NewQuasarWriterCoordinator(%s): %v", self.ID, err)
		}
		r.coord = coord
		r.store.SetFence(coord)
		r.watcher.SetFence(coord)
		r.signer.SetFence(coord)
		r.bcast.SetFence(coord)
		r.refund.SetFence(coord)

		coord.RegisterWorker("deposit_watcher", r.watcher.Run)
		coord.RegisterWorker("signing_driver", r.signer.Run)
		coord.RegisterWorker("broadcast_driver", r.bcast.Run)
		coord.RegisterWorker("refund_driver", r.refund.Run)

		r.api = NewAPI(Config{}, "", nil, nil, nil, r.store)
		r.api.SetQuasarHA(coord, coord)
		r.app = buildProbeApp(coord, r.api)
		r.admin = zip.New(zip.Config{AppName: self.ID + "-admin", DisableStartupMessage: true})
		r.api.RegisterAdmin(r.admin)
		return r
	}

	r0 := makeReplica(peers[0])
	r1 := makeReplica(peers[1])
	t.Cleanup(func() {
		r0.coord.reconcileMu.Lock()
		r0.coord.stopWorkersAndDemoteLocked(RoleDemoted, "cleanup", "")
		r0.coord.reconcileMu.Unlock()
		r1.coord.reconcileMu.Lock()
		r1.coord.stopWorkersAndDemoteLocked(RoleDemoted, "cleanup", "")
		r1.coord.reconcileMu.Unlock()
	})

	// Both replicas reconcile concurrently — strictly ONE wins epoch 1!
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = r0.coord.ReconcileOnce(ctx)
	}()
	go func() {
		defer wg.Done()
		_, _ = r1.coord.ReconcileOnce(ctx)
	}()
	wg.Wait()
	// Second reconcile ensures the loser observes the authoritative lease.
	_, _ = r0.coord.ReconcileOnce(ctx)
	_, _ = r1.coord.ReconcileOnce(ctx)

	var leader, standby *replicaRig
	switch {
	case r0.coord.Status().Leader && !r1.coord.Status().Leader:
		leader, standby = r0, r1
	case r1.coord.Status().Leader && !r0.coord.Status().Leader:
		leader, standby = r1, r0
	default:
		t.Fatalf("expected exactly one leader, got r0=%+v r1=%+v", r0.coord.Status(), r1.coord.Status())
	}

	epoch1, ok := leader.coord.FencingToken()
	if !ok || epoch1 != 1 {
		t.Fatalf("leader fencing token = (%d, %t), want (1, true)", epoch1, ok)
	}
	if tok, ok := standby.coord.FencingToken(); ok || tok != 0 {
		t.Fatalf("standby must not hold fencing token, got (%d, %t)", tok, ok)
	}
	if !leader.store.IsOpen() {
		t.Fatalf("leader zapdb store must be open")
	}
	if standby.store.IsOpen() {
		t.Fatalf("standby zapdb store must stay closed while in warm-standby")
	}

	// Verify HTTP readiness/health probes accurately reflect leader vs warm-standby.
	assertProbe := func(app *zip.App, path string, wantCode int, wantStatus string) {
		t.Helper()
		code, body := fireRequest(t, app, http.MethodGet, path, nil)
		if code != wantCode {
			t.Fatalf("GET %s status=%d, want %d (body=%s)", path, code, wantCode, body)
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("GET %s invalid JSON: %v", path, err)
		}
		if payload["status"] != wantStatus {
			t.Fatalf("GET %s payload.status=%v, want %q (body=%s)", path, payload["status"], wantStatus, body)
		}
	}
	assertProbe(leader.app, "/healthz", http.StatusOK, "ok")
	assertProbe(leader.app, "/readyz", http.StatusOK, "ok")
	assertProbe(leader.app, "/health", http.StatusOK, "ok")

	assertProbe(standby.app, "/healthz", http.StatusOK, "standby")
	assertProbe(standby.app, "/readyz", http.StatusServiceUnavailable, "standby")
	assertProbe(standby.app, "/health", http.StatusOK, "standby")

	// Standby POST /v1/bridge/swaps fails closed with 503 not_leader.
	swapReqBody := []byte(`{"amount":1.5,"source_network":"ETHEREUM_MAINNET","source_asset":"ETH","destination_network":"LUX_MAINNET","destination_asset":"LUX","destination_address":"0x1111111111111111111111111111111111111111"}`)
	if code, body := fireRequest(t, standby.app, http.MethodPost, "/v1/bridge/swaps", swapReqBody); code != http.StatusServiceUnavailable || !strings.Contains(string(body), "not_leader") {
		t.Fatalf("standby POST /v1/bridge/swaps = %d %s, want 503 not_leader", code, body)
	}

	// Direct ticks on all 4 standby writer loops must stay fenced (zero work!).
	standby.watcher.Tick(ctx)
	standby.signer.Tick(ctx)
	standby.bcast.Tick(ctx)
	standby.refund.Tick(ctx)
	if standby.depCheck.calls.Load() != 0 || standby.signerMock.calls.Load() != 0 || standby.bcastMock.calls.Load() != 0 {
		t.Fatalf("standby executed writer side-effects: dep=%d sign=%d bcast=%d",
			standby.depCheck.calls.Load(), standby.signerMock.calls.Load(), standby.bcastMock.calls.Load())
	}
	if standby.watcher.Stats().FencedSkips == 0 ||
		standby.signer.Stats().FencedSkips == 0 ||
		standby.bcast.Stats().FencedSkips == 0 ||
		standby.refund.Stats().FencedSkips == 0 {
		t.Fatalf("expected FencedSkips > 0 on all 4 standby loops")
	}

	// Leader creates a swap and drives it through deposit -> signing -> broadcast.
	swapEpoch1 := &Swap{
		ID:                 "swap_ha_epoch1",
		Status:             SwapStatusUserDepositPending,
		Amount:             1.5,
		ReceiveAmount:             1.5,
		SourceNetwork:      "ETHEREUM_MAINNET",
		SourceAsset:        "ETH",
		DestinationNetwork: "LUX_MAINNET",
		DestinationAsset:   "LUX",
		DestinationAddress: "0x1111111111111111111111111111111111111111",
		DepositAddress:     "w_dep_1###0x2222222222222222222222222222222222222222",
	}
	if err := leader.store.Create(WithFencingEpoch(ctx, epoch1), swapEpoch1); err != nil {
		t.Fatalf("leader store.Create: %v", err)
	}
	// Wait briefly for leader's deposit + signing loops to advance swap_ha_epoch1.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sw, gerr := leader.store.Get(ctx, swapEpoch1.ID)
		if gerr == nil && sw.Status == SwapStatusBroadcasting {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	swAfterSign, err := leader.store.Get(ctx, swapEpoch1.ID)
	if err != nil || swAfterSign.Status != SwapStatusBroadcasting {
		t.Fatalf("expected leader to advance swap to broadcasting, got sw=%+v err=%v", swAfterSign, err)
	}
	if leader.signerMock.calls.Load() != 1 {
		t.Fatalf("expected exactly 1 MPC sign call (zero double-signing), got %d", leader.signerMock.calls.Load())
	}
	if standby.signerMock.calls.Load() != 0 {
		t.Fatalf("standby must have 0 MPC sign calls, got %d", standby.signerMock.calls.Load())
	}

	// Now simulate leader losing quorum -> graceful demotion + zapdb close!
	p1.SetAvailable(false)
	p2.SetAvailable(false)
	if _, err := leader.coord.ReconcileOnce(ctx); !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected ErrQuorumLost on leader partition, got %v", err)
	}
	if leader.coord.Status().Leader || leader.coord.Status().Ready {
		t.Fatalf("leader must demote immediately on quorum loss: %+v", leader.coord.Status())
	}
	if leader.store.IsOpen() {
		t.Fatalf("demoted leader must close zapdb cleanly on demotion")
	}
	if leader.watcher.Running() || leader.signer.Running() || leader.bcast.Running() || leader.refund.Running() {
		t.Fatalf("demoted leader must stop and drain all 4 active loops")
	}
	// Stale epoch-1 write on demoted leader MUST fail closed.
	if err := leader.store.Create(WithFencingEpoch(ctx, epoch1), &Swap{ID: "swap_stale_rejected"}); !errors.Is(err, ErrNotWriterLeader) {
		t.Fatalf("demoted leader store.Create = %v, want ErrNotWriterLeader", err)
	}
	assertProbe(leader.app, "/readyz", http.StatusServiceUnavailable, "degraded")

	// Quorum heals and lease TTL expires -> standby takes over with strictly higher epoch 2!
	p1.SetAvailable(true)
	p2.SetAvailable(true)
	clk.Advance(20 * time.Second)

	st2, err := standby.coord.ReconcileOnce(ctx)
	if err != nil || !st2.Leader || !st2.Ready || st2.Epoch <= epoch1 {
		t.Fatalf("standby takeover failed: st=%+v err=%v (prev epoch=%d)", st2, err, epoch1)
	}
	epoch2, ok := standby.coord.FencingToken()
	if !ok || epoch2 != 2 {
		t.Fatalf("new leader fencing token = (%d, %t), want (2, true)", epoch2, ok)
	}
	if !standby.store.IsOpen() {
		t.Fatalf("promoted standby must open shared zapdb cleanly")
	}
	assertProbe(standby.app, "/readyz", http.StatusOK, "ok")
	assertProbe(standby.app, "/health", http.StatusOK, "ok")

	// Verify new leader sees swap persisted by old leader (zero zapdb corruption!)
	// and completes it via broadcast under epoch 2.
	loaded, err := standby.store.Get(ctx, swapEpoch1.ID)
	if err != nil || loaded.ID != swapEpoch1.ID {
		t.Fatalf("new leader failed to read persisted swap from zapdb: sw=%+v err=%v", loaded, err)
	}
	// Inject a raw tx under epoch 2 so the new leader's BroadcastDriver completes it.
	if _, err := standby.store.Patch(WithFencingEpoch(ctx, epoch2), swapEpoch1.ID, func(s *Swap) {
		s.DestRawTx = "0xf86c808504a817c800825208941111111111111111111111111111111111111111880de0b6b3a76400008025a0" + strings.Repeat("aa", 32) + "a0" + strings.Repeat("bb", 32)
	}); err != nil {
		t.Fatalf("new leader store.Patch(epoch 2): %v", err)
	}
	// Stale epoch-1 context write against new leader MUST fail closed!
	if _, err := standby.store.Patch(WithFencingEpoch(ctx, epoch1), swapEpoch1.ID, func(s *Swap) {
		s.LastError = "stale-writer-must-not-land"
	}); !errors.Is(err, ErrStaleFencingEpoch) {
		t.Fatalf("stale epoch-1 write on epoch-2 leader = %v, want ErrStaleFencingEpoch", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sw, gerr := standby.store.Get(ctx, swapEpoch1.ID)
		if gerr == nil && sw.Status == SwapStatusCompleted {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	completed, err := standby.store.Get(ctx, swapEpoch1.ID)
	if err != nil || completed.Status != SwapStatusCompleted || completed.DestTxHash == "" {
		t.Fatalf("expected new leader to complete broadcast under epoch 2, got sw=%+v err=%v", completed, err)
	}
	if standby.bcast.Stats().LastEpoch != epoch2 {
		t.Fatalf("broadcast driver LastEpoch = %d, want %d", standby.bcast.Stats().LastEpoch, epoch2)
	}

	// Old leader reconciles again -> observes epoch 2 held by standby, stays fenced!
	stOld, err := leader.coord.ReconcileOnce(ctx)
	if err != nil || stOld.Leader || stOld.Ready || stOld.Role != RoleStandby || stOld.HighWaterEpoch < epoch2 {
		t.Fatalf("old leader must stay fenced in standby at high_water>=2: st=%+v err=%v", stOld, err)
	}
	assertProbe(leader.app, "/readyz", http.StatusServiceUnavailable, "standby")
	assertProbe(leader.app, "/health", http.StatusOK, "standby")

	// Verify /metrics exposes Quasar HA gauges on admin listener.
	_, metricsBody := fireRequest(t, standby.admin, http.MethodGet, "/metrics", nil)
	metricsStr := string(metricsBody)
	for _, want := range []string{
		"bridge_ha_enabled 1",
		`bridge_ha_is_leader{role="leader",lease_key="/hanzo/ha/bridge/writer"} 1`,
		`bridge_ha_fencing_epoch{lease_key="/hanzo/ha/bridge/writer"} 2`,
		"bridge_ha_quorum_degraded 0",
	} {
		if !strings.Contains(metricsStr, want) {
			t.Errorf("missing metric %q in /metrics:\n%s", want, metricsStr)
		}
	}
}

// =============================================================================
// 5. Fail-closed behavior when Quasar endpoints are configured but unreachable
// =============================================================================

func TestBridgeQuasarHA_FailClosedWhenEndpointsUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Allocate and immediately close a local port so dialing fails fast (connection refused).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	kineStore := kine.NewStore(kine.Config{
		Endpoints:   []string{"http://" + closedAddr},
		DialTimeout: 200 * time.Millisecond,
		RPCTimeout:  250 * time.Millisecond,
	})
	defer kineStore.Close()

	fencedStore := NewFencedSwapStore(NewInMemoryStore(), nil, CanonicalBridgeLeaseKey(), "bridge-isolated")
	coord, err := NewQuasarWriterCoordinator(CoordinatorConfig{
		Enabled:           true,
		Store:             kineStore,
		LeaseKey:          CanonicalBridgeLeaseKey(),
		Self:              ha.Member{ID: "bridge-isolated", Addr: "10.0.0.9:8080"},
		LeaseTTL:          15 * time.Second,
		RenewInterval:     4 * time.Second,
		ReconcileInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewQuasarWriterCoordinator: %v", err)
	}
	fencedStore.SetFence(coord)

	depCheck := &countingDepositChecker{}
	signerMock := &countingMPCSigner{}
	bcastMock := &countingBroadcaster{}
	watcher := NewDepositWatcher(fencedStore, depCheck, 50*time.Millisecond, nil)
	signer := NewSigningDriver(fencedStore, signerMock, 50*time.Millisecond, nil)
	bcast := NewBroadcastDriver(fencedStore, bcastMock, 50*time.Millisecond, nil)
	refund := NewRefundDriver(fencedStore, signerMock, bcastMock, txassembler.New(nil), 50*time.Millisecond, time.Second, nil, nil)
	watcher.SetFence(coord)
	signer.SetFence(coord)
	bcast.SetFence(coord)
	refund.SetFence(coord)

	coord.RegisterWorker("deposit_watcher", watcher.Run)
	coord.RegisterWorker("signing_driver", signer.Run)
	coord.RegisterWorker("broadcast_driver", bcast.Run)
	coord.RegisterWorker("refund_driver", refund.Run)

	// Reconcile against unreachable Quasar endpoint MUST fail closed with ErrQuorumLost.
	st, err := coord.ReconcileOnce(ctx)
	if !errors.Is(err, lease.ErrQuorumLost) {
		t.Fatalf("expected lease.ErrQuorumLost for unreachable endpoint, got %v", err)
	}
	if st.Leader || st.Ready || !st.QuorumDegraded || st.Role != RoleQuorumLost {
		t.Fatalf("expected fail-closed quorum_lost status, got %+v", st)
	}
	if tok, ok := coord.FencingToken(); ok || tok != 0 {
		t.Fatalf("expected no fencing token when unreachable, got (%d, %t)", tok, ok)
	}
	if watcher.Running() || signer.Running() || bcast.Running() || refund.Running() {
		t.Fatalf("no active writer loop may start when Quasar endpoints are unreachable")
	}

	// Store mutations MUST fail closed.
	if err := fencedStore.Create(ctx, &Swap{ID: "swap_unreach"}); !errors.Is(err, ErrNotWriterLeader) {
		t.Fatalf("fencedStore.Create when unreachable = %v, want ErrNotWriterLeader", err)
	}
	if err := fencedStore.PutEntry(ctx, FamilyEVM, 0, ReleasePoolEntry{WalletID: "w0"}); !errors.Is(err, ErrNotWriterLeader) {
		t.Fatalf("fencedStore.PutEntry when unreachable = %v, want ErrNotWriterLeader", err)
	}

	// HTTP probes + swap create + /metrics reflect fail-closed quorum loss.
	api := NewAPI(Config{}, "", nil, nil, nil, fencedStore)
	api.SetQuasarHA(coord, coord)
	app := buildProbeApp(coord, api)

	if code, _ := fireRequest(t, app, http.MethodGet, "/healthz", nil); code != http.StatusOK {
		t.Fatalf("GET /healthz when unreachable = %d, want 200 (process alive)", code)
	}
	if code, _ := fireRequest(t, app, http.MethodGet, "/readyz", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("GET /readyz when unreachable = %d, want 503", code)
	}
	if code, _ := fireRequest(t, app, http.MethodGet, "/health", nil); code != http.StatusServiceUnavailable {
		t.Fatalf("GET /health when unreachable = %d, want 503", code)
	}
	swapBody := []byte(`{"amount":1.0,"source_network":"ETHEREUM_MAINNET","source_asset":"ETH","destination_network":"LUX_MAINNET","destination_asset":"LUX","destination_address":"0x1111111111111111111111111111111111111111"}`)
	if code, body := fireRequest(t, app, http.MethodPost, "/v1/bridge/swaps", swapBody); code != http.StatusServiceUnavailable || !strings.Contains(string(body), `"quorum_degraded":true`) {
		t.Fatalf("POST /v1/bridge/swaps when unreachable = %d %s, want 503 with quorum_degraded=true", code, body)
	}

	admin := zip.New(zip.Config{AppName: "bridge-unreach-admin", DisableStartupMessage: true})
	api.RegisterAdmin(admin)
	_, mBody := fireRequest(t, admin, http.MethodGet, "/metrics", nil)
	if !strings.Contains(string(mBody), "bridge_ha_quorum_degraded 1") {
		t.Fatalf("expected bridge_ha_quorum_degraded 1 in /metrics:\n%s", mBody)
	}
}

// =============================================================================
// 6. Race-detector stress test across concurrent Run/demote/status/store calls
// =============================================================================

func TestBridgeQuasarHA_ConcurrentLifecycleRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p1 := lease.NewMemoryStore("q1")
	p2 := lease.NewMemoryStore("q2")
	p3 := lease.NewMemoryStore("q3")
	qs, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	if err != nil {
		t.Fatalf("NewQuorumStore: %v", err)
	}

	store := NewFencedSwapStore(NewInMemoryStore(), nil, CanonicalBridgeLeaseKey(), "bridge-race")
	coord, err := NewQuasarWriterCoordinator(CoordinatorConfig{
		Enabled:           true,
		Store:             qs,
		LeaseKey:          CanonicalBridgeLeaseKey(),
		Self:              ha.Member{ID: "bridge-race", Addr: "127.0.0.1:8080"},
		LeaseTTL:          2 * time.Second,
		RenewInterval:     200 * time.Millisecond,
		ReconcileInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewQuasarWriterCoordinator: %v", err)
	}
	store.SetFence(coord)

	watcher := NewDepositWatcher(store, &countingDepositChecker{}, 20*time.Millisecond, nil)
	watcher.SetFence(coord)
	coord.RegisterWorker("deposit_watcher", watcher.Run)

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = coord.Run(ctx)
	}()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_ = coord.Status()
			_, _ = coord.FencingToken()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			tok, ok := coord.FencingToken()
			if ok {
				_ = store.Create(WithFencingEpoch(ctx, tok), &Swap{ID: fmt.Sprintf("race_%d", i)})
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		// Flap quorum twice during concurrent traffic to exercise promote/demote cycles.
		time.Sleep(60 * time.Millisecond)
		p1.SetAvailable(false)
		p2.SetAvailable(false)
		time.Sleep(80 * time.Millisecond)
		p1.SetAvailable(true)
		p2.SetAvailable(true)
	}()

	wg.Wait()
	cancel()
	<-runDone

	if coord.Status().Leader || watcher.Running() {
		t.Fatalf("expected clean shutdown demotion: st=%+v watcherRunning=%t", coord.Status(), watcher.Running())
	}
}
