package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	luxlog "github.com/luxfi/log"
	"hanzo.ai/ha"
	"hanzo.ai/ha/adapters"
	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ha/quasarha"
	"zap-proto.io/zip"
)

const (
	defaultBridgeHALeaseKey          = "/hanzo/ha/bridge/writer"
	defaultBridgeHALeaseTTL          = 15 * time.Second
	defaultBridgeHARenewInterval     = 4 * time.Second
	defaultBridgeHAReconcileInterval = 2 * time.Second
	defaultBridgeHADialTimeout       = 2 * time.Second
	defaultBridgeHARPCTimeout        = 2 * time.Second
)

var (
	// ErrNotWriterLeader is returned fail-closed when a write, signing,
	// broadcast, or refund operation is attempted while this replica does not
	// hold an active, unexpired Quasar single-writer lease.
	ErrNotWriterLeader = errors.New("quasar_ha: bridge replica does not hold active single-writer lease (fail-closed)")

	// ErrStaleFencingEpoch is returned fail-closed when an operation carries a
	// stale or regressive Quasar fencing token.
	ErrStaleFencingEpoch = errors.New("quasar_ha: stale or regressive fencing epoch (fail-closed)")

	// ErrInvalidHAConfig is returned when Quasar HA environment variables or
	// flags are malformed or incomplete.
	ErrInvalidHAConfig = errors.New("quasar_ha: invalid Quasar HA configuration")
)

// HARole represents the current single-writer coordination state of this
// bridge process.
type HARole string

const (
	RoleStandalone HARole = "standalone"
	RoleLeader     HARole = "leader"
	RoleStandby    HARole = "standby"
	RoleDemoted    HARole = "demoted"
	RoleQuorumLost HARole = "quorum_lost"
)

// CanonicalBridgeLeaseKey returns the canonical Quasar HA lease key for the
// unified bridge plane ("/hanzo/ha/bridge/writer").
func CanonicalBridgeLeaseKey() string {
	if spec, ok := adapters.NetworkPlaneByName("bridge"); ok && spec.LeaseKey != "" {
		return spec.LeaseKey
	}
	return defaultBridgeHALeaseKey
}

// CanonicalBridgeDomain returns the isolated Quasar domain for the bridge plane.
func CanonicalBridgeDomain() quasarha.Domain {
	if spec, ok := adapters.NetworkPlaneByName("bridge"); ok && spec.Domain != "" {
		return spec.Domain
	}
	return quasarha.DomainBridge
}

type fencingEpochCtxKey struct{}

// WithFencingEpoch attaches a monotonic Quasar fencing epoch to ctx so
// downstream SwapStore writes and drivers can verify the token has not been
// superseded by a later leader.
func WithFencingEpoch(ctx context.Context, epoch uint64) context.Context {
	return context.WithValue(ctx, fencingEpochCtxKey{}, epoch)
}

// FencingEpochFromContext extracts the monotonic fencing epoch stamped on ctx.
func FencingEpochFromContext(ctx context.Context) (uint64, bool) {
	if ctx == nil {
		return 0, false
	}
	v, ok := ctx.Value(fencingEpochCtxKey{}).(uint64)
	return v, ok && v > 0
}

// WriterFence provides monotonic Quasar fencing tokens to active writer loops
// (deposit, signing, broadcast, refund) and storage wrappers.
type WriterFence interface {
	// FencingToken returns (epoch, true) iff this replica currently holds an
	// active, unexpired single-writer lease; otherwise returns (0, false).
	FencingToken() (uint64, bool)
	// VerifyEpoch returns nil iff epoch is positive and matches the currently
	// held active single-writer lease; otherwise fails closed.
	VerifyEpoch(epoch uint64) error
}

// HAStatusProvider reports the current Quasar HA leadership and health state.
type HAStatusProvider interface {
	Status() HAStatus
}

// HAStatus is the JSON-serializable snapshot surfaced on /healthz, /readyz,
// /health, and /metrics.
type HAStatus struct {
	Enabled         bool      `json:"enabled"`
	Role            HARole    `json:"role"`
	Leader          bool      `json:"leader"`
	Ready           bool      `json:"ready"`
	WriteAuthorized bool      `json:"write_authorized"`
	Epoch           uint64    `json:"epoch"`
	HighWaterEpoch  uint64    `json:"high_water_epoch"`
	LeaseKey        string    `json:"lease_key"`
	NodeID          string    `json:"node_id"`
	AdvertiseAddr   string    `json:"advertise_addr,omitempty"`
	LeaderID        string    `json:"leader_id,omitempty"`
	LeaderAddr      string    `json:"leader_addr,omitempty"`
	LeaseExpiresAt  time.Time `json:"lease_expires_at,omitempty"`
	QuorumDegraded  bool      `json:"quorum_degraded"`
	Source          string    `json:"source,omitempty"`
	LastError       string    `json:"last_error,omitempty"`
	Transitions     uint64    `json:"transitions"`
}

// HAConfig configures opt-in Quasar HA single-writer fencing.
// When Endpoints is empty, the bridge operates in standalone mode (preserving
// single-replica local dev behavior). When Endpoints is non-empty, the bridge
// fails closed until it holds the Quasar single-writer lease on LeaseKey.
type HAConfig struct {
	Endpoints         []string
	LeaseKey          string
	NodeID            string
	AdvertiseAddr     string
	Peers             []ha.Member
	LeaseTTL          time.Duration
	RenewInterval     time.Duration
	ReconcileInterval time.Duration
	DialTimeout       time.Duration
	RPCTimeout        time.Duration

	TLSCA         string
	TLSCert       string
	TLSKey        string
	TLSServerName string
	RequirePQ     bool
	PurePQ        bool
	purePQSet     bool
}

// Enabled reports whether Quasar HA coordination is enabled.
func (c HAConfig) Enabled() bool {
	return len(c.Endpoints) > 0
}

// LoadHAConfigFromEnv parses canonical HANZO_HA_* environment variables.
// Leave HANZO_HA_ENDPOINTS empty for standalone local dev behavior.
func LoadHAConfigFromEnv(lookup func(string) string, defaultAddr string) (HAConfig, error) {
	get := func(k string) string {
		if lookup == nil {
			return ""
		}
		return strings.TrimSpace(lookup(k))
	}

	nodeID := get("HANZO_HA_NODE_ID")
	if nodeID == "" {
		nodeID = get("POD_NAME")
	}
	if nodeID == "" {
		nodeID = get("HOSTNAME")
	}
	if nodeID == "" {
		if hn, err := os.Hostname(); err == nil && hn != "" {
			nodeID = hn
		} else {
			nodeID = "lux-bridge"
		}
	}

	advAddr := get("HANZO_HA_ADVERTISE_ADDR")
	if advAddr == "" {
		if podIP := get("POD_IP"); podIP != "" {
			advAddr = podIP + ":8080"
		} else {
			advAddr = defaultAddr
		}
	}

	leaseKey := get("HANZO_HA_LEASE_KEY")
	if leaseKey == "" {
		leaseKey = CanonicalBridgeLeaseKey()
	}

	cfg := HAConfig{
		Endpoints:         splitCSV(get("HANZO_HA_ENDPOINTS")),
		LeaseKey:          leaseKey,
		NodeID:            nodeID,
		AdvertiseAddr:     advAddr,
		LeaseTTL:          defaultBridgeHALeaseTTL,
		RenewInterval:     defaultBridgeHARenewInterval,
		ReconcileInterval: defaultBridgeHAReconcileInterval,
		DialTimeout:       defaultBridgeHADialTimeout,
		RPCTimeout:        defaultBridgeHARPCTimeout,
		TLSCA:             get("HANZO_HA_TLS_CA"),
		TLSCert:           get("HANZO_HA_TLS_CERT"),
		TLSKey:            get("HANZO_HA_TLS_KEY"),
		TLSServerName:     get("HANZO_HA_TLS_SERVER_NAME"),
	}

	if rawPeers := get("HANZO_HA_PEERS"); rawPeers != "" {
		peers, err := parseHAPeers(rawPeers)
		if err != nil {
			return HAConfig{}, err
		}
		cfg.Peers = peers
	}

	if raw := get("HANZO_HA_LEASE_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_LEASE_TTL %q", ErrInvalidHAConfig, raw)
		}
		cfg.LeaseTTL = d
	}
	if raw := get("HANZO_HA_RENEW_INTERVAL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_RENEW_INTERVAL %q", ErrInvalidHAConfig, raw)
		}
		cfg.RenewInterval = d
	}
	if raw := get("HANZO_HA_RECONCILE_INTERVAL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_RECONCILE_INTERVAL %q", ErrInvalidHAConfig, raw)
		}
		cfg.ReconcileInterval = d
	}
	if raw := get("HANZO_HA_DIAL_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_DIAL_TIMEOUT %q", ErrInvalidHAConfig, raw)
		}
		cfg.DialTimeout = d
	}
	if raw := get("HANZO_HA_RPC_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_RPC_TIMEOUT %q", ErrInvalidHAConfig, raw)
		}
		cfg.RPCTimeout = d
	}
	if raw := get("HANZO_HA_REQUIRE_PQ"); raw != "" {
		b, err := parseStrictBool(raw)
		if err != nil {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_REQUIRE_PQ %q", ErrInvalidHAConfig, raw)
		}
		cfg.RequirePQ = b
	}
	if raw := get("HANZO_HA_PURE_PQ"); raw != "" {
		b, err := parseStrictBool(raw)
		if err != nil {
			return HAConfig{}, fmt.Errorf("%w: invalid HANZO_HA_PURE_PQ %q", ErrInvalidHAConfig, raw)
		}
		cfg.PurePQ = b
		cfg.purePQSet = true
	}

	if cfg.RenewInterval >= cfg.LeaseTTL {
		return HAConfig{}, fmt.Errorf("%w: HANZO_HA_RENEW_INTERVAL (%s) must be < HANZO_HA_LEASE_TTL (%s)",
			ErrInvalidHAConfig, cfg.RenewInterval, cfg.LeaseTTL)
	}
	if cfg.ReconcileInterval > cfg.RenewInterval {
		cfg.ReconcileInterval = cfg.RenewInterval
	}

	return cfg, nil
}

// BuildKineConfig constructs a kine.Config from cfg.
//
// When TLS certs/CA are provided, Pure-PQ TLS 1.3 (MLKEM1024 + FIPS 204
// ML-DSA-44/65/87 via kine.PurePQTLSConfig) is enforced by default (fail-closed
// on any classical certificate or curve) unless HANZO_HA_PURE_PQ=false is
// explicitly set, in which case kine.PQTLSConfig is applied.
// When HANZO_HA_PURE_PQ=true or HANZO_HA_REQUIRE_PQ=true without TLS certs,
// BuildKineConfig fails closed with kine.ErrPQConfigRequired.
func BuildKineConfig(cfg HAConfig) (kine.Config, error) {
	if len(cfg.Endpoints) == 0 {
		return kine.Config{}, fmt.Errorf("%w: HANZO_HA_ENDPOINTS is required", ErrInvalidHAConfig)
	}
	tlsCfg, purePQ, err := loadBridgeHATLSConfig(cfg)
	if err != nil {
		return kine.Config{}, err
	}
	requirePQ := cfg.RequirePQ || purePQ || tlsCfg != nil
	if (requirePQ || purePQ) && tlsCfg == nil {
		return kine.Config{}, kine.ErrPQConfigRequired
	}
	return kine.Config{
		Endpoints:   append([]string(nil), cfg.Endpoints...),
		DialTimeout: cfg.DialTimeout,
		RPCTimeout:  cfg.RPCTimeout,
		TLSConfig:   tlsCfg,
		RequirePQ:   requirePQ,
		PurePQ:      purePQ,
	}, nil
}

func loadBridgeHATLSConfig(cfg HAConfig) (*tls.Config, bool, error) {
	hasTLS := cfg.TLSCA != "" || cfg.TLSCert != "" || cfg.TLSKey != ""
	if !hasTLS {
		if cfg.PurePQ || cfg.RequirePQ {
			return nil, cfg.PurePQ, kine.ErrPQConfigRequired
		}
		return nil, false, nil
	}

	base := &tls.Config{
		ServerName: cfg.TLSServerName,
	}

	// Default to Pure-PQ (MLKEM1024 + ML-DSA-65) whenever TLS certs are provided,
	// unless the operator explicitly opted out via HANZO_HA_PURE_PQ=false.
	wantPurePQ := true
	if cfg.purePQSet {
		wantPurePQ = cfg.PurePQ
	}

	if cfg.TLSCA != "" {
		pemBytes, err := os.ReadFile(cfg.TLSCA)
		if err != nil {
			return nil, wantPurePQ, fmt.Errorf("%w: read HANZO_HA_TLS_CA %s: %v", ErrInvalidHAConfig, cfg.TLSCA, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, wantPurePQ, fmt.Errorf("%w: parse HANZO_HA_TLS_CA %s: no valid PEM certificates", ErrInvalidHAConfig, cfg.TLSCA)
		}
		if wantPurePQ {
			if err := validatePEMCertsMLDSA(pemBytes, "HANZO_HA_TLS_CA"); err != nil {
				return nil, true, err
			}
		}
		base.RootCAs = pool
	}

	if cfg.TLSCert != "" || cfg.TLSKey != "" {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			return nil, wantPurePQ, fmt.Errorf("%w: both HANZO_HA_TLS_CERT and HANZO_HA_TLS_KEY must be set", ErrInvalidHAConfig)
		}
		cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, wantPurePQ, fmt.Errorf("%w: load HANZO_HA_TLS_CERT/KEY: %v", ErrInvalidHAConfig, err)
		}
		if wantPurePQ {
			if err := validateTLSCertChainMLDSA(&cert); err != nil {
				return nil, true, err
			}
		}
		base.Certificates = []tls.Certificate{cert}
	}

	if wantPurePQ {
		return kine.PurePQTLSConfig(base), true, nil
	}
	return kine.PQTLSConfig(base), false, nil
}

func validatePEMCertsMLDSA(pemBytes []byte, label string) error {
	rest := pemBytes
	count := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", kine.ErrNonPQCertificate, label, err)
		}
		if err := validateCertMLDSA(cert); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		count++
	}
	if count == 0 {
		return fmt.Errorf("%w: %s contains no PEM certificates", kine.ErrNonPQCertificate, label)
	}
	return nil
}

func validateTLSCertChainMLDSA(cert *tls.Certificate) error {
	if cert == nil || len(cert.Certificate) == 0 {
		return fmt.Errorf("%w: empty client certificate chain", kine.ErrNonPQCertificate)
	}
	for _, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: parse client cert: %v", kine.ErrNonPQCertificate, err)
		}
		if err := validateCertMLDSA(parsed); err != nil {
			return err
		}
	}
	return nil
}

func validateCertMLDSA(cert *x509.Certificate) error {
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("%w: subject %q uses public key algorithm %v, want FIPS 204 ML-DSA",
			kine.ErrNonPQCertificate, cert.Subject.CommonName, cert.PublicKeyAlgorithm)
	}
	switch cert.SignatureAlgorithm {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return nil
	default:
		return fmt.Errorf("%w: subject %q uses signature algorithm %v, want ML-DSA-44/65/87",
			kine.ErrNonPQCertificate, cert.Subject.CommonName, cert.SignatureAlgorithm)
	}
}

// =============================================================================
// QuasarWriterCoordinator — single-writer lease election + worker lifecycle
// =============================================================================

// CoordinatorConfig constructs a QuasarWriterCoordinator.
type CoordinatorConfig struct {
	Enabled           bool
	Store             lease.Store // required when Enabled == true
	LeaseKey          string      // defaults to CanonicalBridgeLeaseKey()
	Self              ha.Member
	Peers             []ha.Member
	LeaseTTL          time.Duration
	RenewInterval     time.Duration
	ReconcileInterval time.Duration
	Authority         *quasarha.Authority // optional FIPS 204 ML-DSA-65 certifier (must match DomainBridge)
	Now               func() time.Time
	Logger            luxlog.Logger
	OnPromote         func(ctx context.Context, epoch uint64) error
	OnDemote          func(epoch uint64)
}

type haWorker struct {
	name string
	run  func(ctx context.Context) error
}

// QuasarWriterCoordinator enforces Quasar HA single-writer fencing across
// bridge replicas on the unified plane /hanzo/ha/bridge/writer.
//
// Invariants:
//   - Only the single replica holding an active, unexpired Quasar lease runs
//     active writer loops (deposit, signing, broadcast, refund) and opens zapdb.
//   - Every lease takeover strictly increments the monotonic fencing epoch via
//     lease.Elector + ha.EpochFence.
//   - On lease loss, quorum loss, stale epoch, or local TTL expiration, write
//     authority is revoked immediately (fail-closed), active loops are cancelled
//     and drained, and OnDemote closes zapdb before returning to warm-standby.
type QuasarWriterCoordinator struct {
	enabled           bool
	leaseKey          string
	self              ha.Member
	elector           *lease.Elector
	fence             *ha.EpochFence
	reconcileInterval time.Duration
	now               func() time.Time
	logger            luxlog.Logger
	onPromote         func(ctx context.Context, epoch uint64) error
	onDemote          func(epoch uint64)

	// reconcileMu serializes ReconcileOnce / promote / demote transitions so
	// concurrent callers (background loop + shutdown) never interleave worker
	// start/stop lifecycles.
	reconcileMu sync.Mutex

	mu             sync.RWMutex
	workers        []haWorker
	status         HAStatus
	activeLeader   bool
	activeEpoch    uint64
	leaseExpiresAt time.Time
	leaderCancel   context.CancelFunc
	workerWG       sync.WaitGroup
	runParentCtx   context.Context
	running        atomic.Bool
}

// NewQuasarWriterCoordinator validates cfg and returns a coordinator.
func NewQuasarWriterCoordinator(cfg CoordinatorConfig) (*QuasarWriterCoordinator, error) {
	leaseKey := strings.TrimSpace(cfg.LeaseKey)
	if leaseKey == "" {
		leaseKey = CanonicalBridgeLeaseKey()
	}
	self := cfg.Self
	if self.ID == "" {
		self.ID = "lux-bridge"
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	reconcileInterval := cfg.ReconcileInterval
	if reconcileInterval <= 0 {
		reconcileInterval = defaultBridgeHAReconcileInterval
	}

	if !cfg.Enabled {
		c := &QuasarWriterCoordinator{
			enabled:           false,
			leaseKey:          leaseKey,
			self:              self,
			fence:             ha.NewEpochFence(),
			reconcileInterval: reconcileInterval,
			now:               nowFn,
			logger:            cfg.Logger,
			onPromote:         cfg.OnPromote,
			onDemote:          cfg.OnDemote,
			activeLeader:      true,
			activeEpoch:       1,
			status: HAStatus{
				Enabled:         false,
				Role:            RoleStandalone,
				Leader:          true,
				Ready:           true,
				WriteAuthorized: true,
				Epoch:           1,
				HighWaterEpoch:  1,
				LeaseKey:        leaseKey,
				NodeID:          self.ID,
				AdvertiseAddr:   self.Addr,
				LeaderID:        self.ID,
				LeaderAddr:      self.Addr,
				Source:          "standalone",
			},
		}
		_ = c.fence.Admit(ha.Lease{Key: leaseKey, Owner: self, Round: 1})
		return c, nil
	}

	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: enabled Quasar HA coordinator requires lease.Store", ErrInvalidHAConfig)
	}
	if cfg.Authority != nil && cfg.Authority.Domain() != CanonicalBridgeDomain() {
		return nil, fmt.Errorf("%w: bridge HA requires domain %q, got %q",
			quasarha.ErrCertInvalid, CanonicalBridgeDomain(), cfg.Authority.Domain())
	}

	leaseTTL := cfg.LeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultBridgeHALeaseTTL
	}
	renewInterval := cfg.RenewInterval
	if renewInterval <= 0 {
		renewInterval = defaultBridgeHARenewInterval
	}
	if renewInterval >= leaseTTL {
		return nil, fmt.Errorf("%w: renew interval (%s) must be < lease TTL (%s)", ErrInvalidHAConfig, renewInterval, leaseTTL)
	}

	el, err := lease.NewElector(lease.ElectorConfig{
		Store:         cfg.Store,
		Key:           leaseKey,
		Self:          self,
		Peers:         cfg.Peers,
		LeaseTTL:      leaseTTL,
		RenewInterval: renewInterval,
		Authority:     cfg.Authority,
		Now:           nowFn,
	})
	if err != nil {
		return nil, fmt.Errorf("quasar_ha: create elector: %w", err)
	}

	return &QuasarWriterCoordinator{
		enabled:           true,
		leaseKey:          leaseKey,
		self:              self,
		elector:           el,
		fence:             ha.NewEpochFence(),
		reconcileInterval: reconcileInterval,
		now:               nowFn,
		logger:            cfg.Logger,
		onPromote:         cfg.OnPromote,
		onDemote:          cfg.OnDemote,
		status: HAStatus{
			Enabled:       true,
			Role:          RoleStandby,
			Leader:        false,
			Ready:         false,
			LeaseKey:      leaseKey,
			NodeID:        self.ID,
			AdvertiseAddr: self.Addr,
			Source:        "initializing",
		},
	}, nil
}

// RegisterWorker registers an active writer loop (e.g., deposit, signing,
// broadcast, refund, wallet_health_poller) managed by this coordinator.
// Workers run ONLY while this replica holds the single-writer lease and are
// cancelled + drained immediately on demotion.
func (c *QuasarWriterCoordinator) RegisterWorker(name string, run func(ctx context.Context) error) {
	if run == nil {
		return
	}
	c.mu.Lock()
	c.workers = append(c.workers, haWorker{name: name, run: run})
	c.mu.Unlock()
}

// FencingToken returns (epoch, true) iff this replica is currently authorized
// to write under an active, non-expired Quasar single-writer lease.
func (c *QuasarWriterCoordinator) FencingToken() (uint64, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.activeLeader || c.activeEpoch == 0 {
		return 0, false
	}
	if !c.enabled {
		return c.activeEpoch, true
	}
	if c.status.QuorumDegraded {
		return 0, false
	}
	if !c.leaseExpiresAt.IsZero() && !c.now().UTC().Before(c.leaseExpiresAt) {
		// Local fail-closed TTL safety guard: even if the reconcile loop was
		// paused (GC stall / network hang), refuse writes once the lease TTL
		// elapses.
		return 0, false
	}
	return c.activeEpoch, true
}

// VerifyEpoch returns nil iff epoch is positive and matches this replica's
// currently active, unexpired Quasar single-writer fencing epoch.
func (c *QuasarWriterCoordinator) VerifyEpoch(epoch uint64) error {
	cur, ok := c.FencingToken()
	if !ok {
		return ErrNotWriterLeader
	}
	if epoch == 0 || epoch != cur {
		return fmt.Errorf("%w: %w: got epoch %d, active epoch %d",
			ErrStaleFencingEpoch, ha.ErrStaleRound, epoch, cur)
	}
	return nil
}

// Status returns a point-in-time snapshot of HA leadership and readiness.
func (c *QuasarWriterCoordinator) Status() HAStatus {
	c.mu.RLock()
	st := c.status
	expiresAt := c.leaseExpiresAt
	enabled := c.enabled
	c.mu.RUnlock()

	if enabled && st.Leader && !expiresAt.IsZero() && !c.now().UTC().Before(expiresAt) {
		st.Leader = false
		st.Ready = false
		st.WriteAuthorized = false
		st.Role = RoleDemoted
		st.Source = "local-lease-ttl-expired"
	}
	return st
}

// Run drives the coordinator lifecycle until ctx is cancelled.
//
// In standalone mode (Enabled == false), Run invokes OnPromote(1), runs all
// registered workers until ctx is cancelled, waits for them to drain, and
// invokes OnDemote(1).
//
// In Quasar HA mode (Enabled == true), Run reconciles immediately and on every
// ReconcileInterval, promoting on lease acquisition and gracefully demoting on
// lease/quorum loss or ctx cancellation.
func (c *QuasarWriterCoordinator) Run(ctx context.Context) error {
	if !c.running.CompareAndSwap(false, true) {
		return nil
	}
	defer c.running.Store(false)

	c.reconcileMu.Lock()
	c.runParentCtx = ctx
	c.reconcileMu.Unlock()

	if !c.enabled {
		if c.onPromote != nil {
			if err := c.onPromote(WithFencingEpoch(ctx, 1), 1); err != nil {
				return err
			}
		}
		c.reconcileMu.Lock()
		c.startWorkersLocked(ctx, 1)
		c.reconcileMu.Unlock()
		<-ctx.Done()
		c.reconcileMu.Lock()
		c.stopWorkersAndDemoteLocked(RoleStandalone, "shutdown", "")
		c.reconcileMu.Unlock()
		return ctx.Err()
	}

	_, _ = c.ReconcileOnce(ctx)

	ticker := time.NewTicker(c.reconcileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			c.reconcileMu.Lock()
			c.stopWorkersAndDemoteLocked(RoleDemoted, "shutdown", "")
			c.reconcileMu.Unlock()
			return ctx.Err()
		case <-ticker.C:
			_, _ = c.ReconcileOnce(ctx)
		}
	}
}

// ReconcileOnce executes one atomic, fail-closed Quasar HA reconciliation step
// and performs any leader promotion or graceful demotion transition.
func (c *QuasarWriterCoordinator) ReconcileOnce(ctx context.Context) (HAStatus, error) {
	if !c.enabled {
		return c.Status(), nil
	}

	c.reconcileMu.Lock()
	defer c.reconcileMu.Unlock()

	parentCtx := c.runParentCtx
	if parentCtx == nil {
		parentCtx = ctx
	}

	dec, err := c.elector.Reconcile(ctx)
	if err != nil {
		role := RoleQuorumLost
		if !dec.QuorumDegraded {
			role = RoleDemoted
		}
		c.stopWorkersAndDemoteLocked(role, dec.Source, err.Error())
		c.mu.Lock()
		c.status.QuorumDegraded = dec.QuorumDegraded || errors.Is(err, lease.ErrQuorumLost)
		if dec.Lease.Epoch > 0 {
			c.status.Epoch = dec.Lease.Epoch
			c.status.LeaderID = dec.Lease.Node
			c.status.LeaderAddr = dec.Lease.Addr
		}
		c.status.HighWaterEpoch = maxUint64(c.status.HighWaterEpoch, c.elector.HighWaterEpoch())
		st := c.status
		c.mu.Unlock()
		return st, err
	}

	// Verify monotonic epoch fence before admitting any lease decision.
	if dec.Lease.Epoch > 0 {
		if fenceErr := c.fence.Admit(dec.Lease.ToHaLease()); fenceErr != nil {
			c.stopWorkersAndDemoteLocked(RoleDemoted, "fenced-stale-epoch", fenceErr.Error())
			return c.Status(), fmt.Errorf("%w: %v", ErrStaleFencingEpoch, fenceErr)
		}
	}

	if !dec.WriteAuthorized {
		role := RoleStandby
		c.mu.RLock()
		wasLeader := c.activeLeader
		c.mu.RUnlock()
		if wasLeader {
			role = RoleDemoted
		}
		c.stopWorkersAndDemoteLocked(role, dec.Source, "")
		c.mu.Lock()
		c.status.Role = RoleStandby
		c.status.QuorumDegraded = false
		c.status.Epoch = dec.Lease.Epoch
		c.status.HighWaterEpoch = maxUint64(c.status.HighWaterEpoch, c.elector.HighWaterEpoch())
		c.status.LeaderID = dec.Lease.Node
		c.status.LeaderAddr = dec.Lease.Addr
		c.status.LeaseExpiresAt = dec.Lease.ExpiresAt
		c.status.Source = dec.Source
		c.status.LastError = ""
		st := c.status
		c.mu.Unlock()
		return st, nil
	}

	// WriteAuthorized == true for this replica at dec.Lease.Epoch.
	c.mu.RLock()
	alreadyLeader := c.activeLeader
	prevEpoch := c.activeEpoch
	c.mu.RUnlock()

	if alreadyLeader && prevEpoch == dec.Lease.Epoch {
		// Steady-state renewal / active lease hold.
		c.mu.Lock()
		c.leaseExpiresAt = dec.Lease.ExpiresAt
		c.status.LeaseExpiresAt = dec.Lease.ExpiresAt
		c.status.QuorumDegraded = false
		c.status.Source = dec.Source
		c.status.LastError = ""
		c.status.HighWaterEpoch = maxUint64(c.status.HighWaterEpoch, dec.Lease.Epoch)
		st := c.status
		c.mu.Unlock()
		return st, nil
	}

	// Epoch advanced while already leader (e.g. re-acquired after brief pause):
	// drain workers from previous epoch before promoting to new epoch.
	if alreadyLeader && prevEpoch != dec.Lease.Epoch {
		c.stopWorkersAndDemoteLocked(RoleDemoted, "epoch-rollover", "")
	}

	// Promote to active leader at dec.Lease.Epoch.
	// Set active leader/epoch BEFORE OnPromote so OnPromote can write through
	// FencedSwapStore (e.g. opening zapdb, resync-swaps, release pool bootstrap),
	// while keeping Ready=false until OnPromote succeeds!
	c.mu.Lock()
	c.activeLeader = true
	c.activeEpoch = dec.Lease.Epoch
	c.leaseExpiresAt = dec.Lease.ExpiresAt
	c.status.QuorumDegraded = false
	c.status.Epoch = dec.Lease.Epoch
	c.status.HighWaterEpoch = maxUint64(c.status.HighWaterEpoch, dec.Lease.Epoch)
	c.status.LeaderID = dec.Lease.Node
	c.status.LeaderAddr = dec.Lease.Addr
	c.status.LeaseExpiresAt = dec.Lease.ExpiresAt
	c.status.Source = dec.Source
	c.status.LastError = ""
	c.mu.Unlock()

	if c.onPromote != nil {
		if promoteErr := c.onPromote(WithFencingEpoch(parentCtx, dec.Lease.Epoch), dec.Lease.Epoch); promoteErr != nil {
			c.stopWorkersAndDemoteLocked(RoleDemoted, "promote-hook-failed", promoteErr.Error())
			return c.Status(), promoteErr
		}
	}

	c.startWorkersLocked(parentCtx, dec.Lease.Epoch)

	c.mu.Lock()
	c.status.Role = RoleLeader
	c.status.Leader = true
	c.status.Ready = true
	c.status.WriteAuthorized = true
	c.status.Transitions++
	st := c.status
	c.mu.Unlock()

	if c.logger != nil {
		c.logger.Info("quasar HA promoted to active single-writer leader",
			"node_id", c.self.ID,
			"lease_key", c.leaseKey,
			"epoch", dec.Lease.Epoch,
			"expires_at", dec.Lease.ExpiresAt.Format(time.RFC3339),
			"source", dec.Source,
		)
	}
	return st, nil
}

func (c *QuasarWriterCoordinator) startWorkersLocked(parentCtx context.Context, epoch uint64) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	leaderCtx, cancel := context.WithCancel(WithFencingEpoch(parentCtx, epoch))
	c.mu.Lock()
	c.leaderCancel = cancel
	workers := append([]haWorker(nil), c.workers...)
	c.mu.Unlock()

	for _, w := range workers {
		c.workerWG.Add(1)
		go func(worker haWorker) {
			defer c.workerWG.Done()
			_ = worker.run(leaderCtx)
		}(w)
	}
}

func (c *QuasarWriterCoordinator) stopWorkersAndDemoteLocked(role HARole, source, lastErr string) {
	c.mu.Lock()
	wasLeader := c.activeLeader
	prevEpoch := c.activeEpoch
	cancel := c.leaderCancel
	c.leaderCancel = nil
	c.activeLeader = false
	c.leaseExpiresAt = time.Time{}
	c.status.Role = role
	c.status.Leader = false
	c.status.Ready = false
	c.status.WriteAuthorized = false
	if source != "" {
		c.status.Source = source
	}
	c.status.LastError = lastErr
	if wasLeader {
		c.status.Transitions++
	}
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	c.workerWG.Wait()

	if wasLeader {
		if c.onDemote != nil {
			c.onDemote(prevEpoch)
		}
		if c.logger != nil {
			c.logger.Warn("quasar HA demoted from single-writer leader (fail-closed)",
				"node_id", c.self.ID,
				"lease_key", c.leaseKey,
				"prev_epoch", prevEpoch,
				"role", role,
				"source", source,
				"err", lastErr,
			)
		}
	}
}

// =============================================================================
// FencedSwapStore — monotonic epoch-fenced SwapStore + ReleasePoolStore wrapper
// =============================================================================

// FencedSwapStore guards every SwapStore and ReleasePoolStore mutation behind a
// Quasar WriterFence and monotonic ha.EpochFence, and supports safe dynamic
// open/close of an underlying ZapStore on leader promotion/demotion so standby
// replicas never hold a zapdb directory lock or corrupt state.
type FencedSwapStore struct {
	fence      WriterFence
	leaseKey   string
	nodeID     string
	epochFence *ha.EpochFence

	mu      sync.RWMutex
	backend SwapStore
	zapDB   *ZapStore
}

// NewFencedSwapStore wraps an existing SwapStore (which may be nil when zapdb
// is lazily opened on leader promotion) with monotonic Quasar fencing.
func NewFencedSwapStore(backend SwapStore, fence WriterFence, leaseKey, nodeID string) *FencedSwapStore {
	if leaseKey == "" {
		leaseKey = CanonicalBridgeLeaseKey()
	}
	return &FencedSwapStore{
		fence:      fence,
		leaseKey:   leaseKey,
		nodeID:     nodeID,
		epochFence: ha.NewEpochFence(),
		backend:    backend,
	}
}

// SetFence binds (or replaces) the WriterFence guarding mutations on s.
func (s *FencedSwapStore) SetFence(f WriterFence) {
	s.mu.Lock()
	s.fence = f
	s.mu.Unlock()
}

// OpenZapStore opens a ZapStore at dir and binds it as the active backend.
// Intended to be called from QuasarWriterCoordinator.OnPromote.
func (s *FencedSwapStore) OpenZapStore(dir string) error {
	s.mu.RLock()
	fence := s.fence
	s.mu.RUnlock()
	if fence != nil {
		if _, ok := fence.FencingToken(); !ok {
			return ErrNotWriterLeader
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.zapDB != nil {
		return nil
	}
	zs, err := NewZapStore(dir)
	if err != nil {
		return err
	}
	s.zapDB = zs
	s.backend = zs
	return nil
}

// CloseZapStore flushes and closes the managed ZapStore and detaches it so no
// further writes can touch disk until the next leader promotion.
// Intended to be called from QuasarWriterCoordinator.OnDemote after worker drain.
func (s *FencedSwapStore) CloseZapStore() error {
	s.mu.Lock()
	zs := s.zapDB
	s.zapDB = nil
	if zs != nil {
		s.backend = nil
	}
	s.mu.Unlock()
	if zs != nil {
		return zs.Close()
	}
	return nil
}

// IsOpen reports whether the underlying SwapStore backend is currently bound.
func (s *FencedSwapStore) IsOpen() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.backend != nil
}

// HighWaterEpoch returns the highest monotonically admitted fencing epoch
// observed on writes to this store.
func (s *FencedSwapStore) HighWaterEpoch() uint64 {
	if l, ok := s.epochFence.HighWater(s.leaseKey); ok {
		return uint64(l.Round)
	}
	return 0
}

func (s *FencedSwapStore) checkWriteFence(ctx context.Context) error {
	s.mu.RLock()
	fence := s.fence
	s.mu.RUnlock()
	if fence == nil {
		return nil
	}
	epoch, ok := fence.FencingToken()
	if !ok {
		return ErrNotWriterLeader
	}
	if ctxEpoch, has := FencingEpochFromContext(ctx); has {
		if err := fence.VerifyEpoch(ctxEpoch); err != nil {
			return err
		}
	}
	if err := s.epochFence.Admit(ha.Lease{
		Key:   s.leaseKey,
		Owner: ha.Member{ID: s.nodeID},
		Round: ha.Round(epoch),
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrStaleFencingEpoch, err)
	}
	return nil
}

func (s *FencedSwapStore) Create(ctx context.Context, swap *Swap) error {
	if err := s.checkWriteFence(ctx); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backend == nil {
		return ErrNotWriterLeader
	}
	return s.backend.Create(ctx, swap)
}

func (s *FencedSwapStore) Get(ctx context.Context, id string) (*Swap, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backend == nil {
		return nil, ErrNotWriterLeader
	}
	return s.backend.Get(ctx, id)
}

func (s *FencedSwapStore) Patch(ctx context.Context, id string, fn func(*Swap)) (*Swap, error) {
	if err := s.checkWriteFence(ctx); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backend == nil {
		return nil, ErrNotWriterLeader
	}
	return s.backend.Patch(ctx, id, fn)
}

func (s *FencedSwapStore) List(ctx context.Context, filter SwapFilter) ([]*Swap, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backend == nil {
		return nil, ErrNotWriterLeader
	}
	return s.backend.List(ctx, filter)
}

// LoadEntries implements ReleasePoolStore.
func (s *FencedSwapStore) LoadEntries(ctx context.Context, family string) ([]ReleasePoolEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backend == nil {
		return nil, ErrNotWriterLeader
	}
	ps, ok := s.backend.(ReleasePoolStore)
	if !ok {
		return nil, errors.New("quasar_ha: backend store does not implement ReleasePoolStore")
	}
	return ps.LoadEntries(ctx, family)
}

// PutEntry implements ReleasePoolStore (fenced fail-closed).
func (s *FencedSwapStore) PutEntry(ctx context.Context, family string, idx int, entry ReleasePoolEntry) error {
	if err := s.checkWriteFence(ctx); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.backend == nil {
		return ErrNotWriterLeader
	}
	ps, ok := s.backend.(ReleasePoolStore)
	if !ok {
		return errors.New("quasar_ha: backend store does not implement ReleasePoolStore")
	}
	return ps.PutEntry(ctx, family, idx, entry)
}

var (
	_ WriterFence      = (*QuasarWriterCoordinator)(nil)
	_ HAStatusProvider = (*QuasarWriterCoordinator)(nil)
	_ SwapStore        = (*FencedSwapStore)(nil)
	_ ReleasePoolStore = (*FencedSwapStore)(nil)
)

// =============================================================================
// Operational probe handlers (/healthz, /readyz, /health)
// =============================================================================

// registerOperationalProbeRoutes mounts distinct liveness (/healthz), readiness
// (/readyz), and detailed health (/health) probes on the public listener.
func registerOperationalProbeRoutes(app *zip.App, livenessHandler, readinessHandler, healthHandler zip.Handler) {
	app.Raw("GET", "/healthz", livenessHandler)
	app.Raw("GET", "/readyz", readinessHandler)
	app.Raw("GET", "/health", healthHandler)
}

// probeStatusCode computes the HTTP status code and top-level status label for
// liveness, readiness, and health probes given the current HAStatus.
func probeStatusFor(kind string, haStatus HAStatus) (int, string) {
	if !haStatus.Enabled {
		return http.StatusOK, "ok"
	}
	switch kind {
	case "liveness":
		// Process is alive even in warm-standby or during a transient quorum
		// outage so Kubernetes does not crash-loop standby replicas.
		if haStatus.Leader {
			return http.StatusOK, "ok"
		}
		if haStatus.QuorumDegraded {
			return http.StatusOK, "degraded"
		}
		return http.StatusOK, "standby"
	case "readiness":
		// Ready ONLY when this replica is the active Quasar single-writer leader.
		// Warm-standby and quorum-degraded replicas return 503 so Kubernetes
		// Service routes swap traffic exclusively to the active leader.
		if haStatus.Ready && haStatus.Leader && !haStatus.QuorumDegraded {
			return http.StatusOK, "ok"
		}
		if haStatus.QuorumDegraded {
			return http.StatusServiceUnavailable, "degraded"
		}
		return http.StatusServiceUnavailable, "standby"
	default: // "health"
		if haStatus.QuorumDegraded {
			return http.StatusServiceUnavailable, "degraded"
		}
		if haStatus.Leader {
			return http.StatusOK, "ok"
		}
		return http.StatusOK, "standby"
	}
}

// =============================================================================
// Small parsing helpers
// =============================================================================

func splitCSV(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseHAPeers(raw string) ([]ha.Member, error) {
	var peers []ha.Member
	for _, entry := range splitCSV(raw) {
		id, addr, ok := strings.Cut(entry, "=")
		id = strings.TrimSpace(id)
		addr = strings.TrimSpace(addr)
		if !ok || id == "" {
			return nil, fmt.Errorf("%w: malformed HANZO_HA_PEERS entry %q (want id=addr)", ErrInvalidHAConfig, entry)
		}
		peers = append(peers, ha.Member{ID: id, Addr: addr})
	}
	return peers, nil
}

func parseStrictBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "t", "true", "yes", "y", "on":
		return true, nil
	case "0", "f", "false", "no", "n", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", raw)
	}
}

func maxUint64(a, b uint64) uint64 {
	if b > a {
		return b
	}
	return a
}
