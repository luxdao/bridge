// Package main is the Lux bridge daemon — a thin REST/observer shim
// that serves the bridge SPA, embeds the daemon's UX cache, and
// observes source chains so the validator quorum running B-Chain +
// T-Chain can settle bridge requests permissionlessly.
//
// The bridge is permissionless and non-custodial. Authoritative state
// lives on the B-Chain VM (chains/bridgevm); threshold key shares
// live in T-Chain across the validator set. This daemon is a UX
// convenience — anyone with a B-Chain RPC URL can build the same
// observer/broadcaster loop and complete an in-flight bridge.
//
// Build: go build -o bridge ./cmd/bridge
// Run:   bridge --config /etc/bridge/networks.yaml --bchain-url …
//
// Routes:
//
//	/                                       SPA (embedded; SPA-routing fallback)
//	/envs.js                                runtime config window.ENV = {...}
//	/icon.svg, /logo.svg                    per-host brand assets (disk override)
//	/healthz, /readyz, /health              operational health & readiness probes
//	/v1/bridge/networks                     supported chains (local config)
//	/v1/bridge/tokens                       tokens per chain (local config)
//	/v1/bridge/quote                        thin pass-through to B-Chain bridge_estimateFee
//	/v1/bridge/swaps/*                      swap CRUD (local UX cache; B-Chain wins on conflict)
//	/v1/bridge/info                         B-Chain signer-set info
//	/v1/bridge/check-deposit                ops diagnostic (source-chain RPC poll)
//	/v1/bridge/rate, /settings, /explorer/* legacy reverse-proxy (when --backend is set)
//
// HTTP framework: zap-proto.io/zip (Sinatra-style on Fiber v3 /
// fasthttp). Logging: github.com/luxfi/log. This is the canonical Hanzo
// Go stack; do NOT introduce stdlib net/http handlers, slog, or zap on
// new paths — use zip.Ctx + luxlog throughout.
package main

import (
	"context"
	"flag"
	"fmt"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"zap-proto.io/zip"
	"zap-proto.io/zip/middleware"

	"lux.network/bridge"
	"lux.network/bridge/internal/bchain"
	"lux.network/bridge/internal/broadcast"
	"lux.network/bridge/internal/depositcheck"
	"lux.network/bridge/internal/mchain"
	"lux.network/bridge/internal/substrate"
	"lux.network/bridge/internal/tokens"
	"lux.network/bridge/internal/txassembler"
	"lux.network/bridge/pkg/tenant"
	luxlog "lux.network/log"
	"hanzo.ai/ha"
	"hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

// parseRPCOverrides parses --source-rpc-overrides into a map.
// Format: NETWORK1=URL1,NETWORK2=URL2 — comma-separated, equals-delimited.
// Empty input returns nil. Whitespace around tokens is trimmed.
// Returns an error on malformed entries (no '=', empty network, empty URL).
func parseRPCOverrides(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		eq := strings.Index(pair, "=")
		if eq <= 0 || eq == len(pair)-1 {
			return nil, fmt.Errorf("malformed override %q (want NETWORK=URL)", pair)
		}
		net := strings.TrimSpace(pair[:eq])
		url := strings.TrimSpace(pair[eq+1:])
		if net == "" || url == "" {
			return nil, fmt.Errorf("malformed override %q (empty network or URL)", pair)
		}
		out[net] = url
	}
	return out, nil
}

var version = "dev"

func main() {
	tenantPath := flag.String("tenant-config", envOr("BRIDGE_TENANT_CONFIG", ""),
		"path to the tenant config (tenant.yaml). When set, brand/IAM/KMS/MPC/PQ/supportedChains "+
			"come from this file instead of per-flag defaults. White-label shim repos pass this; "+
			"the canonical luxfi/bridge deployment may omit it and fall back to flag-driven defaults.")
	cfgPath := flag.String("config", envOr("BRIDGE_CONFIG", "/etc/bridge/networks.yaml"), "path to networks.yaml")
	addr := flag.String("addr", envOr("BRIDGE_ADDR", ":8080"), "listen address")
	backend := flag.String("backend", envOr("BRIDGE_BACKEND_URL", ""), "legacy Node backend URL for proxied routes (empty disables proxy)")
	bchainURL := flag.String("bchain-url", envOr("BRIDGE_BCHAIN_URL", ""),
		"BridgeVM (b-chain) JSON-RPC base URL, e.g. https://api.lux-test.network — empty disables native bchain handlers and falls back to the legacy backend proxy")
	bchainTimeout := flag.Duration("bchain-timeout", 10*time.Second, "per-request timeout for bchain RPC calls")
	mpcURL := flag.String("mpc-url", envOr("BRIDGE_MPC_URL", ""),
		"MPC keygen service URL (e.g. http://mpc-node-0.mpc-node-headless.lux-mpc.svc:9800) — required when SDK requests carry use_deposit_address=true; empty disables MPC keygen and those requests 503")
	mpcTimeout := flag.Duration("mpc-timeout", 120*time.Second, "per-request timeout for MPC keygen calls (matches mpc-wallet.ts)")
	mpcToken := flag.String("mpc-token", envOr("BRIDGE_MPC_TOKEN", ""),
		"Bearer token for the MPC internal API. The live mpcd daemon protects every endpoint except /health behind Authorization: Bearer <token>. Either pass an explicit token or derive one from --mpc-identity-file.")
	mpcIdentityFile := flag.String("mpc-identity-file", envOr("BRIDGE_MPC_IDENTITY_FILE", ""),
		"Path to a node identity JSON (e.g. data/mpc/node0/keys/node0_identity.json). When set and --mpc-token is empty, derives the bearer token deterministically via SHA-256(seed || \"mpc-internal-api\"). Convenience for local dev — prod should set --mpc-token explicitly.")
	mpcOrgID := flag.String("mpc-org-id", envOr("BRIDGE_MPC_ORG_ID", "bridge"),
		"Tenant identifier the MPC daemon multiplexes keygen by. Default \"bridge\".")
	depCheckTimeout := flag.Duration("deposit-check-timeout", 10*time.Second,
		"per-request timeout for the /v1/bridge/check-deposit ops endpoint (source-chain RPC poll)")
	// envBool, not `envOr(...) != ""`: the latter tests whether the variable is
	// SET, so BRIDGE_ADMIN_ROUTES=false — the way an operator writes down that a
	// switch is off — turned these routes on. They authenticate nobody, so that
	// spelling is the whole distance between unmounted and world-writable.
	adminRoutes := flag.Bool("admin-routes", envBool("BRIDGE_ADMIN_ROUTES", false),
		"add /admin/swaps/:id/{reset,inject-raw-tx} to the operator listener. These take any swap id and no credential, so they are off unless asked for.")
	adminAddr := flag.String("admin-addr", envOr("BRIDGE_ADMIN_ADDR", ""),
		"listen address for the operator surface: /metrics, the swap list, the deposit poll, and (with --admin-routes) the swap mutators. None of it identifies its caller, so give it a port the edge does not route — the ingress publishes --addr only. Empty serves none of it.")
	disableDepositCheck := flag.Bool("disable-deposit-check", false,
		"disable the /v1/bridge/check-deposit ops endpoint entirely (default: enabled)")
	sourceRPCOverrides := flag.String("source-rpc-overrides", envOr("BRIDGE_SOURCE_RPC_OVERRIDES", ""),
		"comma-separated overrides for source-chain RPCs used by the deposit watcher + /v1/bridge/check-deposit. "+
			"Format: NETWORK1=URL1,NETWORK2=URL2. Useful when the package defaults (rpc.sepolia.org etc.) are stale or rate-limited. "+
			"Example: ETHEREUM_SEPOLIA=https://ethereum-sepolia-rpc.publicnode.com,BITCOIN_TESTNET=https://mempool.space/testnet/api")
	depositWatcherInterval := flag.Duration("deposit-watcher-interval", DefaultWatcherInterval,
		"poll cadence for the deposit watcher (background loop that advances swaps from user_deposit_pending → bridge_transfer_pending). Set <= 0 to use the default 15s.")
	walletHealthPollInterval := flag.Duration("wallet-health-poll-interval", DefaultWalletHealthPollInterval,
		"how often the background poller exercises a throwaway canary sign against each minted release wallet, to catch a threshold-MPC key-share desync (see wallet_health_poller.go) before a real payout hits it. Zero uses the default (10m). Results surface as bridge_release_wallet_signable{network=...} on /metrics; the poller never blocks the scrape path or a real swap.")
	disableWalletHealthPoller := flag.Bool("disable-wallet-health-poller", false,
		"disable the release-wallet canary-sign health poller. The canary sign is a real (if harmless) call against the signing cluster on a timer; disable if that cluster's operator wants zero non-swap sign traffic, or during an incident where you don't want extra load on an already-struggling cluster.")
	disableDepositWatcher := flag.Bool("disable-deposit-watcher", false,
		"disable the background deposit watcher entirely. Swaps will then never advance state automatically — useful for tests + manual operation.")
	signingInterval := flag.Duration("signing-interval", DefaultSigningInterval,
		"poll cadence for the MPC signing driver (background loop that drives swaps from bridge_transfer_pending through MPC signing → broadcasting).")
	disableSigningDriver := flag.Bool("disable-signing-driver", false,
		"disable the background MPC signing driver. Swaps in bridge_transfer_pending will then stall — useful when no MPC cluster is reachable.")
	broadcastInterval := flag.Duration("broadcast-interval", DefaultBroadcastInterval,
		"poll cadence for the broadcast driver (final stage: push signed raw destination txs onto the destination chain RPC, advance to completed).")
	disableBroadcastDriver := flag.Bool("disable-broadcast-driver", false,
		"disable the background broadcast driver. Swaps in broadcasting will then stall — useful when destination chains are unreachable.")
	broadcastTimeout := flag.Duration("broadcast-timeout", broadcast.DefaultTimeout,
		"per-request timeout for destination-chain RPC broadcasts (eth_sendRawTransaction etc.).")
	btcConfirmTimeout := flag.Duration("btc-confirm-timeout", DefaultBTCConfirmationTimeout,
		"how long a broadcast BTC release may sit unconfirmed in the mempool before the confirmation watcher rebuilds it at a higher RBF feerate. BTC releases park in bridge_transfer_pending_confirmation until mined; every other family completes on broadcast acceptance.")
	disableBTCConfirmGate := flag.Bool("disable-btc-confirm-gate", false,
		"complete BTC releases on mempool admission instead of waiting for a confirmation (legacy behaviour: a low-fee tx can then sit stuck forever with the swap already marked done).")
	refundInterval := flag.Duration("refund-interval", DefaultRefundInterval,
		"poll cadence for the refund driver (background loop that sweeps a stuck deposit back to the original sender when destination broadcast can't land).")
	refundAfter := flag.Duration("refund-after", DefaultRefundAfter,
		"elapsed-since-last-error window before the refund driver auto-reverts a swap stuck at broadcasting with insufficient-funds errors. Default 90s — long enough for an operator to drip LUX to the release address via lux-faucet.sh.")
	disableRefundDriver := flag.Bool("disable-refund-driver", false,
		"disable the background refund driver entirely. Swaps stuck at broadcasting will then never auto-revert — useful when the source chain is unreachable or operators want manual control.")
	releasePoolSize := flag.Int("release-pool-size", envOrInt("BRIDGE_RELEASE_POOL_SIZE", 10),
		"size of the static MPC release-wallet pool. The signing driver rotates these wallets per swap so a single under-funded wallet doesn't block all subsequent swaps. Default 10. Set 0 to disable (deposit wallet doubles as release wallet — v1 semantics).")
	releasePoolMintNetwork := flag.String("release-pool-mint-network", envOr("BRIDGE_RELEASE_POOL_MINT_NETWORK", "LUX_TESTNET"),
		"network used for keygen of release-pool wallets. The MPC produces a deterministic eth_address that works across every EVM destination, so this only picks the address slot in the keygen response. Use LUX_MAINNET in prod.")
	releaseBalanceThresholdWei := flag.String("release-balance-threshold-wei", envOr("BRIDGE_RELEASE_BALANCE_THRESHOLD_WEI", "100000000000000000"),
		"native-token balance threshold below which the release pool logs a WARN at Acquire time. Default 0.1 native (1e17 wei). Set to 0 to disable the alerter; the gas pre-check in the signing driver still runs and short-circuits swaps that would actually fail.")
	dotPoolSize := flag.Int("release-pool-dot-size", envOrInt("BRIDGE_RELEASE_POOL_DOT_SIZE", 3),
		"size of the parallel DOT-family release-wallet pool. Substrate addresses are derived from the same secp256k1 pubkey as EVM, but pre-funding requirements (existential deposit etc.) differ enough that running a dedicated DOT pool keeps operator UX clean. Default 3. Set 0 to disable DOT swaps via the pool (deposit wallet falls back).")
	dotPoolMintNetwork := flag.String("release-pool-dot-mint-network", envOr("BRIDGE_RELEASE_POOL_DOT_MINT_NETWORK", "POLKADOT_TESTNET"),
		"network used for keygen of DOT-family release-pool wallets. Picks the SS58 prefix. Use POLKADOT_MAINNET in prod.")
	dotPoolThresholdPlanck := flag.String("release-pool-dot-threshold-planck", envOr("BRIDGE_RELEASE_POOL_DOT_THRESHOLD_PLANCK", "100000000000"),
		"planck balance threshold below which the DOT release pool logs a WARN. Default 10 DOT (1e11 planck on Polkadot mainnet) — well above the 1-DOT existential deposit to leave headroom for a few transfers.")
	xrpReleasePoolSize := flag.Int("xrp-release-pool-size", envOrInt("BRIDGE_XRP_RELEASE_POOL_SIZE", 5),
		"size of the XRP-flavored release-wallet pool. XRP wallets need a separate pool because their addresses (r-form) don't share an MPC keygen with EVM (eth_address). Pre-fund each wallet with ≥10 XRP (reserve) + per-payment fee. Default 5. Set 0 to disable.")
	xrpReleasePoolMintNetwork := flag.String("xrp-release-pool-mint-network", envOr("BRIDGE_XRP_RELEASE_POOL_MINT_NETWORK", "XRP_TESTNET"),
		"network used for keygen of XRP release-pool wallets. Uses the ECDSAPubKey to derive the r-address.")
	xrpReleaseBalanceThresholdDrops := flag.Int64("xrp-release-balance-threshold-drops", envOrInt64("BRIDGE_XRP_RELEASE_BALANCE_THRESHOLD_DROPS", 10_000_000),
		"XRP balance threshold (drops) below which the XRP release pool logs a WARN at Acquire time. Default 10 XRP (the AccountRoot reserve). Set 0 to disable the alerter; the XRP gas pre-check still runs.")
	disableGasPrecheck := flag.Bool("disable-gas-precheck", false,
		"disable the signing-driver gas pre-check (eth_getBalance against the release wallet before signing). When enabled, swaps that can't cover destination-chain gas + value short-circuit to failed_insufficient_release_gas BEFORE consuming the 75s MPC ceremony.")
	btcReleasePoolSize := flag.Int("btc-release-pool-size", envOrInt("BRIDGE_BTC_RELEASE_POOL_SIZE", 0),
		"size of the static MPC BTC release-wallet pool. The signing driver rotates these wallets per BTC swap. Default 0 (BTC release disabled). Set to 5+ in prod once BTC swaps are wanted.")
	btcReleasePoolMintNetwork := flag.String("btc-release-pool-mint-network", envOr("BRIDGE_BTC_RELEASE_POOL_MINT_NETWORK", "BITCOIN_MAINNET"),
		"network used for keygen of BTC release-pool wallets. Controls the bech32 hrp (mainnet=bc, testnet=tb) on the locally-derived P2WPKH address.")
	btcReleaseBalanceThresholdSat := flag.Int64("btc-release-balance-threshold-sat", envOrInt64("BRIDGE_BTC_RELEASE_BALANCE_THRESHOLD_SAT", 100_000),
		"BTC release wallet balance threshold below which the alerter logs a WARN at Acquire time (sat). Default 100_000 sat (0.001 BTC).")
	btcConsensus := flag.String("btc-consensus", envOr("BRIDGE_BTC_CONSENSUS", ""),
		"soft forks active on each Bitcoin network, as comma-separated NETWORK=FEATURES pairs (network: mainnet or testnet; features joined by +: p2mr = BIP-360, sunset-a / sunset-b = BIP-361 phases, vN/LEN = another enforced witness program). Example: testnet=p2mr. Empty means Bitcoin as deployed today. Set a feature only after it is buried on that network: before activation such an output is anyone-can-spend, so a release paying one loses the coins.")
	btcMempoolMainnetURL := flag.String("btc-mempool-mainnet-url", envOr("BRIDGE_BTC_MEMPOOL_MAINNET_URL", ""),
		"override the mempool.space mainnet base URL (e.g. an operator-hosted mempool.space mirror or btc.lux.network). Empty uses the public default.")
	btcMempoolTestnetURL := flag.String("btc-mempool-testnet-url", envOr("BRIDGE_BTC_MEMPOOL_TESTNET_URL", ""),
		"override the mempool.space testnet base URL. Empty uses the public default.")
	releasePoolSizeSOL := flag.Int("release-pool-size-sol", envOrInt("BRIDGE_RELEASE_POOL_SIZE_SOL", 5),
		"size of the Solana (Ed25519) release-wallet pool. The signing driver rotates SOL wallets per swap independently of the EVM pool — different keygen curve, different address space. Default 5. Set 0 to disable SOL destinations entirely.")
	releasePoolMintNetworkSOL := flag.String("release-pool-mint-network-sol", envOr("BRIDGE_RELEASE_POOL_MINT_NETWORK_SOL", "SOLANA_DEVNET"),
		"network used for SOL release-pool keygen. The MPC produces a deterministic Ed25519 sol_address that works across every Solana network, so this only picks the address slot. Use SOLANA_MAINNET in prod.")
	releaseBalanceThresholdLamports := flag.String("release-balance-threshold-lamports", envOr("BRIDGE_RELEASE_BALANCE_THRESHOLD_LAMPORTS", "1000000000"),
		"lamport balance threshold below which the SOL release pool logs a WARN at Acquire time. Default 1 SOL (1e9 lamports). Set to 0 to disable the alerter; the SOL gas pre-check in the signing driver still runs.")
	solBlockhashURL := flag.String("sol-blockhash-url", envOr("BRIDGE_SOL_BLOCKHASH_URL", ""),
		"Override URL for the Solana getLatestBlockhash + getAccountInfo calls used by the assembler. When empty, defaults to txassembler.SOLDefaultBlockhashURL(--release-pool-mint-network-sol).")
	mpcDashboardURL := flag.String("mpc-dashboard-url", envOr("BRIDGE_MPC_DASHBOARD_URL", ""),
		"MPC dashboard API base URL (e.g. http://mpc-dashboard.lux-mpc.svc:8081). When set, SignForWallet routes through POST /v1/mpc/sign there. Required for live signing — the legacy ${MPC_URL}/sign path is NOT served by the live mpcd v2026-05 daemon.")
	mpcDashboardToken := flag.String("mpc-dashboard-token", envOr("BRIDGE_MPC_DASHBOARD_TOKEN", ""),
		"JWT for the MPC dashboard API. Mutually exclusive with --mpc-dashboard-api-key (Bearer wins).")
	mpcDashboardAPIKey := flag.String("mpc-dashboard-api-key", envOr("BRIDGE_MPC_DASHBOARD_API_KEY", ""),
		"X-API-Key value for the MPC dashboard API. Used when no JWT is available (operator pre-mints an API key with sign permission on the dashboard).")
	staticDir := flag.String("static", envOr("BRIDGE_STATIC_DIR", ""), "override embedded SPA from disk")
	dataDir := flag.String("data-dir", envOr("BRIDGE_DATA_DIR", ""),
		"persistent data directory for the swap store (zapdb). When empty, swaps are stored in-process and lost on restart — only use the in-memory mode for tests + first deploys. In prod, mount a PersistentVolume and point this at it (e.g. /var/lib/lux-bridge).")
	releaseFile := flag.String("release-wallets-file", envOr("BRIDGE_RELEASE_WALLETS_FILE", ""),
		"path to a JSON file that persists per-destination-network release wallets (the long-lived MPC addresses that pay out settlements). When set, the bridge mints a release wallet on first need and reuses it across restarts. When empty AND --data-dir is set, defaults to <data-dir>/release-wallets.json. When empty AND --data-dir is empty, runs in-memory — every restart re-mints and any liquidity at the old address is stranded. Required for prod.")
	profileFlag := flag.String("profile", envOr("BRIDGE_PROFILE", "pq-edge"),
		"bridge security posture (default pq-edge: strict PQ unconditional on Lux/Hanzo/Zoo, explicit legacy adapters on external chains; set pq-only to refuse external classical chains)")
	allowExternalClassical := flag.Bool("allow-external-classical-edges", envBool("BRIDGE_ALLOW_EXTERNAL_CLASSICAL_EDGES", true),
		"permit classical CGGMP21/FROST adapters strictly on external legacy chains (Ethereum/Base/BSC/Polygon/Arbitrum/Solana/Bitcoin); Lux/Hanzo/Zoo always stay 100% PQ. Set false for pq-only.")
	pqProtocolFlag := flag.String("pq-protocol", envOr("BRIDGE_PQ_PROTOCOL", ""),
		"native PQ threshold protocol for Lux/Hanzo/Zoo: pulsar-m-65 | pulsar | corona | magnetar (default: pulsar-m-65)")
	resyncSwapsOnBoot := flag.Bool("resync-swaps", envBool("BRIDGE_RESYNC_SWAPS", false),
		"on startup, reconcile the local swap cache against authoritative B-Chain state before serving traffic. Use when the local store diverged from chain (operator restored a stale backup, switched data-dirs, or a node was offline through a chain reorg). Idempotent — runs to completion and exits the reconcile path, then continues normal startup.")
	haEndpointsFlag := flag.String("ha-endpoints", envOr("HANZO_HA_ENDPOINTS", ""),
		"comma-separated Quasar HA kine/etcd endpoints (e.g. https://hanzod-kine.hanzo-mainnet.svc.cluster.local:2379). Empty disables HA and runs standalone single-writer mode.")
	haLeaseKeyFlag := flag.String("ha-lease-key", envOr("HANZO_HA_LEASE_KEY", CanonicalBridgeLeaseKey()),
		"Quasar HA single-writer lease key on the unified plane (default /hanzo/ha/bridge/writer).")
	haNodeIDFlag := flag.String("ha-node-id", envOr("HANZO_HA_NODE_ID", ""),
		"unique Quasar HA member ID for this replica (defaults to POD_NAME / HOSTNAME / os.Hostname).")
	haAdvertiseAddrFlag := flag.String("ha-advertise-addr", envOr("HANZO_HA_ADVERTISE_ADDR", ""),
		"address advertised in the Quasar HA lease record (defaults to POD_IP:8080 or --addr).")
	haLeaseTTLFlag := flag.Duration("ha-lease-ttl", defaultBridgeHALeaseTTL,
		"Quasar HA writer lease TTL (env: HANZO_HA_LEASE_TTL).")
	haRenewIntervalFlag := flag.Duration("ha-renew-interval", defaultBridgeHARenewInterval,
		"Quasar HA writer lease renewal interval (env: HANZO_HA_RENEW_INTERVAL).")
	haReconcileIntervalFlag := flag.Duration("ha-reconcile-interval", defaultBridgeHAReconcileInterval,
		"Quasar HA reconciliation poll interval (env: HANZO_HA_RECONCILE_INTERVAL).")
	haTLSCAFlag := flag.String("ha-tls-ca", envOr("HANZO_HA_TLS_CA", ""),
		"path to PEM CA certificate for Quasar HA endpoints (Pure-PQ MLKEM1024+ML-DSA enforced when set).")
	haTLSCertFlag := flag.String("ha-tls-cert", envOr("HANZO_HA_TLS_CERT", ""),
		"path to PEM client certificate for Quasar HA mTLS.")
	haTLSKeyFlag := flag.String("ha-tls-key", envOr("HANZO_HA_TLS_KEY", ""),
		"path to PEM client private key for Quasar HA mTLS.")
	haTLSServerNameFlag := flag.String("ha-tls-server-name", envOr("HANZO_HA_TLS_SERVER_NAME", ""),
		"optional TLS SNI server name override for Quasar HA endpoints.")
	haRequirePQFlag := flag.Bool("ha-require-pq", envBool("HANZO_HA_REQUIRE_PQ", false),
		"fail closed if Quasar HA TLS is not configured with post-quantum key exchange.")
	haPurePQFlag := flag.Bool("ha-pure-pq", envBool("HANZO_HA_PURE_PQ", false),
		"enforce Pure-PQ TLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA certificates) on Quasar HA endpoints.")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	// Tenant config: when --tenant-config is set, brand + IAM + KMS +
	// MPC + PQ + supportedChains come from the YAML. Otherwise the
	// flag-driven defaults stay in effect (legacy canonical Lux
	// deployment path).
	var tcfg *tenant.Config
	serviceTag := "lux-bridge"
	appName := "lux-bridge"
	if *tenantPath != "" {
		t, err := tenant.Load(*tenantPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "tenant config: %v\n", err)
			os.Exit(1)
		}
		tcfg = t
		serviceTag = t.Brand.Slug
		appName = t.Brand.Slug
		// Apply tenant defaults to flags that the operator did not
		// explicitly pass. The pattern is: flag wins (explicit operator
		// intent), tenant fills missing defaults (declarative deploy).
		applyTenantOverrides(t, cfgPath, addr, mpcURL, mpcOrgID, profileFlag, releasePoolMintNetwork, releasePoolSize)
	}

	logger := luxlog.New("service", serviceTag)

	// Load opt-in Quasar HA single-writer configuration (HANZO_HA_* + CLI flags).
	// When HANZO_HA_ENDPOINTS / --ha-endpoints is unset, the daemon preserves
	// standalone single-replica behavior for local dev and tests.
	haCfg, err := LoadHAConfigFromEnv(os.Getenv, *addr)
	if err != nil {
		logger.Error("invalid Quasar HA config", "err", err)
		os.Exit(1)
	}
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ha-endpoints":
			haCfg.Endpoints = splitCSV(*haEndpointsFlag)
		case "ha-lease-key":
			if strings.TrimSpace(*haLeaseKeyFlag) != "" {
				haCfg.LeaseKey = strings.TrimSpace(*haLeaseKeyFlag)
			}
		case "ha-node-id":
			if strings.TrimSpace(*haNodeIDFlag) != "" {
				haCfg.NodeID = strings.TrimSpace(*haNodeIDFlag)
			}
		case "ha-advertise-addr":
			if strings.TrimSpace(*haAdvertiseAddrFlag) != "" {
				haCfg.AdvertiseAddr = strings.TrimSpace(*haAdvertiseAddrFlag)
			}
		case "ha-lease-ttl":
			haCfg.LeaseTTL = *haLeaseTTLFlag
		case "ha-renew-interval":
			haCfg.RenewInterval = *haRenewIntervalFlag
		case "ha-reconcile-interval":
			haCfg.ReconcileInterval = *haReconcileIntervalFlag
		case "ha-tls-ca":
			haCfg.TLSCA = strings.TrimSpace(*haTLSCAFlag)
		case "ha-tls-cert":
			haCfg.TLSCert = strings.TrimSpace(*haTLSCertFlag)
		case "ha-tls-key":
			haCfg.TLSKey = strings.TrimSpace(*haTLSKeyFlag)
		case "ha-tls-server-name":
			haCfg.TLSServerName = strings.TrimSpace(*haTLSServerNameFlag)
		case "ha-require-pq":
			haCfg.RequirePQ = *haRequirePQFlag
		case "ha-pure-pq":
			haCfg.PurePQ = *haPurePQFlag
			haCfg.purePQSet = true
		}
	})
	if haCfg.Enabled() && haCfg.RenewInterval >= haCfg.LeaseTTL {
		logger.Error("invalid Quasar HA config", "err", fmt.Errorf("ha-renew-interval (%s) must be < ha-lease-ttl (%s)", haCfg.RenewInterval, haCfg.LeaseTTL))
		os.Exit(1)
	}
	if haCfg.ReconcileInterval > haCfg.RenewInterval {
		haCfg.ReconcileInterval = haCfg.RenewInterval
	}

	var (
		haLeaseStore lease.Store
		kineStore    *kine.Store
	)
	if haCfg.Enabled() {
		kineCfg, kerr := BuildKineConfig(haCfg)
		if kerr != nil {
			logger.Error("quasar HA kine TLS/config invalid (fail-closed)", "err", kerr)
			os.Exit(1)
		}
		kineStore = kine.NewStore(kineCfg)
		haLeaseStore = kineStore
		defer kineStore.Close()
		logger.Info("quasar HA single-writer fencing enabled",
			"lease_key", haCfg.LeaseKey,
			"node_id", haCfg.NodeID,
			"advertise_addr", haCfg.AdvertiseAddr,
			"endpoints", len(haCfg.Endpoints),
			"lease_ttl", haCfg.LeaseTTL,
			"renew_interval", haCfg.RenewInterval,
			"pure_pq_tls", kineCfg.PurePQ,
			"require_pq_tls", kineCfg.RequirePQ,
		)
	}

	if tcfg != nil {
		logger.Info("tenant config loaded",
			"path", *tenantPath,
			"brand", tcfg.Brand.Name,
			"slug", tcfg.Brand.Slug,
			"network_id", tcfg.Network.ID,
			"iam_endpoint", tcfg.IAM.Endpoint,
			"kms_endpoint", tcfg.KMS.Endpoint,
			"pq_profile", tcfg.PQProfile,
			"supported_chains", tcfg.SupportedChains,
			"domain", tcfg.Domain,
		)
	}

	// Strict PQ is the unconditional default for Lux, Hanzo, and Zoo
	// (devnet, testnet, mainnet). Classical CGGMP21/FROST adapters exist
	// strictly as opt-in edge adapters for external legacy chains (Ethereum,
	// Base, BSC, Polygon, Arbitrum, Solana, legacy Bitcoin L1).
	profile, err := selectProfile(*profileFlag)
	if err != nil {
		logger.Error("bridge profile invalid", "err", err)
		os.Exit(1)
	}
	if !*allowExternalClassical {
		p := bridge.BridgePQOnlyProfile
		profile = &p
	}
	if err := applyPQProtocolOverride(profile, *pqProtocolFlag); err != nil {
		logger.Error("bridge pq-protocol invalid", "err", err)
		os.Exit(1)
	}
	logger.Info("bridge security posture",
		"name", profile.Name,
		"strict_pq_native", true,
		"post_quantum_end_to_end", profile.IsPostQuantumEndToEnd(),
		"classical_ec_allowed", profile.ClassicalECAllowed(),
		"external_classical_edges", profile.ClassicalECAllowed(),
		"pq_protocol", protocolForLabel(profile),
	)

	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		logger.Error("load config", "err", err, "path", *cfgPath)
		os.Exit(1)
	}

	frontend, err := NewFrontend(cfg, *staticDir, tcfg)
	if err != nil {
		logger.Error("frontend init", "err", err)
		os.Exit(1)
	}

	// Construct the optional BridgeVM client. When --bchain-url is unset
	// the legacy reverse-proxy stays on the swap/quote routes; when set
	// the native handlers in swaps_handler.go run instead.
	var bchainClient *bchain.Client
	if *bchainURL != "" {
		bchainClient = bchain.New(*bchainURL, *bchainTimeout)
		logger.Info("bchain RPC enabled",
			"bridge_rpc", bchainClient.BridgeRPCURL,
			"threshold_rpc", bchainClient.ThresholdRPCURL,
			"timeout", *bchainTimeout,
		)
	}

	// Construct the optional MPC keygen client. When --mpc-url is set,
	// swap creates with use_deposit_address=true mint a chain-appropriate
	// deposit address before forwarding to b-chain. When unset, those
	// requests 503 — surface the missing dep clearly.
	var mchainClient *mchain.Client
	if *mpcURL != "" {
		// Resolve the bearer token: explicit --mpc-token wins; otherwise
		// derive it from the identity file if --mpc-identity-file is set;
		// otherwise leave empty (works only against unauthenticated dev clusters).
		token := *mpcToken
		if token == "" && *mpcIdentityFile != "" {
			identityJSON, err := os.ReadFile(*mpcIdentityFile)
			if err != nil {
				logger.Error("read mpc identity file", "err", err, "path", *mpcIdentityFile)
				os.Exit(1)
			}
			derived, err := mchain.DeriveInternalKey(identityJSON)
			if err != nil {
				logger.Error("derive mpc internal key", "err", err, "path", *mpcIdentityFile)
				os.Exit(1)
			}
			token = derived
			logger.Info("derived mpc bearer token from identity file",
				"path", *mpcIdentityFile,
				"token_prefix", token[:8]+"…",
			)
		}
		mchainClient = mchain.NewAuthed(*mpcURL, token, *mpcOrgID, *mpcTimeout)
		// Wire active bridge PQ posture into mchainClient so keygen and sign
		// requests honor pq-only (fail closed) and pq-hybrid (PQ for native
		// Lux/Hanzo/Zoo, classical strictly on external edges).
		mchainClient.RequirePQ = !profile.ClassicalECAllowed() && profile.IsPostQuantumEndToEnd()
		mchainClient.PQHybrid = profile.ProfileID == uint32(bridge.BridgeProfileIDPQHybrid)
		mchainClient.PQProtocol = protocolForScheme(profile.SourceFinalityScheme)
		if mchainClient.RequirePQ {
			capCtx, capCancel := context.WithTimeout(context.Background(), 15*time.Second)
			capErr := mchainClient.CheckPQCapability(capCtx, mchainClient.PQProtocol)
			capCancel()
			if capErr != nil {
				logger.Error("mpcd cluster lacks required post-quantum capability under pq-only profile (failing closed)",
					"profile", profile.Name,
					"required_protocol", string(mchainClient.PQProtocol),
					"err", capErr,
				)
				os.Exit(1)
			}
		}
		// Dashboard signing — populates the new fields independently
		// of the internal keygen path. Both endpoints can be reached
		// from the same Client; the production deployment will set
		// both, dev-against-mock setups set only one.
		mchainClient.DashboardURL = *mpcDashboardURL
		mchainClient.DashboardToken = *mpcDashboardToken
		mchainClient.DashboardAPIKey = *mpcDashboardAPIKey
		logger.Info("mpc keygen enabled",
			"api_url", mchainClient.APIURL,
			"org_id", mchainClient.OrgID,
			"auth", map[string]bool{"with_token": token != ""},
			"dashboard_url", mchainClient.DashboardURL,
			"dashboard_auth", map[string]bool{
				"bearer":  mchainClient.DashboardToken != "",
				"api_key": mchainClient.DashboardAPIKey != "",
			},
			"timeout", *mpcTimeout,
		)
	}

	// Parse --source-rpc-overrides once and reuse for both the
	// depositcheck client (source-side polling) and the broadcast
	// client (destination-side push) — the two layers commonly share
	// URLs (Lux Testnet RPC is BOTH a source and destination, etc.).
	overrides, err := parseRPCOverrides(*sourceRPCOverrides)
	if err != nil {
		logger.Error("invalid --source-rpc-overrides", "err", err, "value", *sourceRPCOverrides)
		os.Exit(1)
	}
	if len(overrides) > 0 {
		// Log the network names only (URL values may contain API keys).
		keys := make([]string, 0, len(overrides))
		for k := range overrides {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		logger.Info("source RPC overrides applied", "networks", keys)
	}

	// Token registry — drives ERC-20 deposit detection (eth_call
	// balanceOf) AND destination-side tx assembly (transfer() calldata
	// + per-asset decimals). DefaultRegistry seeds the common bridged
	// assets (USDC/USDT/DAI on Ethereum + Sepolia, USDC on Base/Polygon,
	// natives everywhere); operators add custom tokens via a future
	// config-file flag if needed.
	tokenRegistry := tokens.DefaultRegistry()
	cfgTokensAdded := registerConfigTokens(tokenRegistry, cfg.Tokens)
	logger.Info("token registry loaded",
		"size", tokenRegistry.Size(),
		"config_tokens", cfgTokensAdded,
	)

	// Deposit-check client (ops diagnostic + deposit watcher backing).
	// Always-on by default; /v1/bridge/check-deposit is the user-facing
	// endpoint. Uses the package's RPC_URLs table for upstream URLs;
	// --source-rpc-overrides shadows specific networks with custom URLs.
	var depCheckClient *depositcheck.Client
	if !*disableDepositCheck {
		depCheckClient = depositcheck.New(*depCheckTimeout)
		if len(overrides) > 0 {
			depCheckClient.RPCURLOverrides = overrides
		}
		depCheckClient.Tokens = tokenRegistry
		logger.Info("deposit check endpoint enabled",
			"path", "/v1/bridge/check-deposit",
			"timeout", *depCheckTimeout,
		)
	}

	// Native swap CRUD: durable swap store + static price feed.
	// Replaces the legacy app/server Express+Prisma backend for the
	// /v1/bridge/{quote,swaps,swaps/:id,swaps} routes. Per LP-333 +
	// LP-134 the b-chain BridgeVM manages the MPC signer set, not the
	// swap API, so swap state owns its own persistence here.
	//
	// Store selection:
	//   --data-dir empty → InMemoryStore (lossy on restart; dev only)
	//   --data-dir set   → ZapStore on zapdb (Lux-flavored Badger v4)
	var (
		swapStore   SwapStore
		fencedStore *FencedSwapStore
		zapHandle   *ZapStore // for clean shutdown in standalone mode
		storeLabel  string
	)
	if haCfg.Enabled() {
		// In Quasar HA mode, wrap storage behind FencedSwapStore. When --data-dir
		// is set, zapdb stays CLOSED while this replica is warm-standby and is
		// opened exclusively on leader promotion (and closed on demotion after
		// active writer loops drain) to prevent directory-lock contention and
		// split-brain zapdb corruption.
		var initialBackend SwapStore
		if *dataDir == "" {
			initialBackend = NewInMemoryStore()
			storeLabel = "fenced-in-memory"
			logger.Warn("swap store is in-memory — every restart drops in-flight swap state. Set --data-dir for durability.")
		} else {
			storeLabel = "fenced-zapdb"
		}
		fencedStore = NewFencedSwapStore(initialBackend, nil, haCfg.LeaseKey, haCfg.NodeID)
		swapStore = fencedStore
	} else if *dataDir == "" {
		swapStore = NewInMemoryStore()
		storeLabel = "in-memory"
		logger.Warn("swap store is in-memory — every restart drops in-flight swap state. Set --data-dir for durability.")
	} else {
		zs, err := NewZapStore(*dataDir)
		if err != nil {
			logger.Error("open swap store", "err", err, "path", *dataDir)
			os.Exit(1)
		}
		swapStore = zs
		zapHandle = zs
		storeLabel = "zapdb"
	}
	defer func() {
		if fencedStore != nil {
			if err := fencedStore.CloseZapStore(); err != nil {
				logger.Error("fenced swap store close", "err", err)
			}
		}
		if zapHandle != nil {
			if err := zapHandle.Close(); err != nil {
				logger.Error("swap store close", "err", err)
			}
		}
	}()
	// Native swap CRUD. Quotes and authoritative swap state live on
	// the B-Chain (chains/bridgevm); the local swap store is a UX
	// cache. No price feed is wired here — pricing is a chain concern.
	logger.Info("native swap CRUD enabled",
		"store", storeLabel,
		"data_dir", *dataDir,
		"quote_source", "bchain",
	)

	btcRules, err := txassembler.ParseBTCRules(*btcConsensus)
	if err != nil {
		fmt.Fprintf(os.Stderr, "--btc-consensus: %v\n", err)
		os.Exit(1)
	}

	api := NewAPI(cfg, *backend, bchainClient, mchainClient, depCheckClient, swapStore)
	api.SetProfile(profile)
	api.SetBTCRules(btcRules)
	api.SetTokens(tokenRegistry)
	if len(cfg.Markets) > 0 {
		venues, err := newMarkets(cfg.Markets, overrides)
		if err != nil {
			logger.Error("invalid markets config", "err", err)
			os.Exit(1)
		}
		api.SetMarkets(venues)
		for _, m := range cfg.Markets {
			logger.Info("market prices enabled", "network", m.Network, "assets", len(m.Routes))
		}
	}

	// Collect leader-only initialization hooks (executed synchronously at boot
	// in standalone mode, or inside Quasar HA OnPromote once this replica holds
	// the single-writer lease).
	var leaderInitSteps []func(ctx context.Context) error

	// Optional: reconcile the local swap cache against authoritative
	// B-Chain state before serving traffic. Idempotent — operators can
	// run this on every restart without consequence.
	if *resyncSwapsOnBoot {
		if bchainClient == nil {
			logger.Error("--resync-swaps requires --bchain-url (B-Chain RPC is the source of truth)")
			os.Exit(1)
		}
		if haCfg.Enabled() {
			leaderInitSteps = append(leaderInitSteps, func(ctx context.Context) error {
				if err := ResyncSwapsFromChain(ctx, swapStore, bchainClient, logger); err != nil {
					return fmt.Errorf("swap resync: %w", err)
				}
				logger.Info("swap resync complete")
				return nil
			})
		} else {
			if err := ResyncSwapsFromChain(context.Background(), swapStore, bchainClient, logger); err != nil {
				logger.Error("swap resync failed", "err", err)
				os.Exit(1)
			}
			logger.Info("swap resync complete")
		}
	}

	// Per-destination-network release wallets. One MPC wallet per
	// destination chain, minted lazily on first need and reused across
	// every swap to that chain. The operator pre-funds each release
	// wallet's destination-chain address with native gas + bridged
	// liquidity; the signing driver targets THIS wallet (not the
	// per-swap deposit wallet) when producing the release tx, because
	// only this wallet's destination-chain address holds the operator-
	// funded balance the payout needs.
	//
	// Path resolution:
	//   --release-wallets-file set        → use it verbatim
	//   --release-wallets-file unset AND
	//     --data-dir set                  → <data-dir>/release-wallets.json
	//   both unset                        → in-memory (lossy on restart)
	var walletHealthPoller *WalletHealthPoller
	if mchainClient != nil {
		releasePath := *releaseFile
		if releasePath == "" && *dataDir != "" {
			releasePath = filepath.Join(*dataDir, "release-wallets.json")
		}
		releaseStore, err := mchain.NewFileReleaseStore(mchainClient, releasePath)
		if err != nil {
			logger.Error("release wallet store init", "err", err, "path", releasePath)
			os.Exit(1)
		}
		api.SetReleaseStore(releaseStore)
		if releasePath == "" {
			logger.Warn("release wallet store is in-memory — every restart re-mints per-network release wallets; set --release-wallets-file (or --data-dir) for durability")
		} else {
			logger.Info("release wallet store enabled",
				"path", releasePath,
			)
		}

		// Release-wallet health poller: background goroutine that runs a
		// harmless canary sign against every minted release wallet on a
		// timer, so a threshold-MPC key-share desync (see
		// wallet_health_poller.go) surfaces on /metrics before it stalls
		// a real payout. Uses the same client that signs real release
		// txs and the FileReleaseStore to enumerate minted wallets.
		if !*disableWalletHealthPoller {
			walletHealthPoller = NewWalletHealthPoller(mchainClient, releaseStore, *walletHealthPollInterval, logger)
			api.SetWalletHealthPoller(walletHealthPoller)
		}
	} else {
		logger.Info("release wallet store skipped — no --mpc-url configured")
	}

	// Deposit watcher: background goroutine that polls the source chains
	// for confirmed deposits and advances pending swaps. Only meaningful
	// when there's something to check against — disable when no
	// depositcheck client is configured.
	var watcher *DepositWatcher
	if !*disableDepositWatcher && depCheckClient != nil {
		watcher = NewDepositWatcher(swapStore, depCheckClient, *depositWatcherInterval, logger)
	} else if *disableDepositWatcher {
		logger.Info("deposit watcher disabled by --disable-deposit-watcher")
	}

	// Tx assembler: produces wire-correct EVM EIP-155 sighashes for
	// the signing driver to feed to the MPC cluster, then finalizes
	// the signed raw tx for the broadcaster to push.
	//
	// Provider: live JSON-RPC against the destination chain for nonce
	// + gas price. Falls back to txassembler.defaultEndpoints when no
	// override is configured. Operators can shadow specific networks
	// via --source-rpc-overrides (same flag the deposit watcher uses).
	//
	asmProvider := txassembler.NewRPCProvider(overrides, 8*time.Second)
	asm := txassembler.New(asmProvider)
	asm.Tokens = tokenRegistry
	asm.SetNetwork("HANZO_TESTNET", txassembler.PerNetwork{ChainID: big.NewInt(36962), NativeDecimals: 18})
	asm.SetNetwork("HANZO_MAINNET", txassembler.PerNetwork{ChainID: big.NewInt(36963), NativeDecimals: 18})
	configureEVM(asm, cfg.Networks)
	if _, saleAssets, err := configureHanzoSaleFromEnv(asm, logger); err != nil {
		logger.Error("invalid Hanzo sale config", "err", err)
		os.Exit(1)
	} else if len(saleAssets) > 0 {
		api.SetSaleAssets(saleAssets)
	}

	// XRP-side of the assembler. Without an XRPProvider the
	// PreSignXRP path refuses to build — the signing driver short-
	// circuits XRP swaps with a readable LastError. The provider
	// itself is cheap to construct (one http.Client); we always
	// attach it so XRP networks can be added at runtime.
	xrpProv := NewXRPProvider(overrides, 8*time.Second)
	asm.XRP = xrpProv
	asm.SetXRPNetwork("XRP_MAINNET", txassembler.XRPNetwork{LastLedgerWindow: 20})
	asm.SetXRPNetwork("XRP_TESTNET", txassembler.XRPNetwork{LastLedgerWindow: 30})
	logger.Info("tx assembler configured",
		"networks", len(asm.Networks),
		"xrp_networks", len(asm.XRPNetworks),
		"provider", "rpc",
		"mode", "pure_transfer",
	)

	// SOL assembler: counterpart of the EVM assembler for Solana
	// destinations. Each registered network has its own blockhash URL
	// + commitment level. Default to confirmed (fresh, low-risk).
	solAsm := txassembler.NewSOLAssembler()
	// Resolve the blockhash URL: explicit flag wins; otherwise pick
	// the public RPC for whichever network the operator pinned the
	// SOL pool to.
	solBhURL := *solBlockhashURL
	if solBhURL == "" {
		solBhURL = txassembler.SOLDefaultBlockhashURL(*releasePoolMintNetworkSOL)
	}
	for _, net := range []string{"SOLANA_MAINNET", "SOLANA_DEVNET", "SOLANA_TESTNET"} {
		u := solBhURL
		if net != *releasePoolMintNetworkSOL {
			// Other Solana networks get their public RPC default. The
			// override only affects the operator-pinned network.
			u = txassembler.SOLDefaultBlockhashURL(net)
		}
		if u == "" {
			continue
		}
		solAsm.SetNetwork(net, txassembler.SOLNetworkConfig{BlockhashURL: u})
	}
	logger.Info("SOL assembler configured",
		"networks", len(solAsm.Networks),
		"mint_network", *releasePoolMintNetworkSOL,
		"blockhash_url", solBhURL,
	)

	// DOT (substrate) assembler. Per-network params are operator-set
	// hints; the signing driver refreshes spec_version + transaction_version
	// + genesis_hash from the live chain at PreSign time, so a runtime
	// upgrade only needs a YAML update for the CallIndex (which changes
	// only on hard-fork pallet renumbering).
	//
	// CallIndex defaults are conservative:
	//   - balances pallet section: ~5 on Polkadot v9430, ~4 on Westend.
	//   - transfer_keep_alive method: ~3 historically.
	// Operators should re-check on every runtime upgrade — querying
	// /v1/state_getMetadata once and grepping for "transfer_keep_alive"
	// is enough.
	dotAsm := txassembler.NewDOTAssembler()
	dotAsm.SetNetwork("POLKADOT_MAINNET", txassembler.PerDOTNetwork{
		SS58Prefix:         substrate.SS58PolkadotMainnet,
		Decimals:           10,                                         // 1 DOT = 1e10 planck on Polkadot mainnet
		CallIndex:          substrate.CallIndex{Section: 5, Method: 3}, // balances.transfer_keep_alive at the v9430 era
		ExistentialDeposit: big.NewInt(10_000_000_000),                 // 1 DOT — Polkadot mainnet ED
		FeePlanck:          big.NewInt(150_000_000),                    // ~0.015 DOT — conservative ceiling
	})
	dotAsm.SetNetwork("POLKADOT_TESTNET", txassembler.PerDOTNetwork{
		SS58Prefix:         substrate.SS58Generic,                      // Westend uses generic
		Decimals:           12,                                         // Westend = 12 (test version of Polkadot)
		CallIndex:          substrate.CallIndex{Section: 4, Method: 3}, // Westend balances pallet
		ExistentialDeposit: big.NewInt(10_000_000_000),
		FeePlanck:          big.NewInt(150_000_000),
	})
	dotAsm.SetNetwork("KUSAMA_MAINNET", txassembler.PerDOTNetwork{
		SS58Prefix:         substrate.SS58Kusama,
		Decimals:           12,
		CallIndex:          substrate.CallIndex{Section: 4, Method: 3},
		ExistentialDeposit: big.NewInt(333_333_333), // ~1/3000 KSM
		FeePlanck:          big.NewInt(100_000_000),
	})
	dotChainCtx := NewLiveDOTChainContext(overrides, 8*time.Second)
	logger.Info("dot assembler configured",
		"networks", len(dotAsm.Networks),
		"chain_context", "live",
	)

	// TON tx assembler: produces wallet-v4r2 external messages for
	// the signing driver to feed to the MPC Ed25519 quorum, then
	// finalizes the signed BOC for the broadcaster to push to TON
	// Center. Independent of the EVM assembler — different cell
	// schema, different signature scheme, different broadcast wire.
	tonAsm := txassembler.NewTONAssembler()
	logger.Info("ton tx assembler configured",
		"wallet_version", "v4r2",
		"subwallet_id", txassembler.TONSubwalletID,
	)

	// Balance probe: shared by the release-pool low-balance alerter
	// and the signing-driver gas pre-check. One http.Client per
	// process is plenty.
	balanceProbe := NewBalanceProbe(overrides, 8*time.Second)
	// Wire TON balance lookup endpoints + API keys. Operators set
	// these via networks.yaml; the bridge picks them up at startup.
	for _, n := range cfg.Networks {
		if n.Broadcast != nil && n.Broadcast.URL != "" {
			// Translate the sendBoc URL to the corresponding
			// getAddressBalance URL by swapping the path. Both live
			// under the same toncenter base.
			if strings.Contains(n.Broadcast.URL, "/sendBoc") {
				if balanceProbe.TONBalanceURLs == nil {
					balanceProbe.TONBalanceURLs = map[string]string{}
				}
				balanceProbe.TONBalanceURLs[n.InternalName] = strings.Replace(
					n.Broadcast.URL, "/sendBoc", "/getAddressBalance", 1)
			}
		}
		if n.Broadcast != nil && n.Broadcast.APIKey != "" {
			if balanceProbe.TONAPIKeys == nil {
				balanceProbe.TONAPIKeys = map[string]string{}
			}
			balanceProbe.TONAPIKeys[n.InternalName] = n.Broadcast.APIKey
		}
	}

	// Release pool: static set of MPC release wallets the signing
	// driver rotates through, so a single under-funded wallet can't
	// block every subsequent swap. The pool persists across restarts
	// via the SwapStore (zapdb in prod, in-memory in dev).
	//
	// Bootstrap is synchronous on startup — minting a fresh wallet
	// is a ~10s MPC operation, so a pool of 10 takes ~100s at first
	// boot. Subsequent restarts reuse the same wallets and Bootstrap
	// returns immediately. Pool size 0 disables the pool entirely.
	bootstrapOrDefer := func(name string, fn func(context.Context) error) {
		if haCfg.Enabled() {
			leaderInitSteps = append(leaderInitSteps, fn)
			return
		}
		if err := fn(context.Background()); err != nil {
			logger.Error(name+" failed", "err", err)
			os.Exit(1)
		}
	}

	var releasePool *ReleasePool
	if poolStore, ok := swapStore.(ReleasePoolStore); ok && *releasePoolSize > 0 {
		thresholdWei := new(big.Int)
		if _, parseOK := thresholdWei.SetString(*releaseBalanceThresholdWei, 10); !parseOK {
			logger.Error("invalid --release-balance-threshold-wei",
				"value", *releaseBalanceThresholdWei,
			)
			os.Exit(1)
		}
		releasePool = NewReleasePool(poolStore, *releasePoolMintNetwork, logger)
		if thresholdWei.Sign() > 0 {
			releasePool.BalanceThresholdWei = thresholdWei
			releasePool.Probe = balanceProbe
		}
		desiredSize := *releasePoolSize
		mintNet := *releasePoolMintNetwork
		threshStr := thresholdWei.String()
		bootstrapOrDefer("release pool bootstrap", func(parent context.Context) error {
			bootstrapCtx, bootstrapCancel := context.WithTimeout(parent, 5*time.Minute)
			defer bootstrapCancel()
			if err := releasePool.Bootstrap(bootstrapCtx, keygener(mchainClient), desiredSize); err != nil {
				return fmt.Errorf("release pool bootstrap (desired=%d): %w", desiredSize, err)
			}
			logger.Info("release pool ready",
				"size", releasePool.Size(),
				"mint_network", mintNet,
				"balance_threshold_wei", threshStr,
			)
			return nil
		})
	} else if *releasePoolSize > 0 {
		logger.Warn("release pool requested but swap store does not implement ReleasePoolStore",
			"size_requested", *releasePoolSize,
		)
	}

	// BTC release pool. Same shape as the EVM pool but keyed on the
	// BTC family — wallets here are P2WPKH bech32, derived locally
	// from the keygen's ECDSAPubKey. Optional — set
	// --btc-release-pool-size > 0 to enable.
	var btcReleasePool *ReleasePool
	var btcMempoolClient *txassembler.MempoolSpaceClient
	if *btcReleasePoolSize > 0 {
		btcMempoolClient = &txassembler.MempoolSpaceClient{
			MainnetURL: *btcMempoolMainnetURL,
			TestnetURL: *btcMempoolTestnetURL,
			Timeout:    10 * time.Second,
		}
		if poolStore, ok := swapStore.(ReleasePoolStore); ok && mchainClient != nil {
			btcReleasePool = NewReleasePoolForFamily(poolStore, FamilyBTC, *btcReleasePoolMintNetwork, logger)
			if *btcReleaseBalanceThresholdSat > 0 {
				btcReleasePool.BalanceThresholdWei = big.NewInt(*btcReleaseBalanceThresholdSat)
				btcReleasePool.Probe = &BTCBalanceProbeFn{
					Network: *btcReleasePoolMintNetwork,
					Fn: func(ctx context.Context, addr string) (int64, error) {
						return btcMempoolClient.BalanceSat(ctx,
							btcNetworkFromInternalName(*btcReleasePoolMintNetwork), addr)
					},
				}
			}
			desiredSize := *btcReleasePoolSize
			mintNet := *btcReleasePoolMintNetwork
			threshSat := *btcReleaseBalanceThresholdSat
			bootstrapOrDefer("BTC release pool bootstrap", func(parent context.Context) error {
				bootstrapCtx, bootstrapCancel := context.WithTimeout(parent, 5*time.Minute)
				defer bootstrapCancel()
				if err := btcReleasePool.Bootstrap(bootstrapCtx, keygener(mchainClient), desiredSize); err != nil {
					return fmt.Errorf("BTC release pool bootstrap (desired=%d): %w", desiredSize, err)
				}
				logger.Info("BTC release pool ready",
					"size", btcReleasePool.Size(),
					"mint_network", mintNet,
					"balance_threshold_sat", threshSat,
				)
				return nil
			})
		} else {
			logger.Warn("BTC release pool requested but store/mchain unconfigured",
				"size_requested", *btcReleasePoolSize,
				"have_store", swapStore != nil,
				"have_mchain", mchainClient != nil,
			)
		}
	}

	// Multi-family release pool router. Aggregates per-family pools
	// (EVM, BTC, SOL, …) behind a single Acquire(network) entry point
	// that the signing driver uses. Family-namespaced persistence keeps
	// each family's keyspace disjoint so an operator can grow or wipe
	// one family independently of the others.
	releasePoolSet := NewReleasePoolSet(logger)
	if releasePool != nil {
		releasePoolSet.EVM = releasePool
	}
	if btcReleasePool != nil {
		releasePoolSet.BTC = btcReleasePool
	}
	if *releasePoolSizeSOL > 0 && mchainClient != nil {
		if poolStore, ok := swapStore.(ReleasePoolStore); !ok {
			logger.Warn("SOL release pool requested but swap store does not implement ReleasePoolStore",
				"size_requested", *releasePoolSizeSOL,
			)
		} else {
			thresholdLamports := new(big.Int)
			if _, parseOK := thresholdLamports.SetString(*releaseBalanceThresholdLamports, 10); !parseOK {
				logger.Error("invalid --release-balance-threshold-lamports",
					"value", *releaseBalanceThresholdLamports,
				)
				os.Exit(1)
			}
			solPool := NewReleasePoolForFamily(poolStore, FamilySOL, *releasePoolMintNetworkSOL, logger)
			if thresholdLamports.Sign() > 0 {
				solPool.BalanceThresholdWei = thresholdLamports // unit is per-family (lamports for SOL)
				solPool.Probe = balanceProbe
			}
			releasePoolSet.SOL = solPool
			desiredSize := *releasePoolSizeSOL
			mintNet := *releasePoolMintNetworkSOL
			threshStr := thresholdLamports.String()
			bootstrapOrDefer("SOL release pool bootstrap", func(parent context.Context) error {
				bootstrapCtx, bootstrapCancel := context.WithTimeout(parent, 5*time.Minute)
				defer bootstrapCancel()
				if err := solPool.Bootstrap(bootstrapCtx, keygener(mchainClient), desiredSize); err != nil {
					return fmt.Errorf("SOL release pool bootstrap (desired=%d): %w", desiredSize, err)
				}
				logger.Info("SOL release pool ready",
					"size", solPool.Size(),
					"mint_network", mintNet,
					"balance_threshold_lamports", threshStr,
				)
				return nil
			})
		}
	}

	// BTC tx assembler — built unconditionally when BTC release pool
	// is configured, since the signing driver dispatches by family.
	var btcAssembler *txassembler.BTCAssembler
	if btcReleasePool != nil && btcMempoolClient != nil {
		btcAssembler = txassembler.NewBTCAssembler(
			btcNetworkFromInternalName(*btcReleasePoolMintNetwork),
			btcMempoolClient,
			btcMempoolClient,
		)
		btcAssembler.Rules = btcRules
	}

	// Parallel DOT-family pool. Keeps a fresh set of substrate-flavoured
	// release wallets so an operator funds them once (existential deposit
	// + headroom) and DOT swaps rotate through them. Mint network sets
	// the SS58 prefix (mainnet=0, Westend=42, Kusama=2).
	var dotReleasePool *ReleasePool
	if poolStore, ok := swapStore.(ReleasePoolStore); ok && *dotPoolSize > 0 {
		dotThreshold := new(big.Int)
		if _, parseOK := dotThreshold.SetString(*dotPoolThresholdPlanck, 10); !parseOK {
			logger.Error("invalid --release-pool-dot-threshold-planck",
				"value", *dotPoolThresholdPlanck,
			)
			os.Exit(1)
		}
		dotReleasePool = NewReleasePoolForFamily(poolStore, FamilyDOT, *dotPoolMintNetwork, logger)
		if dotThreshold.Sign() > 0 {
			dotReleasePool.BalanceThresholdWei = dotThreshold // planck precision, same semantics
			// No probe — DOT balance shape doesn't match eth_getBalance.
			// The signing-driver's dotGasPrecheck handles the substrate
			// balance check authoritatively.
		}
		releasePoolSet.DOT = dotReleasePool
		desiredSize := *dotPoolSize
		mintNet := *dotPoolMintNetwork
		threshStr := dotThreshold.String()
		bootstrapOrDefer("DOT release pool bootstrap", func(parent context.Context) error {
			bootstrapCtx, bootstrapCancel := context.WithTimeout(parent, 5*time.Minute)
			defer bootstrapCancel()
			if err := dotReleasePool.Bootstrap(bootstrapCtx, keygener(mchainClient), desiredSize); err != nil {
				return fmt.Errorf("DOT release pool bootstrap (desired=%d): %w", desiredSize, err)
			}
			logger.Info("DOT release pool ready",
				"size", dotReleasePool.Size(),
				"mint_network", mintNet,
				"balance_threshold_planck", threshStr,
			)
			return nil
		})
	}

	// XRP-flavored release wallets. Same family-pool shape as BTC/SOL/DOT —
	// XRP needs its own pool because addresses (r-form) don't share an
	// MPC keygen with EVM (eth_address). Pool entries carry the ECDSA
	// pubkey hex so signOneXRP can build the Payment's SigningPubKey.
	// Operators pre-fund each wallet with ≥10 XRP (the AccountRoot
	// reserve) + per-payment fee.
	var xrpReleasePool *ReleasePool
	if *xrpReleasePoolSize > 0 && mchainClient != nil {
		if poolStore, ok := swapStore.(ReleasePoolStore); !ok {
			logger.Warn("XRP release pool requested but swap store does not implement ReleasePoolStore",
				"size_requested", *xrpReleasePoolSize,
			)
		} else {
			xrpReleasePool = NewReleasePoolForFamily(poolStore, FamilyXRP, *xrpReleasePoolMintNetwork, logger)
			if *xrpReleaseBalanceThresholdDrops > 0 {
				xrpReleasePool.BalanceThresholdWei = big.NewInt(*xrpReleaseBalanceThresholdDrops)
				// No probe — XRP balance check happens in signOneXRP's
				// dedicated rippled `account_info` lookup, not via the
				// generic eth_getBalance shape.
			}
			releasePoolSet.XRP = xrpReleasePool
			desiredSize := *xrpReleasePoolSize
			mintNet := *xrpReleasePoolMintNetwork
			threshDrops := *xrpReleaseBalanceThresholdDrops
			bootstrapOrDefer("XRP release pool bootstrap", func(parent context.Context) error {
				bootstrapCtx, bootstrapCancel := context.WithTimeout(parent, 5*time.Minute)
				defer bootstrapCancel()
				if err := xrpReleasePool.Bootstrap(bootstrapCtx, keygener(mchainClient), desiredSize); err != nil {
					return fmt.Errorf("XRP release pool bootstrap (desired=%d): %w", desiredSize, err)
				}
				logger.Info("XRP release pool ready",
					"size", xrpReleasePool.Size(),
					"mint_network", mintNet,
					"balance_threshold_drops", threshDrops,
				)
				return nil
			})
		}
	}

	// Signing driver: background goroutine that drives swaps in
	// bridge_transfer_pending through MPC threshold signing. Requires
	// an mchain client; without one the driver has nothing to call.
	var signer *SigningDriver
	if !*disableSigningDriver && mchainClient != nil {
		signer = NewSigningDriver(swapStore, mchainClient, *signingInterval, logger)
		signer.SetAssembler(asm)       // produces wire-correct EVM txs
		signer.SetSOLAssembler(solAsm) // produces wire-correct SOL txs
		signer.SetDOTAssembler(dotAsm, dotChainCtx)
		signer.SetTONAssembler(tonAsm) // produces TON v4r2 BOCs
		// PoolSet wins when present; the legacy single-pool stays as
		// the fallback for callers that haven't migrated.
		if releasePoolSet != nil {
			signer.SetReleasePoolSet(releasePoolSet)
		}
		if releasePool != nil {
			signer.SetReleasePool(releasePool)
		}
		if dotReleasePool != nil {
			signer.SetDOTReleasePool(dotReleasePool)
		}
		if !*disableGasPrecheck {
			signer.SetGasProbe(balanceProbe)
		}
		if btcReleasePool != nil {
			signer.SetBTCReleasePool(btcReleasePool)
		}
		if btcAssembler != nil {
			signer.SetBTCAssembler(btcAssembler)
		}
		if btcMempoolClient != nil && !*disableGasPrecheck {
			signer.SetBTCBalanceProbe(btcMempoolClient)
		}
		// Wire profile → ProtocolFor. The driver consults this on every
		// signOnCurve call; when it returns a non-default Protocol AND
		// mchain.Client satisfies ProtocolSigner (it does, after
		// z/mchain-protocol-wire), the SignForWalletOnProtocol path
		// activates and the "protocol" hint flows to mpcd's POST body.
		//
		// Wire-level effect:
		//   LuxStrictPQBridgeProfile  → driver sends protocol="pulsar-m-65"
		//   BridgeClassicalCompat     → driver omits protocol field; mpcd
		//                               picks by curve (cggmp21 / frost)
		signer.Profile = profile
		signer.ProtocolFor = profileProtocolFor(profile)
		// Runtime withdrawal kill-switch: re-check the per-token
		// isWithdrawalEnabled gate at sign time against the same parsed
		// Config the create handler + normalizeCurrency use. Flipping
		// isWithdrawalEnabled:false in networks.{env}.yaml stops new
		// signings even for already-created swaps (XRP/BTC/SOL/TON mainnet
		// stay un-payable until an operator explicitly enables them).
		signer.WithdrawalEnabled = cfg.WithdrawalEnabled
		logger.Info("signing driver configured",
			"interval", *signingInterval,
			"assembler", "evm-eip155 + sol-v0 + btc-p2wpkh + substrate-ecdsa",
			"release_pool", releasePool != nil,
			"btc_release_pool", btcReleasePool != nil,
			"btc_assembler", btcAssembler != nil,
			"release_pool_set_sizes", releasePoolSet.FamilySizes(),
			"gas_precheck", !*disableGasPrecheck,
			"protocol_for", protocolForLabel(profile),
		)
	} else if *disableSigningDriver {
		logger.Info("signing driver disabled by --disable-signing-driver")
	}

	// Broadcast driver: final stage of the swap pipeline. Pushes the
	// fully-signed destination-chain raw transaction onto the network's
	// RPC and marks the swap completed. Always-on by default; depends
	// on swap.DestRawTx being populated (which the tx-assembly code
	// will do in a future phase).
	bcastClient := broadcast.New(*broadcastTimeout)
	if len(overrides) > 0 {
		// Reuse the same --source-rpc-overrides for destination
		// broadcasts. Destination URLs typically overlap with source
		// URLs (same Lux testnet RPC is the source for LUX deposits
		// and the destination for LUX releases) so a single flag is
		// the right operator UX.
		bcastClient.RPCURLOverrides = overrides
	}
	// Wire TON broadcast endpoints + API keys from networks.yaml. The
	// broadcast package's default rpcURLs table doesn't include TON
	// (the toncenter gateway requires an API key for production use),
	// so operators MUST opt in here.
	for _, n := range cfg.Networks {
		if n.Broadcast == nil {
			continue
		}
		if n.Broadcast.URL != "" {
			if bcastClient.RPCURLOverrides == nil {
				bcastClient.RPCURLOverrides = map[string]string{}
			}
			bcastClient.RPCURLOverrides[n.InternalName] = n.Broadcast.URL
		}
		if n.Broadcast.APIKey != "" {
			bcastClient.SetTONAPIKey(n.InternalName, n.Broadcast.APIKey)
		}
	}
	var bcastDriver *BroadcastDriver
	if !*disableBroadcastDriver {
		bcastDriver = NewBroadcastDriver(swapStore, bcastClient, *broadcastInterval, logger)
		// In-flight half of the withdrawal kill-switch: hold (never push) an
		// already-signed swap whose destination became withdrawal-disabled.
		bcastDriver.WithdrawalEnabled = cfg.WithdrawalEnabled
		// BTC confirmation gate: releases park in awaiting-confirmation
		// until mined, and stuck ones rebuild at a bumped RBF feerate.
		// The broadcast client doubles as the checker (same mempool.space
		// base URL the tx was posted to).
		if !*disableBTCConfirmGate {
			bcastDriver.SetConfirmer(bcastClient)
			bcastDriver.SetBTCConfirmTimeout(*btcConfirmTimeout)
			logger.Info("btc confirmation gate enabled",
				"timeout", *btcConfirmTimeout,
			)
		}
		api.SetBroadcastDriver(bcastDriver)
		logger.Info("broadcast driver configured",
			"interval", *broadcastInterval,
			"timeout", *broadcastTimeout,
		)
	} else {
		logger.Info("broadcast driver disabled by --disable-broadcast-driver")
	}

	// Refund driver: sweeps a stuck deposit back to the original
	// sender on the SOURCE chain when the destination broadcast leg
	// has been blocked by "insufficient funds" for longer than
	// --refund-after. Reuses the same MPC signer (same threshold key
	// signs both legs), the same assembler instance (Networks map
	// covers both source + destination), and the same broadcast
	// client (rpcURLs covers both directions).
	var refundDriver *RefundDriver
	if !*disableRefundDriver && mchainClient != nil {
		refundDriver = NewRefundDriver(
			swapStore,
			mchainClient,
			bcastClient,
			asm,
			*refundInterval,
			*refundAfter,
			overrides,
			logger,
		)
		logger.Info("refund driver configured",
			"interval", *refundInterval,
			"refund_after", *refundAfter,
		)
	} else if *disableRefundDriver {
		logger.Info("refund driver disabled by --disable-refund-driver")
	} else {
		logger.Info("refund driver skipped (no MPC client configured)")
	}

	// Construct the Quasar HA single-writer coordinator (standalone when
	// HANZO_HA_ENDPOINTS is empty; quorum-fenced on /hanzo/ha/bridge/writer
	// when configured).
	haCoord, err := NewQuasarWriterCoordinator(CoordinatorConfig{
		Enabled:           haCfg.Enabled(),
		Store:             haLeaseStore,
		LeaseKey:          haCfg.LeaseKey,
		Self:              ha.Member{ID: haCfg.NodeID, Addr: haCfg.AdvertiseAddr},
		Peers:             haCfg.Peers,
		LeaseTTL:          haCfg.LeaseTTL,
		RenewInterval:     haCfg.RenewInterval,
		ReconcileInterval: haCfg.ReconcileInterval,
		Logger:            logger,
		OnPromote: func(promoteCtx context.Context, epoch uint64) error {
			if fencedStore != nil && *dataDir != "" {
				if err := fencedStore.OpenZapStore(*dataDir); err != nil {
					return fmt.Errorf("open zapdb on promotion (epoch=%d): %w", epoch, err)
				}
			}
			for _, step := range leaderInitSteps {
				if err := step(promoteCtx); err != nil {
					return err
				}
			}
			return nil
		},
		OnDemote: func(prevEpoch uint64) {
			if fencedStore != nil && *dataDir != "" {
				if err := fencedStore.CloseZapStore(); err != nil {
					logger.Error("close zapdb on demotion", "prev_epoch", prevEpoch, "err", err)
				}
			}
		},
	})
	if err != nil {
		logger.Error("quasar HA coordinator init", "err", err)
		os.Exit(1)
	}
	if fencedStore != nil {
		fencedStore.SetFence(haCoord)
	}
	if haCfg.Enabled() {
		api.SetQuasarHA(haCoord, haCoord)
		if watcher != nil {
			watcher.SetFence(haCoord)
		}
		if signer != nil {
			signer.SetFence(haCoord)
		}
		if bcastDriver != nil {
			bcastDriver.SetFence(haCoord)
		}
		if refundDriver != nil {
			refundDriver.SetFence(haCoord)
		}
	}

	// Register all active writer loops under the coordinator so they run ONLY
	// while this replica holds the active single-writer lease (or immediately
	// in standalone mode).
	if walletHealthPoller != nil {
		haCoord.RegisterWorker("wallet_health_poller", walletHealthPoller.Run)
	}
	if watcher != nil {
		haCoord.RegisterWorker("deposit_watcher", watcher.Run)
	}
	if signer != nil {
		haCoord.RegisterWorker("signing_driver", signer.Run)
	}
	if bcastDriver != nil {
		haCoord.RegisterWorker("broadcast_driver", bcastDriver.Run)
	}
	if refundDriver != nil {
		haCoord.RegisterWorker("refund_driver", refundDriver.Run)
	}

	haCtx, haCancel := context.WithCancel(context.Background())
	haDone := make(chan struct{})
	go func() {
		defer close(haDone)
		_ = haCoord.Run(haCtx)
	}()

	app := zip.New(zip.Config{
		AppName:               appName,
		DisableStartupMessage: true,
	})
	app.Use(middleware.Recover(), middleware.RequestID())

	// Operational liveness (/healthz), readiness (/readyz), and health (/health)
	// endpoints stay at the root and accurately reflect Quasar HA leader vs
	// warm-standby vs quorum-degraded status.
	buildHealthBody := func(statusLabel string, haSt HAStatus) map[string]any {
		body := map[string]any{
			"status":                  statusLabel,
			"ready":                   haSt.Ready,
			"role":                    haSt.Role,
			"version":                 version,
			"backend_proxy":           *backend != "",
			"bchain_rpc":              *bchainURL != "",
			"mpc_keygen":              *mpcURL != "",
			"deposit_check":           !*disableDepositCheck,
			"deposit_watcher":         watcher != nil && watcher.Running(),
			"signing_driver":          signer != nil && signer.Running(),
			"broadcast_driver":        bcastDriver != nil && bcastDriver.Running(),
			"refund_driver":           refundDriver != nil && refundDriver.Running(),
			"profile":                  profile.Name,
			"strict_pq_native":         true,
			"pq_schemes":               []string{"corona", "pulsar", "magnetar"},
			"post_quantum_end_to_end":  profile.IsPostQuantumEndToEnd(),
			"classical_ec_allowed":     profile.ClassicalECAllowed(),
			"external_classical_edges": profile.ClassicalECAllowed(),
			"pq_protocol":              protocolForLabel(profile),
			"ha":                       haSt,
		}
		if watcher != nil {
			body["watcher_stats"] = watcher.Stats()
		}
		if signer != nil {
			body["signing_stats"] = signer.Stats()
		}
		if bcastDriver != nil {
			body["broadcast_stats"] = bcastDriver.Stats()
		}
		if refundDriver != nil {
			body["refund_stats"] = refundDriver.Stats()
		}
		if releasePool != nil {
			body["release_pool"] = map[string]any{
				"size":                        releasePool.Size(),
				"size_xrp":                    releasePool.SizeByFamily("xrp"),
				"size_eth":                    releasePool.SizeByFamily("eth"),
				"mint_network":                *releasePoolMintNetwork,
				"xrp_mint_network":            *xrpReleasePoolMintNetwork,
				"balance_threshold_wei":       *releaseBalanceThresholdWei,
				"xrp_balance_threshold_drops": *xrpReleaseBalanceThresholdDrops,
			}
		}
		if btcReleasePool != nil {
			body["btc_release_pool"] = map[string]any{
				"size":                  btcReleasePool.Size(),
				"mint_network":          *btcReleasePoolMintNetwork,
				"balance_threshold_sat": *btcReleaseBalanceThresholdSat,
				"assembler":             btcAssembler != nil,
			}
		}
		if releasePoolSet != nil && releasePoolSet.Size() > 0 {
			body["release_pool_set"] = map[string]any{
				"family_sizes":                   releasePoolSet.FamilySizes(),
				"sol_mint_network":               *releasePoolMintNetworkSOL,
				"sol_balance_threshold_lamports": *releaseBalanceThresholdLamports,
			}
		}
		return body
	}
	probeHandler := func(kind string) zip.Handler {
		return func(c *zip.Ctx) error {
			haSt := haCoord.Status()
			code, label := probeStatusFor(kind, haSt)
			return c.JSON(code, buildHealthBody(label, haSt))
		}
	}
	registerOperationalProbeRoutes(app, probeHandler("liveness"), probeHandler("readiness"), probeHandler("health"))

	// Public API routes (canonical /v1/bridge/* namespace).
	if *adminRoutes {
		api.EnableAdminRoutes()
		logger.Warn("admin swap routes mounted", "note", "no credential, any swap id; keep this listener off the public edge")
	}
	api.Register(app)

	// SPA + brand assets — install the existing http.Handler as a
	// catch-all so explicit API routes above take precedence and
	// everything else falls through to the React Router fallback
	// inside Frontend. We register `/*` directly rather than
	// `app.Mount("/", frontend)` because Mount expands to `//*`
	// (prefix+"/*"), which Fiber refuses to match against single-
	// segment paths like /envs.js.
	app.Raw(zip.MethodAll, "/*", zip.AdaptNetHTTP(frontend))

	errCh := make(chan error, 2)
	go func() {
		logger.Info("lux-bridge listening",
			"addr", *addr,
			"backend", *backend,
			"networks", len(cfg.Networks),
			"version", version,
		)
		errCh <- app.Listen(*addr)
	}()

	// The operator surface is a second listener, not a route prefix: the
	// edge routes a port, so a port is the thing that can be left unrouted.
	var admin *zip.App
	if *adminAddr != "" {
		admin = zip.New(zip.Config{AppName: appName + "-admin", DisableStartupMessage: true})
		admin.Use(middleware.Recover(), middleware.RequestID())
		api.RegisterAdmin(admin)
		go func() {
			logger.Info("operator surface listening",
				"addr", *adminAddr,
				"swap_mutators", *adminRoutes,
			)
			errCh <- admin.Listen(*adminAddr)
		}()
	} else {
		logger.Info("operator surface not served", "note", "set --admin-addr to expose /metrics, the swap list and the deposit poll on a port the edge does not route")
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-stop:
		logger.Info("shutdown signal received", "signal", sig.String())
	case err := <-errCh:
		if err != nil {
			logger.Error("listen failed", "err", err)
			os.Exit(1)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Stop active writer loops and demote/close zapdb cleanly before exit.
	haCancel()
	select {
	case <-haDone:
	case <-ctx.Done():
		logger.Warn("timed out waiting for Quasar HA coordinator drain")
	}
	if err := app.ShutdownWithContext(ctx); err != nil {
		logger.Error("shutdown", "err", err)
	}
	if admin != nil {
		if err := admin.ShutdownWithContext(ctx); err != nil {
			logger.Error("shutdown operator surface", "err", err)
		}
	}
	logger.Info("shutdown complete")
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

// envOrInt parses an int env var with a fallback. Useful for sizes
// (e.g. --release-pool-size) where 0 is a meaningful value (disabled)
// so we don't want to use envOr-with-strconv-Atoi inline.
func envOrInt(k string, fallback int) int {
	v := os.Getenv(k)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

// envOrInt64 is envOrInt for int64. Used for BTC sat values that
// exceed the 32-bit range on common amounts (1 BTC = 1e8 sat fits,
// but multi-BTC reserve thresholds need int64), and for XRP drops
// thresholds (10 XRP = 10_000_000 drops, comfortably int but the
// Sequence/Fee shape is int64-uniform across the codebase).
func envOrInt64(k string, fallback int64) int64 {
	v := os.Getenv(k)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}

// envBool parses a boolean env var with a fallback.
func envBool(k string, fallback bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return fallback
	}
	switch strings.ToLower(v) {
	case "1", "t", "true", "yes", "y", "on":
		return true
	case "0", "f", "false", "no", "n", "off":
		return false
	}
	return fallback
}

// selectProfile resolves the --profile flag value to a bridge profile
// pointer. Refuses an unknown value rather than silently defaulting:
// an operator who typos the profile name must see the error rather
// than ship under the wrong posture.
func selectProfile(name string) (*bridge.BridgeProfile, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "pq-only", "bridge-pq-only":
		p := bridge.BridgePQOnlyProfile
		return &p, nil
	case "pq-edge", "pq-hybrid", "bridge-pq-edge", "bridge-pq-hybrid":
		p := bridge.BridgePQHybridProfile
		return &p, nil
	case "strict-pq", "lux-strict-pq", "lux-strict-pq-bridge":
		p := bridge.LuxStrictPQBridgeProfile
		return &p, nil
	case "classical-compat", "bridge-classical-compat-unsafe":
		p := bridge.BridgeClassicalCompat
		return &p, nil
	default:
		return nil, fmt.Errorf("unknown bridge profile %q (valid: pq-only, pq-edge, pq-hybrid, strict-pq, classical-compat)", name)
	}
}

// applyPQProtocolOverride lets operators select among the native PQ threshold
// schemes (pulsar-m-65 / pulsar, corona, magnetar) under PQ profiles while
// failing closed on unknown or excluded hybrid schemes (e.g. X-Wing).
func applyPQProtocolOverride(p *bridge.BridgeProfile, override string) error {
	trimmed := strings.ToLower(strings.TrimSpace(override))
	if trimmed == "" || p == nil {
		return nil
	}
	switch trimmed {
	case "pulsar", "pulsar-m-65", "pulsar-65":
		p.SourceFinalityScheme = bridge.SchemePulsarM65
		p.DestFinalityScheme = bridge.SchemePulsarM65
	case "pulsar-m-87":
		p.SourceFinalityScheme = bridge.SchemePulsarM87
		p.DestFinalityScheme = bridge.SchemePulsarM87
	case "corona":
		p.SourceFinalityScheme = bridge.SchemeCorona
		p.DestFinalityScheme = bridge.SchemeCorona
	case "magnetar":
		p.SourceFinalityScheme = bridge.SchemeMagnetar
		p.DestFinalityScheme = bridge.SchemeMagnetar
	default:
		return fmt.Errorf("unsupported BRIDGE_PQ_PROTOCOL %q (valid: pulsar-m-65, pulsar, corona, magnetar; x-wing is excluded from strict-PQ)", override)
	}
	return nil
}

// profileProtocolFor maps the active bridge profile's finality scheme
// to the mchain.Protocol the signing driver requests from mpcd.
//
// The mapping reads SourceFinalityScheme — the protocol that produces
// the source-side attestation, which is also what the bridge daemon
// requests when it asks the cluster to sign a release tx for the
// destination. DestFinalityScheme is the same value for both built-in
// profiles, so a single lookup is enough today; if a future profile
// splits source vs dest the right move is to pass a per-call hint
// (e.g. via a closure that captures the destination chain) rather than
// fan out this function.
//
// Returns mchain.ProtocolDefault for any unknown scheme so the driver
// degrades to mpcd's curve-default rather than failing loudly — an
// unknown scheme on a custom profile is a config issue, not a
// per-swap blocker.
func profileProtocolFor(p *bridge.BridgeProfile) func(mchain.Curve) mchain.Protocol {
	if p == nil {
		return nil
	}
	proto := protocolForScheme(p.SourceFinalityScheme)
	// nil signals the driver to skip the upgrade path entirely; when
	// the profile pins a classical scheme (or an unknown one) there's
	// no reason to override mpcd's curve-default behavior.
	if proto == mchain.ProtocolDefault {
		return nil
	}
	return func(_ mchain.Curve) mchain.Protocol {
		return proto
	}
}

// protocolForScheme is the canonical scheme-string → Protocol mapping.
// Kept separate from profileProtocolFor so tests can pin the table
// directly without constructing a full BridgeProfile.
func protocolForScheme(scheme string) mchain.Protocol {
	switch scheme {
	case bridge.SchemePulsarM65:
		return mchain.ProtocolPulsarM65
	case bridge.SchemePulsarM87:
		return mchain.ProtocolPulsarM87
	case bridge.SchemeCorona:
		return mchain.ProtocolCorona
	case bridge.SchemeMagnetar:
		return mchain.ProtocolMagnetar
	default:
		return mchain.ProtocolDefault
	}
}

// protocolForLabel returns a structured-log-friendly identifier for
// the wire-level protocol the signing driver will request under this
// profile. "default" means "no protocol hint sent; mpcd picks by
// curve" — distinct from a specific PQ protocol name.
func protocolForLabel(p *bridge.BridgeProfile) string {
	if p == nil {
		return "default"
	}
	proto := protocolForScheme(p.SourceFinalityScheme)
	if proto == mchain.ProtocolDefault {
		return "default"
	}
	return string(proto)
}

// registerOperationalRoutes mounts the standard operational liveness/readiness
// probes (/healthz, /readyz, and legacy /health) on the public listener.
func registerOperationalRoutes(app *zip.App, healthHandler zip.Handler) {
	app.Raw("GET", "/healthz", healthHandler)
	app.Raw("GET", "/readyz", healthHandler)
	app.Raw("GET", "/health", healthHandler)
}
