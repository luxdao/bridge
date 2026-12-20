package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"

	"lux.network/bridge/internal/bchain"
	"lux.network/bridge/internal/depositcheck"
	"lux.network/bridge/internal/mchain"
	"lux.network/bridge/internal/txassembler"
	"lux.network/bridge/internal/xrpl"
	"zap-proto.io/zip"
)

// swaps_handler.go wires the native swap CRUD into cmd/bridge.
//
// Architectural truth: the bridge is permissionless and non-custodial.
// Authoritative quote + swap settlement live in chains/bridgevm (the
// B-Chain VM the validator quorum runs collectively). The daemon's
// swap store is a UX cache — see swap_store.go for the contract.
//
// Native handlers:
//   - GET  /v1/bridge/quote          quoteNative         — bchain pass-through (quote_handler.go)
//   - POST /v1/bridge/swaps          swapsCreateNative   — local SwapStore + B-Chain quote snapshot
//   - GET  /v1/bridge/swaps/:id      swapsGetNative      — local SwapStore
//
// Operator surface (API.RegisterAdmin, on its own listener):
//   - GET  /v1/bridge/swaps          swapsListNative     — local SwapStore
//   - POST /v1/bridge/check-deposit  checkDepositNative  — depositcheck
//   - GET  /v1/bridge/info           infoNative          — bchain (signer-set info)
//
// The legacy reverse-proxy still runs only when no SwapStore + bchain
// client are configured.

// Wire contract: the legacy app/server REST shape is preserved so the
// existing TS SDK (pkg/bridge/src/app/lib/bridge-api.ts) works against
// this Go binary without modification.

// =============================================================================
// Wire-shape adapters
// =============================================================================

// serverQuote mirrors `ServerQuote` in pkg/bridge/src/app/lib/bridge-api.ts.
// The TS SDK consumes this shape via `fetchQuoteViaRest`; preserving it
// here means a tenant that flips its `BRIDGE_API_HOST` from the legacy
// Express server to this Go binary needs zero SDK changes.
type serverQuote struct {
	ReceiveAmount    float64 `json:"receive_amount"`
	MinReceiveAmount float64 `json:"min_receive_amount"`
	BlockchainFee    float64 `json:"blockchain_fee"`
	ServiceFee       float64 `json:"service_fee"`
	AvgCompletion    string  `json:"avg_completion_time"`
	TotalFee         float64 `json:"total_fee"`
	TotalFeeInUsd    float64 `json:"total_fee_in_usd"`
	Slippage         float64 `json:"slippage"`
}

// serverSwap mirrors `ServerSwap` in bridge-api.ts. The id + status
// fields are required; deposit_address surfaces the MPC-derived
// hot-wallet address when use_deposit_address=true.
type serverSwap struct {
	ID                 string  `json:"id"`
	Status             string  `json:"status,omitempty"`
	Amount             float64 `json:"amount,omitempty"`
	SourceNetwork      string  `json:"source_network,omitempty"`
	DestinationNetwork string  `json:"destination_network,omitempty"`
	DepositAddress     string  `json:"deposit_address,omitempty"`
	AppName            string  `json:"app_name,omitempty"`
	// ReleaseAddress is the destination-network MPC address from which
	// the bridge will pay the user. Surfaced for operator diagnostics
	// (e.g. faucet/funder dashboards) and for the SDK to display the
	// "paid from" leg of the release tx. Empty for swaps created
	// before the release-wallet split landed.
	ReleaseAddress string `json:"release_address,omitempty"`
	// ReceiveAmount is the destination-asset amount the bridge
	// committed to delivering at create time (snapshot from the
	// B-Chain quote engine). The signing driver scales the release tx
	// value to match. Surfaced so the SDK + ops tooling can compare
	// committed vs delivered amounts after the destination tx lands.
	ReceiveAmount float64 `json:"receive_amount,omitempty"`
	Signature     string  `json:"signature,omitempty"`
	SourceTxHash  string  `json:"source_tx_hash,omitempty"`
	DestTxHash    string  `json:"dest_tx_hash,omitempty"`
	// DestRawTx is the wire-ready signed destination tx. Surfaced
	// for operator diagnostics — useful for decoding the tx fields
	// and verifying ECDSA recovery against the expected sender when
	// a destination chain rejects with "invalid sender".
	DestRawTx string `json:"dest_raw_tx,omitempty"`
	// LastError is the most-recent transient driver error. The swap
	// is still progressing (the drivers retry); the UI uses this to
	// tell the user what's blocking — e.g. "insufficient funds for
	// gas" before they sit through a 5-minute spinner.
	LastError string `json:"last_error,omitempty"`
	// RefundTxHash is the source-chain tx hash of the refund sweep
	// once the refund driver lands it. Populated together with
	// status=refunded.
	RefundTxHash string `json:"refund_tx_hash,omitempty"`
}

// createSwapReq mirrors the POST body sent by the TS SDK
// (`bridge-api.ts::createSwapViaRest`). Snake-case JSON tags.
type createSwapReq struct {
	Amount             float64 `json:"amount"`
	SourceNetwork      string  `json:"source_network"`
	SourceAsset        string  `json:"source_asset"`
	DestinationNetwork string  `json:"destination_network"`
	DestinationAsset   string  `json:"destination_asset"`
	DestinationAddress string  `json:"destination_address"`
	// DestinationTag is the optional XRP destination tag. Accepted as a
	// wider int64 so a negative or out-of-uint32-range value is rejected
	// at the boundary with a clear error rather than failing JSON
	// unmarshal opaquely; narrowed to uint32 after validation.
	DestinationTag    *int64 `json:"destination_tag,omitempty"`
	Sender            string `json:"sender,omitempty"`
	SourceTxHash      string `json:"source_tx_hash,omitempty"`
	Refuel            bool   `json:"refuel"`
	UseDepositAddress bool   `json:"use_deposit_address"`
	UseTeleporter     bool   `json:"use_teleporter"`
	AppName           string `json:"app_name"`
}

// envelope is the canonical `{data: ...}` wrapper the legacy server
// emits and the TS SDK unwraps.
type envelope struct {
	Data any `json:"data"`
}

// =============================================================================
// Native handlers (bchain-backed)
// =============================================================================
//
// quoteNative lives in quote_handler.go — thin REST → JSON-RPC
// pass-through to the B-Chain VM's authoritative quote engine.

// swapsCreateNative answers POST /v1/bridge/swaps by:
//  1. Validating the request.
//  2. (Optional) minting an MPC-derived deposit address via
//     mchain.KeygenForDeposit when use_deposit_address=true.
//  3. Persisting the swap natively in the SwapStore (no b-chain call —
//     BridgeVM is the LP-333 signer-set manager, not a swap API).
//  4. Returning the legacy ServerSwap envelope so the TS SDK works unchanged.
//
// State machine: new swaps start at SwapStatusUserDepositPending. A
// future deposit-watcher will advance them through bridge_transfer_pending
// → signing → broadcasting → completed.
//
// Legacy POST body fields use_teleporter, app_name, cosigners are
// accepted (so the TS SDK works unchanged) but NOT acted on — the
// MPC pipeline supersedes the teleporter dispatch (see
// architecture_mpc_vs_teleporter memory).
// requireWriterLeader fails closed with 503 Service Unavailable when Quasar HA
// is wired and this replica does not currently hold the active single-writer
// lease. When authorized, it returns a context stamped with the active
// monotonic fencing epoch.
func (a *API) requireWriterLeader(c *zip.Ctx) (context.Context, bool, error) {
	if a.writerFence == nil {
		return c.Context(), true, nil
	}
	epoch, ok := a.writerFence.FencingToken()
	if !ok {
		return nil, false, a.notLeaderResponse(c)
	}
	return WithFencingEpoch(c.Context(), epoch), true, nil
}

func (a *API) notLeaderResponse(c *zip.Ctx) error {
	payload := map[string]any{
		"error":  "not_leader",
		"detail": "bridge replica is not the active Quasar single-writer leader",
	}
	if a.haStatus != nil {
		st := a.haStatus.Status()
		payload["role"] = st.Role
		payload["epoch"] = st.Epoch
		payload["quorum_degraded"] = st.QuorumDegraded
		if st.LeaderID != "" {
			payload["leader_id"] = st.LeaderID
		}
		if st.LeaderAddr != "" {
			payload["leader_addr"] = st.LeaderAddr
		}
	}
	return c.JSON(http.StatusServiceUnavailable, payload)
}

func (a *API) swapsCreateNative(c *zip.Ctx) error {
	writeCtx, ok, err := a.requireWriterLeader(c)
	if !ok {
		return err
	}
	var req createSwapReq
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "bad_request",
			"detail": err.Error(),
		})
	}
	if req.SourceNetwork == "" || req.DestinationNetwork == "" || req.DestinationAddress == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "missing_params",
			"detail": "required: source_network, destination_network, destination_address",
		})
	}
	if req.Amount <= 0 {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "bad_amount",
			"detail": "amount must be > 0",
		})
	}
	// Both legs must name an asset the bridge has on that network. The
	// deposit check reads the balance of the registered asset and the
	// release pays the registered asset; a name the registry lacks would be
	// priced as whatever it spells and settled as something else.
	if detail := a.unknownAsset(req.SourceNetwork, req.SourceAsset, req.DestinationNetwork, req.DestinationAsset); detail != "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "unknown_asset",
			"detail": detail,
		})
	}

	// Authoritative deposit/withdrawal gate. The per-token
	// isDepositEnabled / isWithdrawalEnabled flags in
	// networks.{env}.yaml are otherwise only cosmetic — normalizeCurrency
	// reads isWithdrawalEnabled to shape the SPA's /currencies list, but
	// it gates NOTHING in the swap pipeline. Enforce both legs here so a
	// direct API caller can't bypass the SPA to deposit on a gated source
	// or get a payout on a gated destination (XRP/BTC/SOL/TON on mainnet).
	// Reject BEFORE the quote snapshot / deposit-address keygen below. The
	// signing driver re-checks withdrawal as a runtime kill-switch
	// (signing_driver.go signOne). Same Config accessor + default-on
	// policy normalizeCurrency uses — no second config source.
	if !a.cfg.DepositEnabled(req.SourceNetwork, req.SourceAsset) {
		return c.JSON(http.StatusForbidden, map[string]string{
			"error":  "deposit_disabled",
			"detail": fmt.Sprintf("deposit_disabled: %s on %s", req.SourceAsset, req.SourceNetwork),
		})
	}
	if !a.cfg.WithdrawalEnabled(req.DestinationNetwork, req.DestinationAsset) {
		return c.JSON(http.StatusForbidden, map[string]string{
			"error":  "withdrawal_disabled",
			"detail": fmt.Sprintf("withdrawal_disabled: %s on %s", req.DestinationAsset, req.DestinationNetwork),
		})
	}

	// Destination safety for XRP — validate at the API boundary so a bad
	// destination fails fast here instead of stalling the swap until its
	// expiry. Gated to XRP-family destinations (other chains have their
	// own address shapes). Rejects X-addresses (which embed a tag the
	// bridge can't honor through its separate DestinationTag field) and
	// validates the classic r-address. See xrpl.ValidateDestination.
	if isFamily(req.DestinationNetwork, mchain.AddressTypeXRP) {
		if err := xrpl.ValidateDestination(req.DestinationAddress); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error":  "bad_destination",
				"detail": err.Error(),
			})
		}
	}

	// Bitcoin destinations get the check the release assembler will apply:
	// the address must decode for the network and name an output type
	// consensus enforces there. A release that cannot be built is refused
	// here, before the user deposits.
	if isBTCNetwork(req.DestinationNetwork) {
		if _, err := a.btcRules.Destination(btcNetworkFromInternalName(req.DestinationNetwork), req.DestinationAddress); err != nil {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error":  "bad_destination",
				"detail": err.Error(),
			})
		}
	}

	// Destination tag (optional; XRP-only in practice). XRPL's
	// DestinationTag is a uint32 — reject anything outside [0, 2^32-1]
	// with a clear error and narrow to the domain type for storage.
	var destTag *uint32
	if req.DestinationTag != nil {
		t := *req.DestinationTag
		if t < 0 || t > math.MaxUint32 {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error":  "bad_destination_tag",
				"detail": "destination_tag must be in [0, 4294967295]",
			})
		}
		v := uint32(t)
		destTag = &v
	}

	// Step 0 — snapshot the quote.
	//
	// The quote is what the release will pay: the signing driver sends
	// ReceiveAmount of the destination asset and nothing else. A swap with
	// no quote has no amount to pay, so it is refused here, before the user
	// deposits, rather than created and paid out at the deposited number of
	// units in a different asset.
	var quote serverQuote
	if a.bchain != nil {
		est, err := a.bchain.EstimateFee(c.Context(), bchain.EstimateFeeParams{
			SourceChain: req.SourceNetwork,
			DestChain:   req.DestinationNetwork,
			SourceAsset: req.SourceAsset,
			DestAsset:   req.DestinationAsset,
			Amount:      strconv.FormatFloat(req.Amount, 'f', -1, 64),
			Refuel:      req.Refuel,
		})
		if err != nil {
			return rpcErrToHTTP(c, err, "estimateFee")
		}
		quote = feeEstimateToServerQuote(est)
	} else if q, ok := a.prices.standaloneQuote(c.Context(), req.SourceAsset, req.DestinationAsset, req.Amount); ok {
		quote = q
	}
	if !(quote.ReceiveAmount > 0) {
		return c.JSON(http.StatusServiceUnavailable, map[string]string{
			"error":  "price_unknown",
			"detail": fmt.Sprintf("no price for %s to %s", req.SourceAsset, req.DestinationAsset),
		})
	}
	// A Bitcoin output below the dust threshold is not relayed.
	if isBTCNetwork(req.DestinationNetwork) {
		if sats, ok := btcSats(quote.ReceiveAmount); !ok || sats < txassembler.BTCDustSat {
			return c.JSON(http.StatusBadRequest, map[string]string{
				"error":  "bad_amount",
				"detail": fmt.Sprintf("amount received must be at least %d sat", txassembler.BTCDustSat),
			})
		}
	}

	// Step 0 — enforce active bridge security profile (HIP-0103 / LP-4015).
	// Under BRIDGE_PROFILE=pq-only, routes touching external classical chains
	// (Ethereum, Base, BSC, Polygon, Bitcoin, Solana) fail closed with 403.
	if a.profile != nil {
		if err := a.profile.ValidateRoute(req.SourceNetwork, req.DestinationNetwork); err != nil {
			return c.JSON(http.StatusForbidden, map[string]string{
				"error":  "profile_forbidden",
				"detail": err.Error(),
			})
		}
	}

	// Step 1 — optional MPC keygen for the deposit address.
	var depositWallet *mchain.Wallet
	if req.UseDepositAddress {
		if a.mchain == nil {
			return c.JSON(http.StatusServiceUnavailable, map[string]string{
				"error":  "mpc_unavailable",
				"detail": "use_deposit_address=true requires --mpc-url; configure the MPC keygen URL or set use_deposit_address=false",
			})
		}
		w, err := a.mchain.KeygenForDeposit(c.Context(), req.SourceNetwork)
		if err != nil {
			return mpcErrToHTTP(c, err, "createSwap")
		}
		depositWallet = w
	}

	// Step 1b — resolve the destination-side release wallet.
	//
	// Release wallets are long-lived (one per destination network) and
	// pay out from operator-funded liquidity. Unlike the deposit
	// wallet — which is a fresh per-swap keygen — the release wallet
	// is reused across every swap to the same destination network. The
	// store's GetOrCreate mints on first use and caches thereafter, so
	// at most one keygen per network for the lifetime of the bridge
	// process (persisted across restarts when --release-wallets-file
	// is set).
	//
	// Skipped when the release store isn't configured. The signing
	// driver's resolveReleaseSigning() falls back to the deposit
	// wallet in that case — preserves the legacy path so an operator
	// who hasn't migrated their config yet sees the old behavior
	// (which still works for any destination address the operator
	// pre-funded out of band) rather than a hard failure.
	var releaseWallet *mchain.Wallet
	if req.UseDepositAddress && a.releaseStore != nil {
		rw, err := a.releaseStore.GetOrCreate(c.Context(), req.DestinationNetwork)
		if err != nil {
			return mpcErrToHTTP(c, err, "createSwap_release")
		}
		releaseWallet = rw
	}

	// Step 2 — persist the swap. ID is assigned by the store.
	sender := req.Sender
	if sender == "" {
		sender = req.DestinationAddress
	}
	swap := &Swap{
		Status:             SwapStatusUserDepositPending,
		Amount:             req.Amount,
		SourceNetwork:      req.SourceNetwork,
		SourceAsset:        req.SourceAsset,
		DestinationNetwork: req.DestinationNetwork,
		DestinationAsset:   req.DestinationAsset,
		DestinationAddress: req.DestinationAddress,
		DestinationTag:     destTag,
		Sender:             sender,
		SourceTxHash:       req.SourceTxHash,
		Refuel:             req.Refuel,
		UseDepositAddress:  req.UseDepositAddress,
		UseTeleporter:      false, // teleporter dispatch is off the happy path per architecture_mpc_vs_teleporter
		AppName:            req.AppName,
	}
	if depositWallet != nil {
		swap.DepositAddress = depositWallet.LegacyDepositString()
	}
	if releaseWallet != nil {
		swap.ReleaseWalletID = releaseWallet.Name
		swap.ReleaseAddress = releaseWallet.Address
	}
	swap.ReceiveAmount = quote.ReceiveAmount
	swap.MinReceiveAmount = quote.MinReceiveAmount
	swap.ServiceFee = quote.ServiceFee
	if err := a.store.Create(writeCtx, swap); err != nil {
		if errors.Is(err, ErrNotWriterLeader) || errors.Is(err, ErrStaleFencingEpoch) {
			return a.notLeaderResponse(c)
		}
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error":  "store_failed",
			"detail": err.Error(),
		})
	}
	return c.JSON(http.StatusOK, envelope{Data: swapToServerShape(swap)})
}

// swapsListNative answers GET /v1/bridge/swaps?status=…&source_network=…&limit=…
// with a paginated, newest-first list of swaps from the store.
func (a *API) swapsListNative(c *zip.Ctx) error {
	filter := SwapFilter{
		Status:        SwapStatus(c.Query("status")),
		SourceNetwork: c.Query("source_network"),
	}
	if lim := c.Query("limit"); lim != "" {
		if n, err := strconv.Atoi(lim); err == nil && n > 0 {
			filter.Limit = n
		}
	}
	swaps, err := a.store.List(c.Context(), filter)
	if err != nil {
		if errors.Is(err, ErrNotWriterLeader) || errors.Is(err, ErrStaleFencingEpoch) {
			return a.notLeaderResponse(c)
		}
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error":  "store_failed",
			"detail": err.Error(),
		})
	}
	out := make([]serverSwap, 0, len(swaps))
	for _, sw := range swaps {
		out = append(out, swapToOperatorShape(sw))
	}
	return c.JSON(http.StatusOK, envelope{Data: out})
}

// swapToServerShape collapses the internal Swap into the legacy
// ServerSwap envelope the TS SDK consumes: what the swap is doing and
// where its money went. The MPC signature and the signed destination tx
// are omitted — a swap id is enough to ask for a swap, and it should not
// be enough to read the material the signing cluster minted for it.
func swapToServerShape(sw *Swap) serverSwap {
	return serverSwap{
		ID:                 sw.ID,
		Status:             string(sw.Status),
		Amount:             sw.Amount,
		SourceNetwork:      sw.SourceNetwork,
		DestinationNetwork: sw.DestinationNetwork,
		DepositAddress:     sw.DepositAddress,
		AppName:            sw.AppName,
		ReleaseAddress:     sw.ReleaseAddress,
		ReceiveAmount:      sw.ReceiveAmount,
		SourceTxHash:       sw.SourceTxHash,
		DestTxHash:         sw.DestTxHash,
		LastError:          sw.LastError,
		RefundTxHash:       sw.RefundTxHash,
	}
}

// swapToOperatorShape is the same envelope with the signature and the
// signed destination tx filled in. Decoding the raw tx and recovering the
// sender is how a "invalid sender" reject from a destination chain gets
// diagnosed, so the fields exist — on the operator surface only
// (API.RegisterAdmin).
func swapToOperatorShape(sw *Swap) serverSwap {
	s := swapToServerShape(sw)
	s.Signature = sw.Signature
	s.DestRawTx = sw.DestRawTx
	return s
}

// =============================================================================
// Deposit check (ops diagnostic)
// =============================================================================

// checkDepositReq is the POST body for /v1/bridge/check-deposit.
type checkDepositReq struct {
	Network string  `json:"network"`
	Address string  `json:"address"`
	Asset   string  `json:"asset"`
	Amount  float64 `json:"amount"`
}

// checkDepositNative answers POST /v1/bridge/check-deposit with a
// confirmed/not-confirmed verdict from the source-chain RPC. Useful
// for ops + monitoring; NOT a substitute for BridgeVM's own watcher.
//
// Response shape:
//
//	{"confirmed": bool, "network": string, "address": string,
//	 "asset": string, "required_amount": number}
//
// Errors (4xx/5xx): {"error": "...", "detail": "..."}.
func (a *API) checkDepositNative(c *zip.Ctx) error {
	var req checkDepositReq
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "bad_request",
			"detail": err.Error(),
		})
	}
	if req.Network == "" || req.Address == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "missing_params",
			"detail": "required: network, address",
		})
	}
	if req.Amount < 0 {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "bad_amount",
			"detail": "amount must be >= 0",
		})
	}

	confirmed, err := a.depcheck.Check(c.Context(), depositcheck.CheckParams{
		NetworkInternalName: req.Network,
		Address:             req.Address,
		Asset:               req.Asset,
		RequiredAmount:      req.Amount,
	})
	if err != nil {
		// Unsupported network / substrate-not-implemented → 501; all
		// other errors → 502 (the SDK can distinguish "wrong call"
		// from "transient upstream failure").
		if errors.Is(err, depositcheck.ErrUnsupportedNetwork) ||
			errors.Is(err, depositcheck.ErrSubstrateNotImplemented) {
			return c.JSON(http.StatusNotImplemented, map[string]string{
				"error":  "unsupported_network",
				"detail": err.Error(),
			})
		}
		return c.JSON(http.StatusBadGateway, map[string]string{
			"error":  "upstream_failed",
			"detail": err.Error(),
		})
	}
	return c.JSON(http.StatusOK, map[string]any{
		"confirmed":       confirmed,
		"network":         req.Network,
		"address":         req.Address,
		"asset":           req.Asset,
		"required_amount": req.Amount,
	})
}

// mpcErrToHTTP maps an mchain error to an HTTP envelope similar to
// rpcErrToHTTP but with mpc-specific framing so SDK callers can
// distinguish keygen failures from bchain failures.
func mpcErrToHTTP(c *zip.Ctx, err error, op string) error {
	// ErrSubstrateNotImplemented → 501 so the SDK distinguishes "not
	// supported" from "transient failure".
	if errors.Is(err, mchain.ErrSubstrateNotImplemented) {
		return c.JSON(http.StatusNotImplemented, map[string]string{
			"error":  op + "_unsupported_chain",
			"detail": err.Error(),
		})
	}
	var mpcErr *mchain.MPCError
	if errors.As(err, &mpcErr) {
		status := mpcErr.HTTPStatus
		if status == 0 {
			status = http.StatusBadGateway
		}
		return c.JSON(status, map[string]string{
			"error":  op + "_keygen_failed",
			"detail": mpcErr.Message,
		})
	}
	return c.JSON(http.StatusBadGateway, map[string]string{
		"error":  op + "_keygen_failed",
		"detail": err.Error(),
	})
}

// adminInjectRawTxReq is the body for POST /admin/swaps/:id/inject-raw-tx.
type adminInjectRawTxReq struct {
	DestRawTx string `json:"dest_raw_tx"`
}

// swapsInjectRawTxNative answers POST /admin/swaps/:id/inject-raw-tx
// by writing a caller-supplied DestRawTx into the swap and advancing
// status to broadcasting. Used when the bridge's signing driver
// can't be re-run (e.g. mpcd refuses a duplicate sign request), but
// the operator has already derived a valid signed raw tx out of
// band — for example, by canonicalizing a previously-emitted high-s
// signature to its low-s equivalent.
//
// Operator-only; do not expose externally.
func (a *API) swapsInjectRawTxNative(c *zip.Ctx) error {
	writeCtx, ok, err := a.requireWriterLeader(c)
	if !ok {
		return err
	}
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "missing_id"})
	}
	var req adminInjectRawTxReq
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "bad_request", "detail": err.Error()})
	}
	if req.DestRawTx == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "dest_raw_tx required"})
	}
	// The withdrawal gate applies to operator inject too: a disabled destination
	// must not be force-broadcast past the kill-switch (red MEDIUM — inject
	// jumps straight to broadcasting, otherwise bypassing the signing-driver gate).
	cur, gerr := a.store.Get(writeCtx, id)
	if gerr != nil {
		if errors.Is(gerr, ErrSwapNotFound) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "not_found"})
		}
		if errors.Is(gerr, ErrNotWriterLeader) || errors.Is(gerr, ErrStaleFencingEpoch) {
			return a.notLeaderResponse(c)
		}
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": gerr.Error()})
	}
	if !a.cfg.WithdrawalEnabled(cur.DestinationNetwork, cur.DestinationAsset) {
		return c.JSON(http.StatusForbidden, map[string]string{
			"error":  "withdrawal_disabled",
			"detail": "withdrawal_disabled: " + cur.DestinationAsset + " on " + cur.DestinationNetwork,
		})
	}
	sw, err := a.store.Patch(writeCtx, id, func(s *Swap) {
		s.DestRawTx = req.DestRawTx
		s.DestTxHash = ""
		// These bytes were not built here, so the recorded inputs no
		// longer describe the swap's latest release. Without them a BTC
		// swap is never re-signed (see Swap.ReleaseInputs); its earlier
		// releases stay in DestTxHashes and are still watched.
		s.ReleaseInputs = nil
		s.Status = SwapStatusBroadcasting
	})
	if err != nil {
		if errors.Is(err, ErrSwapNotFound) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "not_found"})
		}
		if errors.Is(err, ErrNotWriterLeader) || errors.Is(err, ErrStaleFencingEpoch) {
			return a.notLeaderResponse(c)
		}
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	return c.JSON(http.StatusOK, envelope{Data: swapToServerShape(sw)})
}

// swapsResetNative answers POST /admin/swaps/:id/reset by clearing
// the swap's Signature, MPCSessionID, DestRawTx, and DestTxHash and
// transitioning Status back to bridge_transfer_pending. The signing
// driver will then re-mint the signature on the next tick. Useful
// when the destination chain rejected a previously-built raw tx
// (e.g. EIP-2 high-s canonicalization changed) and you want to
// force a re-sign without recreating the swap from scratch.
//
// This is an operator-only endpoint — it has no auth and is intended
// for local debugging. Do not expose externally.
func (a *API) swapsResetNative(c *zip.Ctx) error {
	writeCtx, ok, err := a.requireWriterLeader(c)
	if !ok {
		return err
	}
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "missing_id"})
	}
	sw, err := a.store.Patch(writeCtx, id, func(s *Swap) {
		s.Status = SwapStatusBridgeTransferPending
		s.Signature = ""
		s.MPCSessionID = ""
		s.DestRawTx = ""
		s.DestTxHash = ""
	})
	if err != nil {
		if errors.Is(err, ErrSwapNotFound) {
			return c.JSON(http.StatusNotFound, map[string]string{"error": "not_found"})
		}
		if errors.Is(err, ErrNotWriterLeader) || errors.Is(err, ErrStaleFencingEpoch) {
			return a.notLeaderResponse(c)
		}
		return c.JSON(http.StatusInternalServerError, map[string]string{"error": err.Error()})
	}
	return c.JSON(http.StatusOK, envelope{Data: swapToServerShape(sw)})
}

// swapsGetNative answers GET /v1/bridge/swaps/:id from the swap store.
func (a *API) swapsGetNative(c *zip.Ctx) error {
	id := c.Param("id")
	if id == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{
			"error":  "missing_id",
			"detail": "GET /v1/bridge/swaps/:id requires a swap id",
		})
	}
	sw, err := a.store.Get(c.Context(), id)
	if err != nil {
		if errors.Is(err, ErrSwapNotFound) {
			return c.JSON(http.StatusNotFound, map[string]string{
				"error":  "not_found",
				"detail": "no swap with id " + id,
			})
		}
		if errors.Is(err, ErrNotWriterLeader) || errors.Is(err, ErrStaleFencingEpoch) {
			return a.notLeaderResponse(c)
		}
		return c.JSON(http.StatusInternalServerError, map[string]string{
			"error":  "store_failed",
			"detail": err.Error(),
		})
	}
	return c.JSON(http.StatusOK, envelope{Data: swapToServerShape(sw)})
}

// rpcErrToHTTP maps a bchain.RPCError to an HTTP status + JSON envelope
// that matches what the legacy Express server emitted (preserves the
// TS SDK's existing error-handling assumptions in BridgeApiError).
func rpcErrToHTTP(c *zip.Ctx, err error, op string) error {
	if rpcErr, ok := err.(*bchain.RPCError); ok {
		status := rpcErr.HTTPStatus
		if status == 0 {
			// JSON-RPC error without HTTP context — surface as 502 so the
			// SDK can distinguish from validation 4xx.
			status = http.StatusBadGateway
		}
		return c.JSON(status, map[string]any{
			"error":  fmt.Sprintf("%s_failed", op),
			"code":   rpcErr.Code,
			"detail": rpcErr.Message,
		})
	}
	return c.JSON(http.StatusBadGateway, map[string]string{
		"error":  fmt.Sprintf("%s_failed", op),
		"detail": err.Error(),
	})
}
