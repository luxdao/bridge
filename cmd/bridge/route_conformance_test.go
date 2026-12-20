package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lux.network/bridge/internal/bchain"
	"lux.network/bridge/internal/depositcheck"
	"zap-proto.io/zip"
	"zap-proto.io/zip/middleware"
)

// TestBridgeCanonicalV1Namespace enforces the canonical /v1/<svc>/<operation>
// namespace by inspecting registered routes directly on the zip router across
// every deployment mode and listener:
//
//   - Canonical first-party API surface: /v1/bridge/*
//   - Operational endpoints: /healthz, /readyz, /health, /metrics
//   - Explicitly allowlisted Wave 1 zero-downtime transition compatibility
//     adapters (scheduled for Wave 3 retirement to 410 Gone), each of which
//     MUST delegate to its canonical /v1/bridge/* handler and emit RFC 8594
//     Deprecation + Link rel="successor-version" headers.
//   - Operator-only swap mutators (/admin/swaps/:id/*), allowed ONLY on the
//     non-public admin listener when --admin-routes is explicitly enabled.
//
// Any new or unallowlisted route outside /v1/bridge/* (including /v1/secrets/*
// or any unapproved /api/* route) fails CI immediately.
func TestBridgeCanonicalV1Namespace(t *testing.T) {
	allowedOperational := map[string]bool{
		"/healthz": true,
		"/readyz":  true,
		"/health":  true,
		"/metrics": true,
	}

	// Wave 1 zero-downtime transition compatibility adapters -> canonical successor.
	// Scheduled for removal (410 Gone) in Wave 3 once external callers finish migrating.
	allowedWave1PublicCompat := map[string]string{
		"/api/networks":        "/v1/bridge/networks",
		"/api/tokens":          "/v1/bridge/tokens",
		"/api/exchanges":       "/v1/bridge/exchanges",
		"/api/limits":          "/v1/bridge/limits",
		"/api/quote":           "/v1/bridge/quote",
		"/api/swaps":           "/v1/bridge/swaps",
		"/api/swaps/:id":       "/v1/bridge/swaps/:id",
		"/api/swaps/+":         "/v1/bridge/swaps/+",
		"/api/swaps/mpcsign/+": "/v1/bridge/swaps/mpcsign/+",
	}
	allowedWave1AdminCompat := map[string]string{
		"/api/swaps":           "/v1/bridge/swaps",
		"/api/swaps/mpcsign/+": "/v1/bridge/swaps/mpcsign/+",
	}
	allowedOperatorAdmin := map[string]bool{
		"/admin/swaps/:id/reset":         true,
		"/admin/swaps/:id/inject-raw-tx": true,
	}

	okHealth := func(c *zip.Ctx) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	}

	modes := []struct {
		name        string
		backendURL  string
		withBChain  bool
		adminRoutes bool
	}{
		{name: "native-standalone", backendURL: "", withBChain: false, adminRoutes: false},
		{name: "native-bchain", backendURL: "", withBChain: true, adminRoutes: false},
		{name: "native-bchain-admin-mutators", backendURL: "", withBChain: true, adminRoutes: true},
		{name: "legacy-proxy-mode", backendURL: "http://127.0.0.1:5000", withBChain: false, adminRoutes: false},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			var bc *bchain.Client
			if tc.withBChain {
				bc = bchain.New("http://127.0.0.1:0", time.Second)
			}
			dep := &depositcheck.Client{Timeout: time.Second}
			api := NewAPI(Config{}, tc.backendURL, bc, nil, dep, NewInMemoryStore())
			if tc.adminRoutes {
				api.EnableAdminRoutes()
			}

			public := zip.New(zip.Config{AppName: "bridge-public-conformance", DisableStartupMessage: true})
			public.Use(middleware.Recover(), middleware.RequestID())
			registerOperationalRoutes(public, okHealth)
			api.Register(public)

			admin := zip.New(zip.Config{AppName: "bridge-admin-conformance", DisableStartupMessage: true})
			admin.Use(middleware.Recover(), middleware.RequestID())
			api.RegisterAdmin(admin)

			checkRoutes := func(surface string, app *zip.App, compatAllow map[string]string, allowOperatorAdmin bool) {
				t.Helper()
				routes := app.Routes()
				registered := map[string]bool{}
				for _, r := range routes {
					registered[r.Pattern] = true
				}

				seenV1Bridge := false
				for _, r := range routes {
					p := r.Pattern
					if strings.HasPrefix(p, "/v1/secrets") {
						t.Errorf("%s mounted forbidden /v1/secrets route (use /v1/kms/*): %s %s", surface, r.Method, p)
						continue
					}
					if strings.HasPrefix(p, "/v1/bridge/") {
						// Must have an operation segment after /v1/bridge/
						if len(strings.TrimPrefix(p, "/v1/bridge/")) == 0 {
							t.Errorf("%s mounted bare /v1/bridge/ without operation: %s %s", surface, r.Method, p)
						}
						seenV1Bridge = true
						continue
					}
					if allowedOperational[p] {
						continue
					}
					if successor, ok := compatAllow[p]; ok {
						// Every allowlisted Wave 1 compatibility adapter MUST have its
						// canonical /v1/bridge/* successor registered on the same listener.
						if !registered[successor] {
							t.Errorf("%s mounted compat route %s %s without canonical successor %s",
								surface, r.Method, p, successor)
						}
						continue
					}
					if allowOperatorAdmin && allowedOperatorAdmin[p] {
						continue
					}
					t.Errorf("%s mounted nonconforming route outside /v1/bridge/* and operational paths: %s %s",
						surface, r.Method, p)
				}
				if !seenV1Bridge {
					t.Errorf("%s registered zero /v1/bridge/* routes", surface)
				}
			}

			checkRoutes("public", public, allowedWave1PublicCompat, false)
			checkRoutes("admin", admin, allowedWave1AdminCompat, tc.adminRoutes)

			// Operational probes respond 200 on public listener.
			for _, probe := range []string{"/healthz", "/readyz", "/health"} {
				st, _ := fireRequest(t, public, http.MethodGet, probe, nil)
				if st != http.StatusOK {
					t.Errorf("GET %s status=%d, want 200", probe, st)
				}
			}

			// /metrics responds 200 on admin listener and is absent on public.
			if st, _ := fireRequest(t, admin, http.MethodGet, "/metrics", nil); st != http.StatusOK {
				t.Errorf("admin GET /metrics status=%d, want 200", st)
			}
			if st, _ := fireRequest(t, public, http.MethodGet, "/metrics", nil); st != http.StatusNotFound {
				t.Errorf("public GET /metrics status=%d, want 404", st)
			}

			// Wave 1 transition compatibility adapter emits Deprecation + successor Link metadata.
			req := httptest.NewRequest(http.MethodGet, "/api/networks", nil)
			resp, err := public.Test(req)
			if err != nil {
				t.Fatalf("GET /api/networks: %v", err)
			}
			defer resp.Body.Close()
			if resp.Header.Get("Deprecation") != "true" {
				t.Errorf("GET /api/networks missing Deprecation: true header (got %q)", resp.Header.Get("Deprecation"))
			}
			if gotLink := resp.Header.Get("Link"); !strings.Contains(gotLink, `</v1/bridge/networks>; rel="successor-version"`) {
				t.Errorf("GET /api/networks Link = %q, want successor /v1/bridge/networks", gotLink)
			}
		})
	}
}

// TestV1BridgeQuote_ValidationAndSecurity exercises input validation, error
// handling, method safety, authz isolation, and zero-downtime compatibility
// headers on /v1/bridge/quote and /api/quote.
func TestV1BridgeQuote_ValidationAndSecurity(t *testing.T) {
	cfg, err := LoadConfig("networks.testnet.yaml")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	// An asset the operator lists and no price source knows.
	cfg.Tokens = append(cfg.Tokens, Token{Network: "ETHEREUM_MAINNET", Asset: "UNOBTAINIUM"})
	store := NewInMemoryStore()
	api := NewAPI(cfg, "", nil, nil, nil, store)
	api.prices.market = luxMarket
	public, admin := listeners(api)

	// 1. Missing required parameters → 400 missing_params.
	missingCases := []string{
		"/v1/bridge/quote",
		"/v1/bridge/quote?source_network=LUX_TESTNET&source_token=LUX&destination_network=HANZO_TESTNET&destination_token=AI",
		"/v1/bridge/quote?source_network=LUX_TESTNET&amount=10",
	}
	for _, path := range missingCases {
		st, body := fireRequest(t, public, http.MethodGet, path, nil)
		if st != http.StatusBadRequest {
			t.Errorf("GET %s status=%d, want 400 (body=%s)", path, st, body)
		}
		if !strings.Contains(string(body), "missing_params") {
			t.Errorf("GET %s body=%s, want missing_params", path, body)
		}
	}

	// 2. Invalid / hostile amounts → 400 bad_amount (zero, negative, NaN, Inf, non-numeric).
	badAmounts := []string{"0", "-1", "-0.001", "NaN", "Inf", "+Inf", "abc", "1e99999"}
	for _, amt := range badAmounts {
		q := "/v1/bridge/quote?source_network=LUX_TESTNET&source_token=LUX&destination_network=HANZO_TESTNET&destination_token=AI&amount=" + amt
		st, body := fireRequest(t, public, http.MethodGet, q, nil)
		if st != http.StatusBadRequest {
			t.Errorf("GET %s status=%d, want 400 (body=%s)", q, st, body)
		}
		if !strings.Contains(string(body), "bad_amount") {
			t.Errorf("GET %s body=%s, want bad_amount", q, body)
		}
	}

	// 3. Degraded backend (no bchain, unpriced cross-asset pair) → HTTP 503 with clean JSON error (triggers #411 degraded banner).
	st503, body503 := fireRequest(t, public, http.MethodGet,
		"/v1/bridge/quote?source_network=LUX_MAINNET&source_token=LUX&destination_network=ETHEREUM_MAINNET&destination_token=UNOBTAINIUM&amount=10",
		nil)
	if st503 != http.StatusServiceUnavailable {
		t.Fatalf("degraded /v1/bridge/quote status=%d, want 503 (body=%s)", st503, body503)
	}
	var errPayload map[string]string
	if err := json.Unmarshal(body503, &errPayload); err != nil {
		t.Fatalf("503 response is not valid JSON: %v (%s)", err, body503)
	}
	if errPayload["error"] != "bchain_unavailable" {
		t.Errorf("503 error=%q, want bchain_unavailable", errPayload["error"])
	}

	// 4. Valid canonical quote returns 200 with structured data.quote envelope.
	validQuery := "source_network=LUX_TESTNET&source_token=LUX&destination_network=HANZO_TESTNET&destination_token=AI&amount=100"
	stOK, bodyOK := fireRequest(t, public, http.MethodGet, "/v1/bridge/quote?"+validQuery, nil)
	if stOK != http.StatusOK {
		t.Fatalf("valid /v1/bridge/quote status=%d body=%s", stOK, bodyOK)
	}
	var qResp struct {
		Data struct {
			Quote serverQuote `json:"quote"`
		} `json:"data"`
	}
	if err := json.Unmarshal(bodyOK, &qResp); err != nil {
		t.Fatalf("decode quote: %v (%s)", err, bodyOK)
	}
	if qResp.Data.Quote.ReceiveAmount <= 0 {
		t.Errorf("receive_amount=%v, want > 0", qResp.Data.Quote.ReceiveAmount)
	}

	// 5. Wave 1 compatibility adapter (/api/quote) delegates identically to /v1/bridge/quote
	//    and sets RFC 8594 Deprecation + Link successor headers.
	req := httptest.NewRequest(http.MethodGet, "/api/quote?"+validQuery, nil)
	resp, err := public.Test(req)
	if err != nil {
		t.Fatalf("GET /api/quote: %v", err)
	}
	defer resp.Body.Close()
	compatBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/quote status=%d body=%s", resp.StatusCode, compatBody)
	}
	if string(compatBody) != string(bodyOK) {
		t.Errorf("compat /api/quote body differs from /v1/bridge/quote:\ncanonical: %s\ncompat:    %s", bodyOK, compatBody)
	}
	if resp.Header.Get("Deprecation") != "true" {
		t.Errorf("GET /api/quote missing Deprecation: true header")
	}
	if !strings.Contains(resp.Header.Get("Link"), `</v1/bridge/quote>; rel="successor-version"`) {
		t.Errorf("GET /api/quote Link = %q, want successor /v1/bridge/quote", resp.Header.Get("Link"))
	}

	// 6. Method safety & operator isolation: test on the bare API router (no SPA catch-all)
	//    so status codes reflect actual route registration, AND verify the SPA-wrapped
	//    public listener never returns JSON for unmounted methods/operator routes.
	barePublic := zip.New(zip.Config{AppName: "bridge-public-bare", DisableStartupMessage: true})
	barePublic.Use(middleware.Recover(), middleware.RequestID())
	api.Register(barePublic)

	if stPost, _ := fireRequest(t, barePublic, http.MethodPost, "/v1/bridge/quote?"+validQuery, nil); stPost != http.StatusMethodNotAllowed && stPost != http.StatusNotFound {
		t.Errorf("bare public POST /v1/bridge/quote status=%d, want 404/405", stPost)
	}
	if _, pubPostBody := fireRequest(t, public, http.MethodPost, "/v1/bridge/quote?"+validQuery, nil); json.Valid(pubPostBody) {
		t.Errorf("public POST /v1/bridge/quote unexpectedly returned JSON: %s", pubPostBody)
	}

	// 7. Operator isolation: admin listener serves /v1/bridge/swaps list, public does not.
	if stPub, _ := fireRequest(t, barePublic, http.MethodGet, "/v1/bridge/swaps", nil); stPub != http.StatusMethodNotAllowed && stPub != http.StatusNotFound {
		t.Errorf("bare public GET /v1/bridge/swaps status=%d, want 404/405", stPub)
	}
	if _, pubListBody := fireRequest(t, public, http.MethodGet, "/v1/bridge/swaps", nil); json.Valid(pubListBody) {
		t.Errorf("public GET /v1/bridge/swaps unexpectedly returned JSON: %s", pubListBody)
	}
	if stAdm, _ := fireRequest(t, admin, http.MethodGet, "/v1/bridge/swaps", nil); stAdm != http.StatusOK {
		t.Errorf("admin listener GET /v1/bridge/swaps status=%d, want 200", stAdm)
	}
}
