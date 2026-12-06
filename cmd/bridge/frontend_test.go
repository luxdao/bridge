package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luxfi/bridge/pkg/tenant"
)

func parseEnvJS(t *testing.T, body string) map[string]string {
	t.Helper()
	const prefix = "window.__ENV = "
	if !strings.HasPrefix(body, prefix) || !strings.HasSuffix(body, ";") {
		t.Fatalf("unexpected __ENV.js envelope: %q", body)
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(body, prefix), ";")
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("unmarshal __ENV.js: %v (raw=%q)", err, raw)
	}
	return out
}

func TestFrontendHostAwareEnvAndHTML(t *testing.T) {
	fe, err := NewFrontend(Config{}, "", nil)
	if err != nil {
		t.Fatalf("NewFrontend: %v", err)
	}

	t.Run("bridge.hanzo.network serves Hanzo Bridge env and zero Lux leakage", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://bridge.hanzo.network/__ENV.js", nil)
		req.Host = "bridge.hanzo.network"
		rec := httptest.NewRecorder()
		fe.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Vary"); got != "Host" {
			t.Fatalf("Vary = %q, want Host", got)
		}
		env := parseEnvJS(t, rec.Body.String())
		if env["BRIDGE_BRAND_NAME"] != "Hanzo Bridge" {
			t.Fatalf("BRIDGE_BRAND_NAME = %q, want Hanzo Bridge", env["BRIDGE_BRAND_NAME"])
		}
		if env["BRIDGE_CHAIN_ID"] != "36963" {
			t.Fatalf("BRIDGE_CHAIN_ID = %q, want 36963", env["BRIDGE_CHAIN_ID"])
		}
		if env["BRIDGE_NATIVE_CURRENCY"] != "AI" {
			t.Fatalf("BRIDGE_NATIVE_CURRENCY = %q, want AI", env["BRIDGE_NATIVE_CURRENCY"])
		}
		if env["BRIDGE_DEFAULT_SOURCE_CHAIN"] != "evm:36963" {
			t.Fatalf("BRIDGE_DEFAULT_SOURCE_CHAIN = %q, want evm:36963", env["BRIDGE_DEFAULT_SOURCE_CHAIN"])
		}
		if env["BRIDGE_STATUS_URL"] != "https://status.hanzo.ai" {
			t.Fatalf("BRIDGE_STATUS_URL = %q, want https://status.hanzo.ai", env["BRIDGE_STATUS_URL"])
		}
		if strings.Contains(strings.ToLower(rec.Body.String()), "lux") {
			t.Fatalf("Hanzo __ENV.js leaked lux: %s", rec.Body.String())
		}

		htmlReq := httptest.NewRequest(http.MethodGet, "http://bridge.hanzo.network/", nil)
		htmlReq.Host = "bridge.hanzo.network"
		htmlRec := httptest.NewRecorder()
		fe.ServeHTTP(htmlRec, htmlReq)
		if htmlRec.Code != http.StatusOK {
			t.Fatalf("HTML status = %d, want 200", htmlRec.Code)
		}
		if !strings.Contains(htmlRec.Body.String(), "<title>Hanzo Bridge</title>") {
			t.Fatalf("expected Hanzo Bridge title in HTML, got: %s", htmlRec.Body.String())
		}
	})

	t.Run("bridge.lux.network stays Lux Bridge with chain 96369 and native LUX", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://bridge.lux.network/__ENV.js", nil)
		req.Host = "bridge.lux.network"
		rec := httptest.NewRecorder()
		fe.ServeHTTP(rec, req)

		env := parseEnvJS(t, rec.Body.String())
		if env["BRIDGE_BRAND_NAME"] != "Lux Bridge" {
			t.Fatalf("BRIDGE_BRAND_NAME = %q, want Lux Bridge", env["BRIDGE_BRAND_NAME"])
		}
		if env["BRIDGE_CHAIN_ID"] != "96369" {
			t.Fatalf("BRIDGE_CHAIN_ID = %q, want 96369", env["BRIDGE_CHAIN_ID"])
		}
		if env["BRIDGE_NATIVE_CURRENCY"] != "LUX" {
			t.Fatalf("BRIDGE_NATIVE_CURRENCY = %q, want LUX", env["BRIDGE_NATIVE_CURRENCY"])
		}
		if env["BRIDGE_DEFAULT_SOURCE_CHAIN"] != "lux:96369" {
			t.Fatalf("BRIDGE_DEFAULT_SOURCE_CHAIN = %q, want lux:96369", env["BRIDGE_DEFAULT_SOURCE_CHAIN"])
		}
	})

	t.Run("explicit tenant config overrides host preset", func(t *testing.T) {
		tcfg := &tenant.Config{}
		tcfg.Brand.Name = "Custom Bridge"
		feTenant, err := NewFrontend(Config{}, "", tcfg)
		if err != nil {
			t.Fatalf("NewFrontend: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://bridge.hanzo.network/__ENV.js", nil)
		req.Host = "bridge.hanzo.network"
		rec := httptest.NewRecorder()
		feTenant.ServeHTTP(rec, req)
		env := parseEnvJS(t, rec.Body.String())
		if env["BRIDGE_BRAND_NAME"] != "Custom Bridge" {
			t.Fatalf("BRIDGE_BRAND_NAME = %q, want Custom Bridge", env["BRIDGE_BRAND_NAME"])
		}
	})
}
