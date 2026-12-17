package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/luxfi/bridge/pkg/tenant"
)

// titleRe / descRe locate the SPA's build-time (Lux) <title> and meta
// description so the server can rewrite them per-tenant or per-host.
// applyBrandMetadata() also fixes these at runtime for browsers; rewriting
// the served HTML covers non-JS consumers (crawlers, social-card unfurlers)
// and prevents first-paint brand flashes on white-label hosts.
var (
	titleRe   = regexp.MustCompile(`<title>[^<]*</title>`)
	descRe    = regexp.MustCompile(`(<meta name="description" content=")[^"]*(")`)
	faviconRe = regexp.MustCompile(`(<link rel="icon"[^>]*?href=")[^"]*(")`)
)

type hostBrandSpec struct {
	Name                 string
	Description          string
	LogoURL              string
	FaviconURL           string
	PrimaryColor         string
	SupportEmail         string
	DocsURL              string
	StatusURL            string
	IAMOrg               string
	ChainID              string
	NativeCurrency       string
	DefaultSourceChainID string
}

func svgDataURL(svg string) string {
	return "data:image/svg+xml;utf8," + url.PathEscape(svg)
}

var (
	hanzoFaviconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="64" fill="#000"/><g transform="translate(64,64) scale(5.73)"><path d="M22.21 67V44.64H0V67H22.21Z" fill="#fff"/><path d="M66.7 22.32H22.25L0.09 44.64H44.46L66.7 22.32Z" fill="#fff"/><path d="M22.21 0H0V22.32H22.21V0Z" fill="#fff"/><path d="M66.72 0H44.51V22.32H66.72V0Z" fill="#fff"/><path d="M66.72 67V44.64H44.51V67H66.72Z" fill="#fff"/></g></svg>`
	luxFaviconSVG   = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><circle cx="256" cy="256" r="256" fill="#000"/><path fill="#fff" d="m256 410 179-308H77z"/></svg>`
	zooFaviconSVG   = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="16" fill="#2e7d32"/><text x="16" y="22" font-family="Arial Black, sans-serif" font-weight="900" font-size="16" fill="#fff" text-anchor="middle">Z</text></svg>`
	parsFaviconSVG  = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="16" fill="#18181b"/><text x="16" y="22" font-family="Arial Black, sans-serif" font-weight="900" font-size="16" fill="#fff" text-anchor="middle">P</text></svg>`
)

// normalizeRequestHost extracts the lowercase hostname without port.
func normalizeRequestHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// hostBrandForRequest maps multi-host ingress Host headers to canonical brand
// metadata when the binary runs without a single-tenant --tenant-config.
func hostBrandForRequest(rawHost string, isTestnet bool) hostBrandSpec {
	host := normalizeRequestHost(rawHost)
	switch {
	case host == "bridge.hanzo.network" ||
		host == "bridge.hanzo.ai" ||
		host == "bridge.hanzo-test.network" ||
		host == "bridge.hanzo-dev.network" ||
		strings.HasSuffix(host, ".hanzo.network") ||
		strings.HasSuffix(host, ".hanzo.ai"):
		chainID := "36963"
		defaultSrc := "evm:36963"
		if isTestnet || strings.Contains(host, "test") || strings.Contains(host, "dev") {
			chainID = "36962"
			defaultSrc = "evm:36962"
		}
		mark := svgDataURL(hanzoFaviconSVG)
		return hostBrandSpec{
			Name:                 "Hanzo Bridge",
			Description:          "Cross-chain bridge for the Hanzo Network.",
			LogoURL:              mark,
			FaviconURL:           mark,
			PrimaryColor:         "#ffffff",
			SupportEmail:         "support@hanzo.ai",
			DocsURL:              "https://docs.hanzo.ai",
			StatusURL:            "https://status.hanzo.ai",
			IAMOrg:               "hanzo",
			ChainID:              chainID,
			NativeCurrency:       "AI",
			DefaultSourceChainID: defaultSrc,
		}
	case host == "bridge.zoo.network" ||
		host == "bridge.zoo.ngo" ||
		host == "bridge.zoo-test.network" ||
		strings.HasSuffix(host, ".zoo.network") ||
		strings.HasSuffix(host, ".zoo.ngo"):
		chainID := "200200"
		defaultSrc := "evm:200200"
		if isTestnet || strings.Contains(host, "test") {
			chainID = "200201"
			defaultSrc = "evm:200201"
		}
		mark := svgDataURL(zooFaviconSVG)
		return hostBrandSpec{
			Name:                 "Zoo Bridge",
			Description:          "Cross-chain bridge for the Zoo Network.",
			LogoURL:              mark,
			FaviconURL:           mark,
			PrimaryColor:         "#2e7d32",
			SupportEmail:         "support@zoo.ngo",
			DocsURL:              "https://docs.zoo.ngo",
			StatusURL:            "https://status.zoo.ngo",
			IAMOrg:               "zoo",
			ChainID:              chainID,
			NativeCurrency:       "ZOO",
			DefaultSourceChainID: defaultSrc,
		}
	case host == "bridge.pars.network" ||
		host == "bridge.pars-test.network" ||
		strings.HasSuffix(host, ".pars.network"):
		chainID := "494949"
		defaultSrc := "evm:494949"
		if isTestnet || strings.Contains(host, "test") {
			chainID = "494948"
			defaultSrc = "evm:494948"
		}
		mark := svgDataURL(parsFaviconSVG)
		return hostBrandSpec{
			Name:                 "Pars Bridge",
			Description:          "Cross-chain bridge for the Pars Network.",
			LogoURL:              mark,
			FaviconURL:           mark,
			PrimaryColor:         "#ffffff",
			SupportEmail:         "support@pars.network",
			DocsURL:              "https://docs.pars.network",
			StatusURL:            "https://status.pars.network",
			IAMOrg:               "pars",
			ChainID:              chainID,
			NativeCurrency:       "PARS",
			DefaultSourceChainID: defaultSrc,
		}
	default:
		chainID := "96369"
		defaultSrc := "lux:96369"
		if isTestnet || strings.Contains(host, "test") {
			chainID = "96368"
			defaultSrc = "lux:96368"
		}
		mark := svgDataURL(luxFaviconSVG)
		return hostBrandSpec{
			Name:                 "Lux Bridge",
			Description:          "Cross-chain bridge for the Lux Network.",
			LogoURL:              mark,
			FaviconURL:           mark,
			PrimaryColor:         "#000000",
			SupportEmail:         "support@lux.network",
			DocsURL:              "https://docs.lux.network/bridge",
			StatusURL:            "https://status.lux.network",
			IAMOrg:               "lux",
			ChainID:              chainID,
			NativeCurrency:       "LUX",
			DefaultSourceChainID: defaultSrc,
		}
	}
}

func applyIndexBrand(idx []byte, name, description, favicon string) []byte {
	if name == "" {
		return idx
	}
	if description == "" {
		description = name
	}
	s := string(idx)
	s = titleRe.ReplaceAllString(s, "<title>"+html.EscapeString(name)+"</title>")
	s = descRe.ReplaceAllString(s, "${1}"+html.EscapeString(description)+"${2}")
	if favicon != "" {
		s = faviconRe.ReplaceAllString(s, "${1}"+strings.ReplaceAll(favicon, "$", "$$")+"${2}")
	}
	return []byte(s)
}

// brandIndex rewrites the embedded index.html's title + description from the
// tenant brand. No tenant → returned unchanged (canonical Lux build).
func brandIndex(idx []byte, tcfg *tenant.Config) []byte {
	if tcfg == nil {
		return idx
	}
	name := tcfg.Brand.Title
	if name == "" {
		name = tcfg.Brand.Name
	}
	return applyIndexBrand(idx, name, name, tcfg.Brand.FaviconURL)
}

// staticFS is the embedded SPA. The Dockerfile populates static/ from a
// luxfi/bridge UI build before the Go build runs; for local dev a
// placeholder index.html is committed so go:embed always succeeds.
//
//go:embed all:static
var staticFS embed.FS

// Frontend serves the embedded SPA, runtime config (/envs.js, /__ENV.js), and
// per-host brand assets (/icon.svg, /logo.svg). When no single-tenant config
// is pinned, the Host header resolves brand defaults per request so one
// deployment serves bridge.lux.network, bridge.hanzo.network, bridge.zoo.network,
// and bridge.pars.network without cross-brand leakage.
type Frontend struct {
	cfg        Config
	tcfg       *tenant.Config
	root       fs.FS
	rawIndex   []byte
	index      []byte
	overlay    string            // optional disk dir for SPA + brand override
	runtimeEnv map[string]string // explicit tenant/env overrides for /__ENV.js
}

func NewFrontend(cfg Config, overlay string, tcfg *tenant.Config) (*Frontend, error) {
	root, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("sub-fs: %w", err)
	}
	idx, err := fs.ReadFile(root, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read index.html: %w", err)
	}
	return &Frontend{
		cfg:        cfg,
		tcfg:       tcfg,
		root:       root,
		rawIndex:   idx,
		index:      brandIndex(idx, tcfg),
		overlay:    overlay,
		runtimeEnv: buildRuntimeEnv(cfg, tcfg),
	}, nil
}

// buildRuntimeEnv projects the tenant brand + IAM config into the window.__ENV
// keys the SPA's bridge.config.ts reads (BRIDGE_*). Also propagates BRIDGE_ENV
// when set or when cfg.Networks is purely testnet so the SPA automatically
// displays the configured testnet chains without requiring ?version=testnet.
func buildRuntimeEnv(cfg Config, tcfg *tenant.Config) map[string]string {
	e := map[string]string{}
	if envOverride := strings.TrimSpace(os.Getenv("BRIDGE_ENV")); envOverride != "" {
		e["BRIDGE_ENV"] = envOverride
	} else if len(cfg.Networks) > 0 {
		allTestnet := true
		for _, n := range cfg.Networks {
			if !n.IsTestnet {
				allTestnet = false
				break
			}
		}
		if allTestnet {
			e["BRIDGE_ENV"] = "testnet"
		}
	}
	if mpcPub := strings.TrimSpace(os.Getenv("BRIDGE_MPC_PUBLIC_URL")); mpcPub != "" {
		e["BRIDGE_MPC_PUBLIC_URL"] = mpcPub
	}
	if tcfg == nil {
		return e
	}
	set := func(k, v string) {
		if v != "" {
			e[k] = v
		}
	}
	b := tcfg.Brand
	set("BRIDGE_BRAND_NAME", b.Name)
	set("BRIDGE_LOGO_URL", b.LogoURL)
	set("BRIDGE_FAVICON_URL", b.FaviconURL)
	set("BRIDGE_PRIMARY_COLOR", b.PrimaryColor)
	set("BRIDGE_DOCS_URL", b.DocsURL)
	set("BRIDGE_IAM_ORG", tcfg.IAM.Organization)
	set("BRIDGE_CLIENT_ID", tcfg.IAM.ClientID)
	return e
}

func (f *Frontend) isTestnetEnv() bool {
	v := f.runtimeEnv["BRIDGE_ENV"]
	return v == "testnet" || v == "devnet"
}

func (f *Frontend) runtimeEnvForRequest(r *http.Request) map[string]string {
	merged := make(map[string]string, len(f.runtimeEnv)+12)
	if f.tcfg == nil {
		b := hostBrandForRequest(r.Host, f.isTestnetEnv())
		merged["BRIDGE_BRAND_NAME"] = b.Name
		merged["BRIDGE_DESCRIPTION"] = b.Description
		merged["BRIDGE_LOGO_URL"] = b.LogoURL
		merged["BRIDGE_FAVICON_URL"] = b.FaviconURL
		merged["BRIDGE_PRIMARY_COLOR"] = b.PrimaryColor
		merged["BRIDGE_SUPPORT_EMAIL"] = b.SupportEmail
		merged["BRIDGE_DOCS_URL"] = b.DocsURL
		merged["BRIDGE_STATUS_URL"] = b.StatusURL
		merged["BRIDGE_IAM_ORG"] = b.IAMOrg
		merged["BRIDGE_CHAIN_ID"] = b.ChainID
		merged["BRIDGE_NATIVE_CURRENCY"] = b.NativeCurrency
		merged["BRIDGE_DEFAULT_SOURCE_CHAIN"] = b.DefaultSourceChainID
		merged["BRIDGE_WALLET_DEFAULT_CHAIN"] = b.ChainID
	}
	for k, v := range f.runtimeEnv {
		if v != "" {
			merged[k] = v
		}
	}
	return merged
}

func (f *Frontend) indexForRequest(r *http.Request) []byte {
	base := f.rawIndex
	if f.overlay != "" {
		if data, err := os.ReadFile(filepath.Join(f.overlay, "index.html")); err == nil {
			base = data
		}
	}
	if f.tcfg != nil {
		return brandIndex(base, f.tcfg)
	}
	b := hostBrandForRequest(r.Host, f.isTestnetEnv())
	return applyIndexBrand(base, b.Name, b.Description, b.FaviconURL)
}

func (f *Frontend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/__ENV.js":
		f.serveRuntimeEnv(w, r)
		return
	case "/envs.js":
		f.serveEnvs(w, r)
		return
	case "/tonconnect-manifest.json":
		f.serveTonConnectManifest(w, r)
		return
	case "/icon.svg":
		f.serveBrandAsset(w, r, "icon.svg", f.cfg.Brand.IconURL)
		return
	case "/logo.svg":
		f.serveBrandAsset(w, r, "logo.svg", f.cfg.Brand.LogoURL)
		return
	}

	// Try disk overlay first so devs can hot-swap the SPA without rebuild.
	cleaned := strings.TrimPrefix(r.URL.Path, "/")
	if f.overlay != "" && cleaned != "" && cleaned != "index.html" {
		p := filepath.Join(f.overlay, cleaned)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			if data, err := os.ReadFile(p); err == nil {
				http.ServeContent(w, r, p, fi.ModTime(), bytes.NewReader(data))
				return
			}
		}
	}

	// Embedded asset?
	if cleaned != "" && cleaned != "index.html" {
		if data, err := fs.ReadFile(f.root, cleaned); err == nil {
			http.ServeContent(w, r, cleaned, time.Time{}, bytes.NewReader(data))
			return
		}
	}

	// SPA fallback — let React Router handle the route, branded per host/tenant.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Vary", "Host")
	_, _ = w.Write(f.indexForRequest(r))
}

// serveRuntimeEnv emits window.__ENV — the runtime brand/config the embedded
// SPA loads via <script src="/__ENV.js"> before its main bundle. This is the
// tenant/host→frontend brand bridge: bridge.config.ts reads these BRIDGE_* keys
// and applyBrandMetadata() applies name/favicon/logo/color to the document.
func (f *Frontend) serveRuntimeEnv(w http.ResponseWriter, r *http.Request) {
	body, _ := json.Marshal(f.runtimeEnvForRequest(r))
	w.Header().Set("Content-Type", "application/javascript")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Host")
	fmt.Fprintf(w, "window.__ENV = %s;", body)
}

func (f *Frontend) serveTonConnectManifest(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = proto
	} else if r.TLS == nil && (strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost")) {
		scheme = "http"
	}
	origin := fmt.Sprintf("%s://%s", scheme, r.Host)
	name := f.cfg.Brand.Name
	if f.tcfg != nil && f.tcfg.Brand.Name != "" {
		name = f.tcfg.Brand.Name
	} else {
		name = hostBrandForRequest(r.Host, f.isTestnetEnv()).Name
	}
	if name == "" {
		name = "Lux Bridge"
	}
	payload := map[string]string{
		"url":     origin,
		"name":    name,
		"iconUrl": origin + "/favicon.svg",
	}
	body, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Vary", "Host")
	_, _ = w.Write(body)
}

func (f *Frontend) serveEnvs(w http.ResponseWriter, r *http.Request) {
	envs := map[string]any{
		"brand":   f.cfg.Brand,
		"apiBase": "/v1/bridge",
	}
	body, _ := json.Marshal(envs)
	w.Header().Set("Content-Type", "application/javascript")
	fmt.Fprintf(w, "window.ENV = %s;", body)
}

func (f *Frontend) serveBrandAsset(w http.ResponseWriter, r *http.Request, name, fallback string) {
	if f.overlay != "" {
		if data, err := os.ReadFile(filepath.Join(f.overlay, name)); err == nil {
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write(data)
			return
		}
	}
	if fallback != "" {
		http.Redirect(w, r, fallback, http.StatusFound)
		return
	}
	http.NotFound(w, r)
}

func fileModTime(path string) time.Time {
	if path == "" {
		return time.Time{}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}
