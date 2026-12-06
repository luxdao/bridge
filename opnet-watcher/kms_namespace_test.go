package main

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKMSCanonicalV1Namespace(t *testing.T) {
	gotURL := kmsSecretURL("https://kms.hanzo.ai/", "/bridge/key-share")
	wantURL := "https://kms.hanzo.ai/v1/kms/bridge/key-share"
	if gotURL != wantURL {
		t.Fatalf("kmsSecretURL = %q, want %q", gotURL, wantURL)
	}
	if strings.Contains(gotURL, "/v1/secrets") {
		t.Fatalf("kmsSecretURL must not use deprecated /v1/secrets path: %q", gotURL)
	}

	var seenPath, seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"share":     hex.EncodeToString([]byte("test-share")),
			"group_key": hex.EncodeToString([]byte("test-group")),
		})
	}))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "kms-token")
	if err := os.WriteFile(tokenFile, []byte("test-bearer-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := kmsTokenPath
	kmsTokenPath = tokenFile
	t.Cleanup(func() { kmsTokenPath = prev })

	share, group, err := LoadKeyShareFromKMS(srv.URL, "bridge/share-0")
	if err != nil {
		t.Fatalf("LoadKeyShareFromKMS: %v", err)
	}
	if seenPath != "/v1/kms/bridge/share-0" {
		t.Fatalf("KMS request path = %q, want /v1/kms/bridge/share-0", seenPath)
	}
	if seenAuth != "Bearer test-bearer-token" {
		t.Fatalf("Authorization = %q, want Bearer test-bearer-token", seenAuth)
	}
	if string(share) != "test-share" || string(group) != "test-group" {
		t.Fatalf("decoded share=%q group=%q", string(share), string(group))
	}
}
