#!/usr/bin/env bash
# Programmatic CI route-conformance & security guard for the canonical
# /v1/<svc>/<operation> namespace.
#
# Enforces route conformance by inspecting registered router definitions and
# executing runtime HTTP / SDK tests rather than naive source-text grepping.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> 1/3 Go registered-route conformance & /v1/bridge/quote security tests (cmd/bridge)"
GOWORK=off go test -count=1 -v -run 'TestBridgeCanonicalV1Namespace|TestV1BridgeQuote_ValidationAndSecurity' ./cmd/bridge

echo "==> 2/3 KMS canonical /v1/kms/* namespace test (opnet-watcher)"
(cd opnet-watcher && GOWORK=off go test -count=1 -v -run 'TestKMSCanonicalV1Namespace' ./...)

echo "==> 3/3 First-party SDK & UI caller tests (pkg/bridge)"
PNPM_BIN="${PNPM_BIN:-}"
if [ -z "$PNPM_BIN" ]; then
  if [ -x "${HOME}/Library/pnpm/pnpm" ]; then
    PNPM_BIN="${HOME}/Library/pnpm/pnpm"
  elif command -v pnpm >/dev/null 2>&1; then
    PNPM_BIN="pnpm"
  else
    echo "pnpm not found; cannot run JS caller tests" >&2
    exit 1
  fi
fi
"$PNPM_BIN" --filter @luxfi/bridge exec vitest run \
  src/__tests__/bridge-api.test.ts \
  src/__tests__/useSwap.test.tsx \
  src/__tests__/useNetworks.test.tsx \
  src/__tests__/useTransfers.test.tsx \
  src/__tests__/useTransfers-cosigners.test.tsx

echo "PASS: canonical /v1/bridge/* and /v1/kms/* route conformance verified."
