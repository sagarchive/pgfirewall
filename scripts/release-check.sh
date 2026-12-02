#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

log(){ printf '\n==> %s\n' "$*"; }

log "Formatting check"
unformatted="$(gofmt -l .)"
if [[ -n "$unformatted" ]]; then
  echo "Unformatted files:" >&2
  echo "$unformatted" >&2
  exit 1
fi

log "Unit tests"
go test ./...

log "Race detector"
go test -race ./...

log "go vet"
go vet ./...

log "Static build"
mkdir -p dist
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w -X main.version=0.1.0-rc1' -o dist/pgfirewall ./cmd/pgfirewall

log "Built-in durability selftest"
./dist/pgfirewall selftest

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  log "Real PostgreSQL + unmodified Debezium integration certification"
  ./integration/run.sh
else
  printf '\nSKIP external integration: a running Docker daemon with docker compose is not available.\n'
  printf 'Run ./integration/run.sh on a Docker-capable host or let CI run .github/workflows/integration.yml.\n'
fi

log "Release checks complete"
