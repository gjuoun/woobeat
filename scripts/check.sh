#!/usr/bin/env bash
# scripts/check.sh — local gate; works without .git (LayerFS mount).
# Fast by design (<60s): gofmt + vet + cross build/vet + test + bash -n,
# plus golangci-lint when installed. go build ./... with multiple packages
# writes no binaries into the workspace.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "== gofmt (cmd internal) =="
bad=$(gofmt -l cmd internal)
if [[ -n "$bad" ]]; then
  echo "gofmt needed:"
  echo "$bad"
  exit 1
fi

echo "== gofmt (.) =="
bad=$(gofmt -l .)
if [[ -n "$bad" ]]; then
  echo "gofmt needed:"
  echo "$bad"
  exit 1
fi

echo "== go vet (host) =="
go vet ./...

echo "== cross build/vet (linux/darwin/windows, amd64) =="
for os in linux darwin windows; do
  echo "-- GOOS=$os go build ./..."
  GOOS=$os GOARCH=amd64 go build ./...
  echo "-- GOOS=$os GOARCH=amd64 go vet ./..."
  GOOS=$os GOARCH=amd64 go vet ./...
done

echo "== go test ./... -count=1 =="
go test ./... -count=1

echo "== bash -n scripts/*.sh =="
for f in scripts/*.sh; do
  bash -n "$f"
done

echo "== golangci-lint =="
if command -v golangci-lint >/dev/null 2>&1; then
  golangci-lint run
  GOOS=linux golangci-lint run
else
  echo "note: golangci-lint not installed; skipped lint"
fi

echo "check: OK"
