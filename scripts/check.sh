#!/usr/bin/env bash
# scripts/check.sh — local gate; works without .git (LayerFS mount).
# Fast by design (<60s): fmt gate + vet + cross build/vet + test + bash -n,
# plus host+linux lint. go build ./... with multiple packages
# writes no binaries into the workspace.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "== fmt gate (cmd internal experiments) =="
if ! command -v golangci-lint >/dev/null 2>&1; then
  echo "error: golangci-lint not installed; install pinned v2.16.0 (go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0)"
  exit 1
fi
golangci-lint fmt --diff cmd internal experiments

echo "== nocomments (advisory) =="
go run woobeat/scripts/nocomments --warn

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
golangci-lint run
GOOS=linux golangci-lint run

echo "check: OK"
