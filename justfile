# justfile — thin wrappers; scripts/check.sh is the fact-standard gate.
# Recipes run with sh by default; multi-step recipes use explicit repeats.

default:
    @just --list

# Full local gate: fmt gate + vet + cross build/vet + test + bash -n + lint
check:
    bash scripts/check.sh

# go test ./... -count=1 (no cache)
test:
    go test ./... -count=1

# Native vet plus cross vet for linux/darwin/windows (amd64)
vet:
    go vet ./...
    GOOS=linux GOARCH=amd64 go vet ./...
    GOOS=darwin GOARCH=amd64 go vet ./...
    GOOS=windows GOARCH=amd64 go vet ./...

# Format Go sources under cmd/ and internal/
fmt:
    golangci-lint fmt cmd internal

# Lint with golangci-lint (must be installed; see .golangci.yml)
lint:
    golangci-lint run

# Build static release binaries into dist/
dist:
    bash scripts/build-release.sh
