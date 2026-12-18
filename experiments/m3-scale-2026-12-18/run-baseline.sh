#!/usr/bin/env bash
# M3-W1 lane S: DNS / coord / server scale microbenchmark baseline runner.
#
# Orchestrator runs this SERIALLY (never in parallel with other benches):
# numbers are only comparable within one run on one idle machine.
# Raw output lands in raw/<UTC timestamp>/ (override with --out DIR);
# raw/ is evidence for the orchestrator to curate, not PR content.
#
# Usage:
#   experiments/m3-scale-2026-12-18/run-baseline.sh [--out DIR]
set -u
cd "$(dirname "$0")/../.." || exit 1

OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$OUT" ]; then
  OUT="experiments/m3-scale-2026-12-18/raw/$(date -u +%Y%m%dT%H%M%SZ)"
fi
mkdir -p "$OUT"
echo "out: $OUT"

# --- environment snapshot ---------------------------------------------------
{
  echo "date -u:        $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname -a:       $(uname -a)"
  echo "go version:     $(go version)"
  echo "GOMAXPROCS env: \${GOMAXPROCS:-<unset>}"
  echo "NumCPU:         $(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo unknown)"
  echo "go env GOOS GOARCH GOMAXPROCS:"
  go env GOOS GOARCH GOMAXPROCS 2>/dev/null || true
} | tee "$OUT/env.txt"

run() { # name pkg bench-regex benchargs...
  name="$1"; pkg="$2"; bench="$3"; shift 3
  echo "=== $name: go test $pkg -bench $bench $* ===" | tee -a "$OUT/summary.txt"
  go test "$pkg" -run '^$' -bench "$bench" -benchmem "$@" 2>&1 | tee "$OUT/$name.txt"
}

# --- server nft rendering/signature scale (perf S4.1 O(N^2) script bytes) ---
run 01-wg-server ./internal/wg 'BenchmarkServerNft' -count=3

# --- coord auth/snapshot scale (perf S4.2); endpoint persist is disk-bound --
run 02-coord ./internal/coord 'BenchmarkAuthenticateN|BenchmarkSnapshotJSONN|BenchmarkSnapshotCloneN' -count=3
run 03-coord-endpoint-persist ./internal/coord 'BenchmarkEndpointUpdatePersistN' -benchtime=20x -count=1

# --- DNS in-memory paths (perf S4.3); socket paths live in dns_bench_test.go -
run 04-dns ./internal/dns 'BenchmarkParseQuery|BenchmarkExtractAnswerIPs|BenchmarkSplitServerCacheHit|BenchmarkAuthoritativeLocalLookup' -count=3

echo "done; raw in $OUT" | tee -a "$OUT/summary.txt"
