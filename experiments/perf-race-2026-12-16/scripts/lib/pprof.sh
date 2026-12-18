# pprof.sh - M3 attribution diagnostics: pprof + woobeat stats capture.
# Opt-in only (PPROF_ENABLED=1 via --pprof / PERF_PPROF=1). Default off so
# baseline/gate runs are unchanged. Products land under RUN_DIR/pprof/<leg>/.
# Contract (W1 obs lane): WOOBEAT_PPROF_ADDR=127.0.0.1:<port> enables
#   GET /debug/pprof/profile?seconds=N, /debug/pprof/heap, /debug/pprof/allocs,
#   /debug/pprof/goroutine?debug=1, and GET /debug/woobeat/stats (JSON).

# Legs with a labctl process that honours WOOBEAT_PPROF_ADDR. knat is native
# kernel wireguard (wgcli), not labctl: pprof/stats are recorded as n/a.
pprof_leg_applicable() { # $1=leg
  local spec type
  spec=$(resolve_leg "$1")
  type=${spec%%|*}
  [ "$type" != "knat" ] && [ "$type" != "unknown" ]
}

# Fetch one endpoint from inside the container. Uses python3 + httpget.py
# (installed with helpers); falls back to curl/wget if python3 is missing.
pprof_fetch() { # $1=path $2=timeout_secs ; writes body to stdout
  local path=$1 timeout=${2:-10}
  dcsh "if command -v python3 >/dev/null 2>&1 && [ -f /root/h/httpget.py ]; then
  python3 /root/h/httpget.py 'http://$PPROF_ADDR$path' $timeout
elif command -v curl >/dev/null 2>&1; then
  curl -fsS --max-time $timeout 'http://$PPROF_ADDR$path'
elif command -v wget >/dev/null 2>&1; then
  wget -qO- --timeout=$timeout 'http://$PPROF_ADDR$path'
else
  exit 127
fi" 2>/dev/null
}

# Save one endpoint to a file; on failure write an "unavailable" note.
pprof_save() { # $1=path $2=outfile $3=timeout_secs
  local path=$1 out=$2 timeout=${3:-10}
  mkdir -p "$(dirname "$out")"
  if pprof_fetch "$path" "$timeout" > "$out" 2>/dev/null && [ -s "$out" ]; then
    return 0
  fi
  printf 'unavailable: GET http://%s%s (endpoint unreachable or pprof disabled)\n' "$PPROF_ADDR" "$path" > "$out"
  return 1
}

# Human-readable top from a pprof profile, via host go tool pprof.
pprof_top() { # $1=profile $2=out txt
  local prof=$1 out=$2
  if [ ! -s "$prof" ] || head -c 80 "$prof" 2>/dev/null | grep -aq '^unavailable'; then
    echo "go tool pprof: skipped (no profile captured)" > "$out"
    return 0
  fi
  if command -v go >/dev/null 2>&1; then
    go tool pprof -top -nodecount=40 "$prof" > "$out" 2>&1 || echo "go tool pprof -top failed (see output above)" >> "$out"
  else
    echo "go tool pprof: unavailable (host go not found)" > "$out"
  fi
}

# Pre-load capture: stats JSON + goroutine text + heap/allocs profiles/top.
pprof_leg_pre() { # $1=leg $2=tag
  [ "${PPROF_ENABLED:-0}" = "1" ] || return 0
  local leg=$1 tag=$2 dir="$RUN_DIR/pprof/$1"
  mkdir -p "$dir"
  if ! pprof_leg_applicable "$leg"; then
    printf '# leg=%s tag=%s pprof=n/a (native kernel leg, no labctl process)\n' "$leg" "$tag" > "$dir/na-$tag.txt"
    return 0
  fi
  pprof_save /debug/woobeat/stats "$dir/stats-pre-$tag.json" 5 || true
  pprof_save '/debug/pprof/goroutine?debug=1' "$dir/goroutine-pre-$tag.txt" 10 || true
  pprof_save /debug/pprof/heap "$dir/heap-pre-$tag.pprof" 15 || true
  pprof_save /debug/pprof/allocs "$dir/allocs-pre-$tag.pprof" 15 || true
  pprof_top "$dir/heap-pre-$tag.pprof" "$dir/heap-pre-$tag-top.txt"
  pprof_top "$dir/allocs-pre-$tag.pprof" "$dir/allocs-pre-$tag-top.txt"
}

# Start a CPU profile in the background, matched to the iperf window.
# Sets PPROF_CPU_PID / PPROF_CPU_OUT; no-op when disabled, knat, or unknown.
pprof_start_cpu() { # $1=leg $2=tag
  PPROF_CPU_PID=""
  PPROF_CPU_OUT=""
  [ "${PPROF_ENABLED:-0}" = "1" ] || return 0
  local leg=$1 tag=$2 secs=${PPROF_SECS:-${IPERF_SECS:-10}}
  if [ "${IPERF_SECS:-0}" -gt 0 ] && [ "$secs" -gt "$IPERF_SECS" ]; then secs=$IPERF_SECS; fi
  pprof_leg_applicable "$leg" || return 0
  local dir="$RUN_DIR/pprof/$leg"
  mkdir -p "$dir"
  PPROF_CPU_OUT="$dir/cpu-$tag.pprof"
  pprof_fetch "/debug/pprof/profile?seconds=$secs" $((secs + 15)) > "$PPROF_CPU_OUT" 2>/dev/null &
  PPROF_CPU_PID=$!
}

pprof_wait_cpu() { # $1=leg $2=tag
  [ -n "${PPROF_CPU_PID:-}" ] || return 0
  local leg=$1 out_path="${PPROF_CPU_OUT:-}"
  wait "$PPROF_CPU_PID" 2>/dev/null || true
  if [ -n "$out_path" ]; then
    if [ ! -s "$out_path" ]; then
      printf 'unavailable: GET /debug/pprof/profile (pprof endpoint unreachable or disabled)\n' > "$out_path"
    fi
    pprof_top "$out_path" "${out_path%.pprof}-top.txt"
  fi
  PPROF_CPU_PID=""
}

# Post-load capture: stats JSON + goroutine text + heap/allocs profiles/top.
pprof_leg_post() { # $1=leg $2=tag
  [ "${PPROF_ENABLED:-0}" = "1" ] || return 0
  local leg=$1 tag=$2 dir="$RUN_DIR/pprof/$1"
  mkdir -p "$dir"
  if ! pprof_leg_applicable "$leg"; then
    return 0
  fi
  pprof_save /debug/woobeat/stats "$dir/stats-post-$tag.json" 5 || true
  pprof_save '/debug/pprof/goroutine?debug=1' "$dir/goroutine-post-$tag.txt" 10 || true
  pprof_save /debug/pprof/heap "$dir/heap-post-$tag.pprof" 15 || true
  pprof_save /debug/pprof/allocs "$dir/allocs-post-$tag.pprof" 15 || true
  pprof_top "$dir/heap-post-$tag.pprof" "$dir/heap-post-$tag-top.txt"
  pprof_top "$dir/allocs-post-$tag.pprof" "$dir/allocs-post-$tag-top.txt"
}
