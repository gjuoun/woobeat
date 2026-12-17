# common.sh - shared helpers for perf-race.sh (P6 section 2 protocol).
# Sourced by perf-race.sh; not executable alone.

# ---- logging ---------------------------------------------------------------
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { local rc=$1; shift; log "FATAL: $*" >&2; exit "$rc"; }
blocked() { log "blocked: $*" >&2; exit 4; }

# ---- flock -----------------------------------------------------------------
# Acquire the single-bench lock on fd 9. Works with flock(1) when present and
# falls back to python3 fcntl.flock (macOS hosts). Exits 9 when contended.
acquire_lock() {
  local lockfile=$1
  mkdir -p "$(dirname "$lockfile")"
  exec 9>"$lockfile" || die 3 "cannot open lockfile $lockfile"
  if command -v flock >/dev/null 2>&1; then
    if ! flock -n 9; then
      printf 'perf-race: another bench holds %s (exit 9)\n' "$lockfile" >&2
      exit 9
    fi
  elif command -v python3 >/dev/null 2>&1; then
    if ! python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2>/dev/null; then
      printf 'perf-race: another bench holds %s (exit 9)\n' "$lockfile" >&2
      exit 9
    fi
  else
    die 3 "no flock and no python3: cannot enforce serial-bench lock"
  fi
  printf 'pid=%s host=%s ts=%s\n' "$$" "$(hostname -s 2>/dev/null || true)" "$(date -u +%FT%TZ)" >&9
}

# ---- docker exec helpers ----------------------------------------------------
dc() { docker exec "$CT" "$@"; }
dcsh() { docker exec "$CT" sh -c "$1"; }
dcshi() { docker exec -i "$CT" sh -c "$1"; }
dcns() { dc ip netns exec "$NETNS" "$@"; }

# ---- host load average -------------------------------------------------------
loadavg() { cat /proc/loadavg 2>/dev/null | awk '{print $1" "$2" "$3}' || sysctl -n vm.loadavg 2>/dev/null || echo "unrecorded"; }

# ---- container process leftovers ---------------------------------------------
container_leftovers() {
  { dcsh 'pgrep -l -x iperf3 2>/dev/null; pgrep -l -x labctl-cand 2>/dev/null; pgrep -l -x labctl-base 2>/dev/null; pgrep -l -x labctl 2>/dev/null; pgrep -l -x sing-box 2>/dev/null' 2>/dev/null
    dcsh "ip netns exec $NETNS pgrep -l -x iperf3 2>/dev/null" 2>/dev/null; } | sort -u || true
}
cleanup_leftovers() {
  dcsh 'pkill -x iperf3 2>/dev/null; pkill -INT -x labctl-cand 2>/dev/null; pkill -INT -x labctl-base 2>/dev/null; sleep 0.5; pkill -TERM -x labctl-cand 2>/dev/null; pkill -TERM -x labctl-base 2>/dev/null; pkill -x labctl 2>/dev/null; pkill -x sing-box 2>/dev/null; true' >/dev/null 2>&1 || true
  dcsh "ip netns exec $NETNS pkill -x iperf3 2>/dev/null" || true
}

# ---- evidence path enforcement ------------------------------------------------
check_evidence_root() {
  local root=$1
  case "$root" in
    /tmp/jun*|/tmp/*|/var/folders/*|/private/tmp/*)
      die 2 "evidence root $root rejected: /tmp is forbidden (P6 2.2 evidence rule)" ;;
  esac
  case "$root" in
    */experiments/perf-race-2026-12-16|*/experiments/perf-race-2026-12-16/*) ;;
    *) die 2 "evidence root must be under experiments/perf-race-2026-12-16 (got $root)" ;;
  esac
}

# ---- repo metadata ------------------------------------------------------------
git_sha() { (cd "$1" 2>/dev/null && command -v git >/dev/null 2>&1 && git rev-parse HEAD 2>/dev/null) || echo "unrecorded"; }
git_dirty() { (cd "$1" 2>/dev/null && command -v git >/dev/null 2>&1 && git status --porcelain 2>/dev/null | head -5) ; }

# ---- build labctl for linux/arm64 ---------------------------------------------
build_labctl() { # $1=repo dir $2=out path -> echoes sha256
  local repo=$1 out=$2
  [ -f "$repo/go.mod" ] && [ -d "$repo/cmd/labctl" ] || die 2 "$repo is not a woobeat repo (need go.mod + cmd/labctl)"
  (cd "$repo" && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$out" ./cmd/labctl) \
    || die 1 "go build failed in $repo"
  shasum -a 256 "$out" | awk '{print $1}'
}
