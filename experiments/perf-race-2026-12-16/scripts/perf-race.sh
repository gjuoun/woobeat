#!/usr/bin/env bash
# perf-race.sh - unique bench entry point for the woobeat wave-4 perf race
# (P6 section 2 protocol). Serialised by flock; evidence only under
# experiments/perf-race-2026-12-16/.
#
# Usage:
#   perf-race.sh --lane <L1|L2|L3|L4|L5|final> --suite <suite> --repo <path> [options]
#   perf-race.sh --check-env
#
# Suites: kernel-policy (L1) | userspace-bind (L2) | userspace-tun (L3) |
#         dns (L4) | server-coord (L5) | final | m3-knobs (DIAGNOSTIC/attribution) |
#         m5-retrans (DIAGNOSTIC/attribution; PERF_RETRANS_ARMS arm subset) |
#         netem (DIAGNOSTIC; PERF_NETEM_ARMS arm subset)
#
# Options:
#   --repo PATH          candidate worktree to build labctl from (required for runs)
#   --base-dir PATH      baseline worktree; when omitted, A/A only (cand==base) + stderr warning
#   --base-bin PATH      prebuilt linux/arm64 baseline binary (overrides --base-dir)
#   --base-role ROLE     pinned | previous-wave; selects the L5 nft gate verdict
#   --evidence-root DIR  must resolve under experiments/perf-race-2026-12-16
#   --mtu 1420,8920      MTU cells (default 1420,8920 for throughput suites)
#   --streams p1,p4      iperf3 -P values (default p1,p4)
#   --rules 0,10,100     domain-rule counts for kon legs / dns cells
#   --legs a,b,c         override leg list
#   --udp-sizes 64,512,1400  fixed-size UDP cells (userspace suites)
#   --udp-rate-m N       UDP target rate Mbps (default 500)
#   --cache on|off       dns cache mode (WOOBEAT_DNS_CACHE=1|0; one mode per run)
#   --proto udp,tcp      dns transports
#   --dns-qps N          dns offered qps for fixed offered-load cells (default 1500; env DNS_QPS honored)
#   --dns-saturate       add <proto>-miss-r<N>-sat saturation cells (default off)
#   --dns-workers N      dnsload client workers (default 1)
#   --dns-tcp-keepalive  reuse client TCP connections where supported (default off)
#   --dns-stub-single    DNS stub answers one TCP query per connection (default off)
#   --dns-stub-restart   restart the DNS stub before each leg (default off)
#   --peers 1,10,100     server-coord peer counts
#   --native-fwmark HEX  fwmark applied to the native kernel leg (default 0x51820)
#   --pprof              enable pprof+stats attribution capture (default off; never gate evidence)
#   --pprof-addr HOST:PORT  WOOBEAT_PPROF_ADDR value (default 127.0.0.1:6060)
#   --check-env          environment self-check only; no perf numbers
#
# M3 env knob suite: --lane L3 --suite m3-knobs runs
#   WOOBEAT_TUN_DRAIN (16,64,128) x WOOBEAT_UDP_GRO (0,1) x WOOBEAT_UDP_GSO (0,1)
#   as DIAGNOSTIC/attribution only (no 95% gates). Explicit --base-dir/--base-bin
#   remains required for M3 lane evidence; omit only for A/A (warning printed).
#
# M5 retrans arm suite: --lane L3 --suite m5-retrans runs explicit diagnostic arms
#   (PERF_RETRANS_ARMS comma subset, default ctrl) covering txqueuelen + drain/GRO/GSO
#   knobs as DIAGNOSTIC/attribution only (no gates).
#
# M5 netem diagnostic suite: --lane L3 --suite netem runs per-cell netem arms
#   (PERF_NETEM_ARMS comma subset, default ctrl,delay10,loss1) applying a netem qdisc
#   to veth0 per leg turn as DIAGNOSTIC only (no gates).
#
# Exit codes: 0 pass | 1 gate FAIL or run error | 2 usage | 3 lock/env internal |
#             4 blocked env | 9 bench lock contended.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
EVIDENCE_BASE=$(cd "$SCRIPT_DIR/.." && pwd)

# ---- defaults -----------------------------------------------------------------
LANE="" SUITE="" REPO="" BASE_DIR="" BASE_BIN="" BASE_ROLE="" EVIDENCE_ROOT="$EVIDENCE_BASE"
MTUS="1420,8920" STREAMS="p1,p4" RULES="0,10,100" LEGS_ARG=""
UDP_SIZES="" UDP_RATE_M=500 CACHE_MODES="on" PROTOS="udp,tcp" PEERS="1,10,100"
DNS_QPS=${DNS_QPS:-1500} DNS_SATURATE=0 DNS_WORKERS=1 DNS_TCP_KEEPALIVE=0
DNS_STUB_SINGLE=0 DNS_STUB_RESTART=0
NATIVE_FWMARK=0x51820 CHECK_ENV=0

IMG=ubuntu:24.04
CT=woobeat-perf-race
NETNS=wgsrv
SRV_LINK=192.168.99.2 CLI_LINK=192.168.99.1
SRV_IP=10.191.0.1  CLI_IP=10.191.0.2
WG_PORT=51820
IPERF_RUNS=${PERF_IPERF_RUNS:-3}
IPERF_SECS=${PERF_IPERF_SECS:-10}
WARMUP_SECS=${PERF_WARMUP_SECS:-5}
COOLDOWN_SECS=${PERF_COOLDOWN_SECS:-2}
PING_COUNT=${PERF_PING_COUNT:-200}
PPROF_ENABLED=${PERF_PPROF:-0}
PPROF_ADDR=${PERF_PPROF_ADDR:-127.0.0.1:6060}
PPROF_SECS=${PERF_PPROF_SECS:-}
LOCK_FILE="$EVIDENCE_BASE/.perf-race.lock"

usage() { awk 'NR==1{next} /^#/{print; next} {exit}' "$0"; exit ${1:-0}; }

while [ $# -gt 0 ]; do
  case "$1" in
    --lane) LANE=$2; shift 2 ;;
    --suite) SUITE=$2; shift 2 ;;
    --repo|--cand-dir) REPO=$2; shift 2 ;;
    --base-dir) BASE_DIR=$2; shift 2 ;;
    --base-bin) BASE_BIN=$2; shift 2 ;;
    --base-role) BASE_ROLE=$2; shift 2 ;;
    --evidence-root) EVIDENCE_ROOT=$2; shift 2 ;;
    --mtu) MTUS=$2; shift 2 ;;
    --streams) STREAMS=$2; shift 2 ;;
    --rules) RULES=$2; shift 2 ;;
    --legs) LEGS_ARG=$2; shift 2 ;;
    --udp-sizes) UDP_SIZES=$2; shift 2 ;;
    --udp-rate-m) UDP_RATE_M=$2; shift 2 ;;
    --cache) CACHE_MODES=$2; shift 2 ;;
    --proto) PROTOS=$2; shift 2 ;;
    --dns-qps) DNS_QPS=$2; shift 2 ;;
    --dns-saturate) DNS_SATURATE=1; shift ;;
    --dns-workers) DNS_WORKERS=$2; shift 2 ;;
    --dns-tcp-keepalive) DNS_TCP_KEEPALIVE=1; shift ;;
    --dns-stub-single) DNS_STUB_SINGLE=1; shift ;;
    --dns-stub-restart) DNS_STUB_RESTART=1; shift ;;
    --peers) PEERS=$2; shift 2 ;;
    --native-fwmark) NATIVE_FWMARK=$2; shift 2 ;;
    --pprof) PPROF_ENABLED=1; shift ;;
    --pprof-addr) PPROF_ADDR=$2; shift 2 ;;
    --check-env) CHECK_ENV=1; shift ;;
    --base-sha) shift 2 ;;              # accepted for plan-CLI compat; recorded via repo dir
    --coord-nodes) shift 2 ;;           # accepted; coord snapshot cells are blocked-manual
    -h|--help) usage 0 ;;
    *) echo "unknown arg: $1" >&2; usage 2 ;;
  esac
done

EVIDENCE_ROOT=$(cd "$EVIDENCE_ROOT" 2>/dev/null && pwd || echo "$EVIDENCE_ROOT")
LOCK_FILE="$EVIDENCE_BASE/.perf-race.lock"

case "$PPROF_ENABLED" in
  1|true|yes|on) PPROF_ENABLED=1 ;;
  *) PPROF_ENABLED=0 ;;
esac
[ -n "$PPROF_SECS" ] || PPROF_SECS=$IPERF_SECS

. "$SCRIPT_DIR/lib/common.sh"
. "$SCRIPT_DIR/lib/legs.sh"
. "$SCRIPT_DIR/lib/measure.sh"
. "$SCRIPT_DIR/lib/pprof.sh"
. "$SCRIPT_DIR/lib/suites.sh"

case "$BASE_ROLE" in
  ""|pinned|previous-wave) ;;
  *) die 2 "bad --base-role '$BASE_ROLE' (want pinned|previous-wave)" ;;
esac
case "$CACHE_MODES" in
  on) CACHE_MODE=on; CACHE_ENV=1 ;;
  off) CACHE_MODE=off; CACHE_ENV=0 ;;
  *) die 2 "--cache takes one of on|off; run once per mode (got '$CACHE_MODES')" ;;
esac
if [ "$SUITE" = "server-coord" ] && { [ -n "$BASE_DIR" ] || [ -n "$BASE_BIN" ]; } && [ -z "$BASE_ROLE" ]; then
  die 2 "--base-role pinned|previous-wave required with --suite server-coord and a base"
fi

check_evidence_root "$EVIDENCE_ROOT"

lane_dir_name() {
  case "$1" in
    L1) echo L1-kernel-policy ;; L2) echo L2-userspace-bind ;;
    L3) echo L3-userspace-tun ;; L4) echo L4-dns ;;
    L5) echo L5-server-coord ;; final) echo final-integration ;;
    *) return 1 ;;
  esac
}

# ---- check-env mode ------------------------------------------------------------
if [ "$CHECK_ENV" = "1" ]; then
  acquire_lock "$LOCK_FILE"
  fails=0; warns=0
  ck() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok      $name"; else echo "FAIL    $name"; fails=$((fails+1)); fi; }
  ckw() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "ok      $name"; else echo "WARN    $name"; warns=$((warns+1)); fi; }

  echo "perf-race --check-env ($(date -u +%FT%TZ))"
  echo "lockfile: $LOCK_FILE (held, fd9)"
  ck "docker daemon" docker info
  if docker image inspect "$IMG" >/dev/null 2>&1; then echo "ok      image $IMG present"; else
    echo "..      image $IMG missing, pulling"; docker pull -q "$IMG" >/dev/null 2>&1 \
      && echo "ok      image $IMG pulled" || { echo "FAIL    image $IMG"; fails=$((fails+1)); }
  fi
  ck "python3 (lock fallback + summarizer)" command -v python3
  ckw "flock(1) (optional; python fcntl fallback in use)" command -v flock

  if [ "$fails" -eq 0 ]; then
    provision_container
    dcsh 'mkdir -p /root/h' && docker cp "$SCRIPT_DIR/lib/helpers/." "$CT:/root/h/" >/dev/null
    echo "-- in-container checks ($CT) --"
    c() { docker exec "$CT" "$@"; }
    ck "uname" c uname -r
    echo "      kernel=$(c uname -r) clk_tck=$(c getconf CLK_TCK 2>/dev/null || echo '?') nproc=$(c nproc 2>/dev/null || echo '?')"
    ck "cgroup v2 cpu.stat readable" c /root/h/cgroup_cpu.sh
    echo "      cpu.stat: $(c /root/h/cgroup_cpu.sh 2>/dev/null || true)"
    c /root/h/cpu_scope.sh 2>/dev/null | sed 's/^/      /' || true
    ckw "veth pair" c sh -c 'ip link add ve-a type veth peer name ve-b && ip link del ve-a'
    ckw "netns" c sh -c 'ip netns add ckn && ip netns del ckn'
    ckw "kernel wireguard module" c sh -c 'ip link add wgprobe type wireguard && ip link del wgprobe'
    ck "apt toolchain reachable" c sh -c 'apt-get update -qq'
    ckw "iproute2+wireguard-tools install" c sh -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping'
    ckw "kernel wireguard after tools" c sh -c 'ip link add wgprobe type wireguard && ip link del wgprobe'
    # netem probe: warning-level only (never increments fails); one netem= line
    if c sh -c 'ip link add ve-a type veth peer name ve-b && tc qdisc add dev ve-a root netem delay 1ms && tc qdisc del dev ve-a root; rc=$?; ip link del ve-a 2>/dev/null || true; exit $rc' >/dev/null 2>&1; then
      echo "ok      netem qdisc on veth (sch_netem add/del)"
      echo "netem=available"
    else
      echo "WARN    netem qdisc on veth (sch_netem add/del)"
      warns=$((warns+1))
      echo "netem=unavailable"
    fi
    docker rm -f "$CT" >/dev/null 2>&1
    if docker ps -a --format '{{.Names}}' | grep -qx "$CT"; then
      echo "FAIL    container cleanup"; fails=$((fails+1))
    else echo "ok      container cleanup"; fi
  fi

  exec 9>&-   # release lock, then verify it is really free
  if command -v flock >/dev/null 2>&1; then
    flock -n "$LOCK_FILE" -c true 2>/dev/null && echo "ok      lock released" || echo "WARN    lock still held"
  else
    python3 -c "import fcntl;f=open('$LOCK_FILE');fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)" 2>/dev/null \
      && echo "ok      lock released" || echo "WARN    lock still held"
  fi

  echo "check-env: fails=$fails warns=$warns"
  [ "$fails" -eq 0 ]
  exit $?
fi

# ---- run mode ---------------------------------------------------------------------
[ -n "$LANE" ] && [ -n "$SUITE" ] || usage 2
LANE_DIR=$(lane_dir_name "$LANE") || die 2 "bad --lane $LANE"
[ -n "$REPO" ] || die 2 "--repo <path> required for suite runs"
REPO=$(cd "$REPO" && pwd)
if [ -n "$BASE_DIR" ]; then BASE_DIR=$(cd "$BASE_DIR" && pwd); fi

case "$LANE:$SUITE" in
  L1:kernel-policy|L2:userspace-bind|L3:userspace-tun|L4:dns|L5:server-coord|final:*|*:m3-knobs|*:m5-retrans|*:netem) ;;
  *) log "WARN: unusual lane/suite pair $LANE:$SUITE (continuing)" ;;
esac

acquire_lock "$LOCK_FILE"
log "perf-race lock acquired: $LOCK_FILE"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(hostname -s 2>/dev/null | tr -cd 'a-zA-Z0-9-')"
RUN_DIR="$EVIDENCE_ROOT/$LANE_DIR/$RUN_ID"
if [ "$SUITE" = "m5-retrans" ]; then
  mkdir -p /tmp/jun/m5-t3-retrans
  echo "$RUN_ID" >> /tmp/jun/m5-t3-retrans/runs.txt
fi
RUN_DIR_RAW="$RUN_DIR/raw"
RUN_DIR_KEYS="$RUN_DIR/raw/keys"
mkdir -p "$RUN_DIR_RAW" "$RUN_DIR_KEYS"
LOG="$RUN_DIR/run.log"
exec > >(tee -a "$LOG") 2> >(tee -a "$LOG" >&2)

cleanup() {
  local rc=$?
  {
    echo "=== cleanup (rc=$rc) ==="
    if [ "${NETEM_ACTIVE:-0}" = "1" ]; then
      netem_clear
      echo "netem_cleanup=cleared"
    else
      echo "netem_cleanup=none"
    fi
    echo "netem_final_qdisc=$(dcsh 'tc qdisc show dev veth0 2>/dev/null || true' 2>/dev/null | tr '\n' ' ')"
    cleanup_leftovers
    docker rm -f "$CT" >/dev/null 2>&1 || true
    if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$CT"; then
      echo "CLEANUP=FAIL container $CT still exists"
    else
      echo "CLEANUP=ok container removed"
    fi
    echo "loadavg_post=$(loadavg)"
  } | tee -a "${RUN_DIR:-/tmp}/cleanup.log" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

HOST_LOAD_PRE=$(loadavg)
{
  echo "run_id=$RUN_ID"
  echo "lane=$LANE"
  echo "suite=$SUITE"
  echo "started=$(date -u +%FT%TZ)"
  echo "host=$(uname -a)"
  echo "host_cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || echo unrecorded)"
  echo "host_nproc=$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo unrecorded)"
  echo "go=$(go version 2>/dev/null || echo unrecorded)"
  echo "docker_client=$(docker version --format '{{.Client.Version}}' 2>/dev/null || echo unrecorded)"
  echo "docker_server=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unrecorded)"
  echo "image=$IMG"
  echo "image_digest=$(docker image inspect "$IMG" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo unrecorded)"
  echo "loadavg_pre=$HOST_LOAD_PRE"
  echo "repo=$REPO"
  echo "cand_sha=$(git_sha "$REPO")"
  [ -n "$BASE_DIR" ] && echo "base_dir=$BASE_DIR"
  [ -n "$BASE_DIR" ] && echo "base_sha=$(git_sha "$BASE_DIR")"
  [ -n "$BASE_ROLE" ] && echo "base_role=$BASE_ROLE"
  [ -n "$BASE_BIN" ] && echo "base_bin=$BASE_BIN"
  if [ -n "$BASE_DIR" ]; then echo "base_mode=explicit-dir"
  elif [ -n "$BASE_BIN" ]; then echo "base_mode=explicit-bin"
  else echo "base_mode=base=cand (A/A only)"; fi
  echo "native_fwmark=$NATIVE_FWMARK"
  echo "mtus=$MTUS"
  echo "streams=$STREAMS"
  echo "reverse_cells=${PERF_REVERSE:-0}"
  echo "udp_jumbo=${PERF_UDP_JUMBO:-0}"
  echo "retrans_arms=${PERF_RETRANS_ARMS:-}"
  echo "netem_arms=${PERF_NETEM_ARMS:-}"
  echo "perf_retrans_env=$(env | grep -E '^PERF_RETRANS_' | sort | tr '\n' ' ' || true)"
  echo "woobeat_wg_send_pipeline=${WOOBEAT_WG_SEND_PIPELINE:-}"
  echo "pprof=$PPROF_ENABLED"
  echo "pprof_addr=$PPROF_ADDR"
  echo "pprof_secs=$PPROF_SECS"
  echo "rules=$RULES"
  echo "dns_qps=$DNS_QPS"
  echo "dns_saturate=$DNS_SATURATE"
  echo "dns_workers=$DNS_WORKERS"
  echo "dns_tcp_keepalive=$DNS_TCP_KEEPALIVE"
  echo "dns_stub_single=$DNS_STUB_SINGLE"
  echo "dns_stub_restart=$DNS_STUB_RESTART"
  echo "dns_cache=$CACHE_MODE"
  echo "dns_cache_env=$CACHE_ENV"
  echo "iperf_runs=$IPERF_RUNS"
  echo "iperf_secs=$IPERF_SECS"
  echo "warmup_s=$WARMUP_SECS"
  echo "cooldown_s=$COOLDOWN_SECS"
  echo "ping_count=$PING_COUNT"
  echo "PHYSICAL-NIC=blocked"
  echo "PACKET-64K=blocked"
  echo "DARWIN-REAL-UTUN=blocked"
  echo "SLAB-RX=blocked"
  echo "DNS-COUNTERPART=undefined"
} > "$RUN_DIR/env.txt"
if [ -n "$BASE_DIR" ]; then git_dirty "$BASE_DIR" > "$RUN_DIR/base-dirty.txt" || true; fi
git_dirty "$REPO" > "$RUN_DIR/cand-dirty.txt" || true

docker info >/dev/null 2>&1 || blocked "docker daemon unavailable"

# ---- build binaries ---------------------------------------------------------------
log "building candidate from $REPO"
CAND_SHA=$(build_labctl "$REPO" "$RUN_DIR_RAW/labctl-cand")
if [ -n "$BASE_BIN" ]; then
  cp "$BASE_BIN" "$RUN_DIR_RAW/labctl-base"
  BASE_SHA=$(shasum -a 256 "$RUN_DIR_RAW/labctl-base" | awk '{print $1}')
elif [ -n "$BASE_DIR" ]; then
  log "building baseline from $BASE_DIR"
  BASE_SHA=$(build_labctl "$BASE_DIR" "$RUN_DIR_RAW/labctl-base")
else
  cp "$RUN_DIR_RAW/labctl-cand" "$RUN_DIR_RAW/labctl-base"
  BASE_SHA=$CAND_SHA
  echo "perf-race: WARN: --base-dir/--base-bin omitted; base=cand (A/A only)" >&2
fi
log "binaries: cand=$CAND_SHA base=$BASE_SHA"

# ---- provision ---------------------------------------------------------------------
provision_container
dcsh 'mkdir -p /root/m /root/h'
docker cp "$RUN_DIR_RAW/labctl-cand" "$CT:/root/m/labctl-cand" >/dev/null
docker cp "$RUN_DIR_RAW/labctl-base" "$CT:/root/m/labctl-base" >/dev/null
docker cp "$SCRIPT_DIR/lib/helpers/." "$CT:/root/h/" >/dev/null
dcsh 'chmod +x /root/m/labctl-cand /root/m/labctl-base /root/h/*'

install_tools
gen_keys
CLK_TCK=$(dcsh 'getconf CLK_TCK 2>/dev/null || echo 100')
NPROC_CT=$(dcsh 'nproc 2>/dev/null || echo 1')
{
  echo "container_kernel=$(dcsh 'uname -r')"
  echo "clk_tck=$CLK_TCK"
  echo "nproc_container=$NPROC_CT"
  echo "iperf3=$(dcsh 'iperf3 --version 2>/dev/null | head -1' || echo unrecorded)"
  echo "wg=$(dcsh 'wg --version 2>/dev/null' || echo unrecorded)"
  echo "ip=$(dcsh 'ip -V 2>/dev/null' || echo unrecorded)"
  echo "nft=$(dcsh 'nft --version 2>/dev/null' || echo unrecorded)"
  cpu_scope_probe | sed 's/^/cpu_scope./'
} >> "$RUN_DIR/env.txt"

# pre-run leftover check
left=$(container_leftovers)
if [ -n "$left" ]; then
  log "pre-run leftovers found, attempting cleanup: $left"
  cleanup_leftovers
  left=$(container_leftovers)
  [ -n "$left" ] && die 1 "LEFTOVER-FAIL: $left"
fi
echo "leftovers_pre=clean" >> "$RUN_DIR/env.txt"

# ---- dispatch suite -------------------------------------------------------------------
case "$SUITE" in
  kernel-policy)
    suite_kernel_policy
    [ -n "$LEGS_ARG" ] && { LEGS=(); read -ra LEGS <<< "$(echo "$LEGS_ARG" | tr ',' ' ')"; }
    setup_topology 1500 1420
    run_cells ;;
  userspace-bind|userspace-tun)
    suite_userspace_common
    [ -n "$LEGS_ARG" ] && { LEGS=(); read -ra LEGS <<< "$(echo "$LEGS_ARG" | tr ',' ' ')"; }
    setup_topology 1500 1420
    run_cells ;;
  m3-knobs)
    suite_m3_knobs
    [ -n "$LEGS_ARG" ] && { LEGS=(); read -ra LEGS <<< "$(echo "$LEGS_ARG" | tr ',' ' ')"; }
    setup_topology 1500 1420
    run_cells ;;
  m5-retrans)
    suite_m5_retrans
    [ -n "$LEGS_ARG" ] && { LEGS=(); read -ra LEGS <<< "$(echo "$LEGS_ARG" | tr ',' ' ')"; }
    setup_topology 1500 1420
    run_cells ;;
  netem)
    suite_netem
    [ -n "$LEGS_ARG" ] && { LEGS=(); read -ra LEGS <<< "$(echo "$LEGS_ARG" | tr ',' ' ')"; }
    setup_topology 1500 1420
    run_cells ;;
  dns) suite_dns ;;
  server-coord) setup_topology 1500 1420; suite_server_coord ;;
  final) setup_topology 1500 1420; suite_final ;;
  *) die 2 "unknown --suite $SUITE" ;;
esac

# netem end state, recorded before the container is removed
if [ "$SUITE" = "netem" ]; then
  echo "netem_post=$(dcsh 'tc qdisc show dev veth0 2>/dev/null || true' 2>/dev/null | tr '\n' ' ')" >> "$RUN_DIR/env.txt"
fi

# ---- post-run checks + summarize ---------------------------------------------------------
left=$(container_leftovers)
{ echo "loadavg_post=$(loadavg)"; if [ -n "$left" ]; then echo "leftovers_post=PRESENT: $(echo "$left" | tr '\n' ' ')"; else echo "leftovers_post=clean"; fi; } >> "$RUN_DIR/env.txt"
[ -n "$left" ] && { log "WARN post-run leftovers: $left"; cleanup_leftovers; }

log "summarizing -> $RUN_DIR/summary.json"
python3 "$SCRIPT_DIR/lib/summarize.py" "$RUN_DIR" "$LANE" "$SUITE" \
  && VERDICT=0 || VERDICT=$?
log "done: run_dir=$RUN_DIR verdict_rc=$VERDICT"
exit "$VERDICT"
