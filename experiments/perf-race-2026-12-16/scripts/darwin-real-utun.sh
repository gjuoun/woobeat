#!/usr/bin/env bash
# darwin-real-utun.sh — root-gated DIAGNOSTIC for a real macOS utun bring-up.
#
# DIAGNOSTIC ONLY: macOS has no kernel WireGuard. Numbers recorded by a real run
# are never gate evidence and are never merged with fakeTUN, loopback or
# Linux-container numbers.
#
# Topology (two local userspace labctl clients over loopback, narrow /32 routes):
#   A: 10.191.0.2/32  listen 127.0.0.1:55120  peer B 10.191.0.3/32 @ 127.0.0.1:55121
#   B: 10.191.0.3/32  listen 127.0.0.1:55121  peer A 10.191.0.2/32 @ 127.0.0.1:55120
# The default route is never touched and is asserted before/during/after
# (hard abort on any change). No rules/dns sections; carrier userspace only.
#
# Usage:
#   bash darwin-real-utun.sh --dry-run   plan + route snapshots only; no sudo, no
#                                        build, zero state change; exit 0
#   bash darwin-real-utun.sh             unprivileged: probes "sudo -n true"; on
#                                        failure snapshots routes, prints the human
#                                        command, exits 77 (runbook contract)
#   sudo bash darwin-real-utun.sh        human-run privileged diagnostic; exits 0
#                                        only on residue: PASS with ping proof
#
# Exit codes: 0 ok / dry-run ok; 1 FAIL or precondition failure; 2 usage;
#             77 needs sudo (runbook contract, cmd/labctl/main.go exitNeedsRoot).
set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPT_ABS="$SCRIPT_DIR/$(basename "$0")"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
EVIDENCE_BASE="$REPO_ROOT/experiments/perf-race-2026-12-16/darwin-real-utun"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(hostname -s)"
EVIDENCE_DIR="$EVIDENCE_BASE/$RUN_ID"
STATE_FILE="/tmp/woobeat-state.json"

ADDR_A="10.191.0.2/32"
ADDR_B="10.191.0.3/32"
IP_A="10.191.0.2"
IP_B="10.191.0.3"
PORT_A=55120
PORT_B=55121
PING_COUNT=10
HANDSHAKE_WAIT_SECS=30
IPERF_SECS=5

DRY_RUN=0
OS_NAME="$(uname -s 2>&1)"
OS_ARCH="$(uname -m 2>&1)"

SUDO_OUT=""
SUDO_RC="skipped"

RUN_TMP=""
BIN=""
GO_BIN=""
GOMODCACHE_DIR=""
PID_A=""
PID_B=""
IPERF_SRV_PID=""
REAL_STARTED=0
TORN_DOWN=0
CLEANED=0

usage() {
  cat <<'USAGE'
darwin-real-utun.sh — root-gated DIAGNOSTIC for a real macOS utun (two local
userspace labctl clients A 10.191.0.2/32 <-> B 10.191.0.3/32 over loopback).

  bash darwin-real-utun.sh --dry-run   print topology, redacted config shapes,
                                       route snapshots and every command that
                                       would run; no sudo/build/state change; exit 0
  bash darwin-real-utun.sh             unprivileged probe; exits 77 with the exact
                                       interactive-sudo command if sudo -n is blocked
  sudo bash darwin-real-utun.sh        human-run privileged diagnostic (DIAGNOSTIC
                                       numbers only; residue: PASS required)

Exit codes: 0 ok, 1 FAIL, 2 usage, 77 needs sudo.
USAGE
}

# ---------- read-only snapshot helpers ----------

utun_set() {
  ifconfig -l 2>&1 | tr ' ' '\n' | grep -E '^utun' | sort
}

default_route() {
  route -n get default 2>&1
}

snapshot_routes() {
  echo "# route -n get default"
  default_route
  echo "# ifconfig utun set"
  utun_set
  echo "# route -n get ${IP_B} (A->B peer /32)"
  route -n get "${IP_B}" 2>&1
  echo "# route -n get ${IP_A} (B->A peer /32)"
  route -n get "${IP_A}" 2>&1
  echo "# netstat -rn (10.191.0.x peer routes)"
  netstat -rn 2>&1 | grep -E '^10\.191\.0\.' || true
}

invoking_home() {
  local u h
  u="${SUDO_USER:-}"
  h=""
  if [ -n "$u" ]; then
    h="$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
  fi
  if [ -z "$h" ]; then
    h="${HOME:-}"
  fi
  printf '%s' "$h"
}

detect_go_path() {
  local h c
  for c in "$(command -v go 2>/dev/null || true)" /opt/homebrew/bin/go /usr/local/go/bin/go; do
    if [ -n "$c" ] && [ -x "$c" ]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  h="$(invoking_home)"
  for c in "$h"/.local/share/mise/installs/go/*/bin/go "$h/.local/share/mise/shims/go"; do
    if [ -x "$c" ]; then
      printf '%s\n' "$c"
      return 0
    fi
  done
  return 1
}

detect_go() {
  local h
  GO_BIN="$(detect_go_path 2>/dev/null || true)"
  GOMODCACHE_DIR=""
  if [ -n "$GO_BIN" ]; then
    h="$(invoking_home)"
    if [ -d "$h/go/pkg/mod" ]; then
      GOMODCACHE_DIR="$h/go/pkg/mod"
    fi
  fi
}

run_go() {
  if [ -n "${GOMODCACHE_DIR:-}" ]; then
    env -u GOROOT GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS=-mod=mod GOMODCACHE="$GOMODCACHE_DIR" "$GO_BIN" "$@"
  else
    env -u GOROOT GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS=-mod=mod "$GO_BIN" "$@"
  fi
}

tools_report() {
  local t g
  for t in wg iperf3 openssl python3; do
    if command -v "$t" >/dev/null 2>&1; then
      echo "$t: present ($(command -v "$t"))"
    else
      echo "$t: absent"
    fi
  done
  g="$(detect_go_path)"
  if [ -n "$g" ]; then
    echo "go: present ($g)"
  else
    echo "go: absent"
  fi
}

config_text_a() {
  cat <<EOF
interface:
  addresses: [${ADDR_A}]
  private-key: $1
  listen-port: ${PORT_A}
  carrier: userspace
peers:
  - public-key: $2
    endpoint: 127.0.0.1:${PORT_B}
    allowed-ips: [${ADDR_B}]
    keepalive: 25
EOF
}

config_text_b() {
  cat <<EOF
interface:
  addresses: [${ADDR_B}]
  private-key: $1
  listen-port: ${PORT_B}
  carrier: userspace
peers:
  - public-key: $2
    endpoint: 127.0.0.1:${PORT_A}
    allowed-ips: [${ADDR_A}]
    keepalive: 25
EOF
}

config_shapes_redacted() {
  cat <<EOF
# config A (addr ${ADDR_A}, peer B ${ADDR_B}); keys redacted
interface:
  addresses: [${ADDR_A}]
  private-key: <redacted-private-key>
  listen-port: ${PORT_A}
  carrier: userspace
peers:
  - public-key: <redacted-public-key-B>
    endpoint: 127.0.0.1:${PORT_B}
    allowed-ips: [${ADDR_B}]
    keepalive: 25
# config B (addr ${ADDR_B}, peer A ${ADDR_A}); keys redacted
interface:
  addresses: [${ADDR_B}]
  private-key: <redacted-private-key>
  listen-port: ${PORT_B}
  carrier: userspace
peers:
  - public-key: <redacted-public-key-A>
    endpoint: 127.0.0.1:${PORT_A}
    allowed-ips: [${ADDR_A}]
    keepalive: 25
EOF
}

write_env_txt() {
  local mode="$1" sudo_out="$2" sudo_rc="$3" ev="$EVIDENCE_DIR/env.txt"
  {
    echo "# DIAGNOSTIC — darwin-real-utun (not gate evidence; macOS has no kernel WireGuard)"
    echo "run-id: $RUN_ID"
    echo "mode: $mode"
    echo "uname -s: $OS_NAME"
    echo "uname -m: $OS_ARCH"
    echo "euid: $(id -u)"
    echo "sudo -n true: exit=$sudo_rc"
    if [ -n "$sudo_out" ]; then
      echo "sudo -n true stderr: $sudo_out"
    fi
    echo "tools:"
    tools_report | sed 's/^/  /'
    echo "topology A: addr ${ADDR_A} listen 127.0.0.1:${PORT_A} peer B ${ADDR_B} endpoint 127.0.0.1:${PORT_B} allowed-ips [${ADDR_B}] keepalive 25"
    echo "topology B: addr ${ADDR_B} listen 127.0.0.1:${PORT_B} peer A ${ADDR_A} endpoint 127.0.0.1:${PORT_A} allowed-ips [${ADDR_A}] keepalive 25"
    echo "key-route: go-wgtypes (wgtypes.GeneratePrivateKey, standalone module, GOPROXY=off)"
  } > "$ev"
}

print_plan() {
  cat <<EOF
topology: two local userspace labctl clients over loopback (narrow /32 routes only)
  A: addr ${ADDR_A} listen 127.0.0.1:${PORT_A} carrier userspace -> peer B ${ADDR_B} endpoint 127.0.0.1:${PORT_B} allowed-ips [${ADDR_B}] keepalive 25
  B: addr ${ADDR_B} listen 127.0.0.1:${PORT_B} carrier userspace -> peer A ${ADDR_A} endpoint 127.0.0.1:${PORT_A} allowed-ips [${ADDR_A}] keepalive 25
  default route: never touched (hard abort if route -n get default changes)
config shapes (keys redacted):
$(config_shapes_redacted)
commands that would run (privileged real flow):
  1. go build -o <run-tmp>/labctl ./cmd/labctl   (in ${REPO_ROOT})
  2. keygen: standalone go module in <run-tmp>/keygen (wgtypes.GeneratePrivateKey, GOPROXY=off)
  3. write <run-tmp>/a.yaml and <run-tmp>/b.yaml (0600; run tmp 0700, trap-deleted)
  4. route -n get default; ifconfig utun set; route -n get ${IP_A}; route -n get ${IP_B}; netstat -rn -> route-before.txt
  5. <run-tmp>/labctl up -c <run-tmp>/a.yaml  (background, log a.log)
  6. <run-tmp>/labctl up -c <run-tmp>/b.yaml  (background, log b.log)
  7. poll <= ${HANDSHAKE_WAIT_SECS}s: both utun* in ifconfig AND ping -c 1 -W 1000 ${IP_B} succeeds (handshake proof)
  8. <run-tmp>/labctl status -> status.txt (Darwin userspace prints: handshake: unavailable (userspace))
  9. during snapshots: ifconfig, netstat -rn, route -n get default -> re-assert default route unchanged (hard abort)
 10. ping -c ${PING_COUNT} -i 0.2 -W 1000 ${IP_B} -> ping.log (DIAGNOSTIC, inline p50/p95/p99)
 11. iperf3 if present: iperf3 -s -B ${IP_B} -1 (server on B) + iperf3 -c ${IP_B} -t ${IPERF_SECS} -> iperf3.log; else "iperf3: absent"
 12. teardown: SIGINT own PIDs A,B; wait each (bounded); if ${STATE_FILE} exists: <run-tmp>/labctl down (once)
 13. after snapshots: ifconfig, netstat -rn, route -n get default -> route-after.txt; residue verdict vs before
evidence dir (created only by a real/needs-sudo run): ${EVIDENCE_BASE}/<run-id>/
EOF
}

dry_run() {
  local snap_before snap_after
  echo "DIAGNOSTIC: darwin-real-utun --dry-run (no sudo, no build, no bring-up, zero state change)"
  echo "platform: $OS_NAME $OS_ARCH euid=$(id -u)"
  if [ "$OS_NAME" = "Darwin" ]; then
    snap_before="$(snapshot_routes)"
  else
    echo "precondition platform: WOULD FAIL (uname -s=$OS_NAME; real run requires Darwin)"
    snap_before="# snapshot skipped: route/ifconfig are Darwin-only (uname -s=$OS_NAME)"
  fi
  print_plan
  echo "--- route snapshot before ---"
  printf '%s\n' "$snap_before"
  if [ "$OS_NAME" = "Darwin" ]; then
    snap_after="$(snapshot_routes)"
  else
    snap_after="$snap_before"
  fi
  echo "--- route snapshot after ---"
  printf '%s\n' "$snap_after"
  if [ "$snap_before" = "$snap_after" ]; then
    echo "route snapshot before==after: yes"
  else
    echo "route snapshot before==after: NO"
    exit 1
  fi
  exit 0
}

needs_sudo_branch() {
  local sudo_out="$1" sudo_rc="$2" snap_before snap_after
  mkdir -p "$EVIDENCE_DIR" || {
    echo "FAIL: cannot create evidence dir $EVIDENCE_DIR" >&2
    exit 1
  }
  write_env_txt "needs-sudo" "$sudo_out" "$sudo_rc"
  snap_before="$(snapshot_routes)"
  printf '%s\n' "$snap_before" > "$EVIDENCE_DIR/route-before.txt"
  echo "DIAGNOSTIC: darwin-real-utun (needs-sudo precondition; no utun created, no route changed)"
  echo "platform: $OS_NAME $OS_ARCH euid=$(id -u)"
  echo "probe: sudo -n true -> exit=$sudo_rc stderr: $sudo_out"
  echo "snapshot: $EVIDENCE_DIR/route-before.txt"
  echo "needs sudo: run  sudo bash $SCRIPT_ABS"
  echo "  (interactive sudo required; this script never prompts and never self-escalates)"
  snap_after="$(snapshot_routes)"
  printf '%s\n' "$snap_after" > "$EVIDENCE_DIR/route-after.txt"
  if [ "$snap_before" = "$snap_after" ]; then
    echo "route snapshot before==after: yes (default route, utun set, peer /32 routes unchanged)"
  else
    echo "route snapshot before==after: NO"
    diff -u "$EVIDENCE_DIR/route-before.txt" "$EVIDENCE_DIR/route-after.txt" >&2 || true
    echo "evidence: $EVIDENCE_DIR"
    exit 1
  fi
  echo "utun set unchanged: yes"
  echo "evidence: $EVIDENCE_DIR"
  exit 77
}

percentile_of() {
  awk -v p="$1" '
    NF { n++; a[n] = $1 }
    END {
      if (n == 0) { print "NA"; exit }
      idx = int((p / 100) * n + 0.999999)
      if (idx < 1) idx = 1
      if (idx > n) idx = n
      printf "%.3f", a[idx]
    }'
}

wait_bounded() {
  local pid="$1" label="$2" wd rc
  if [ -z "$pid" ]; then
    return 0
  fi
  (
    sleep 10
    if kill -0 "$pid" 2>/dev/null; then
      echo "$label pid=$pid still alive after 10s -> SIGTERM"
      kill -TERM "$pid" 2>/dev/null
      sleep 2
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null
        echo "$label pid=$pid SIGKILL"
      fi
    fi
  ) &
  wd=$!
  wait "$pid" 2>/dev/null
  rc=$?
  kill "$wd" 2>/dev/null
  wait "$wd" 2>/dev/null
  echo "$label pid=$pid wait rc=$rc"
}

teardown_bringup() {
  if [ "${TORN_DOWN:-0}" -eq 1 ]; then
    return 0
  fi
  TORN_DOWN=1
  if [ -n "${IPERF_SRV_PID:-}" ]; then
    kill "$IPERF_SRV_PID" 2>/dev/null || true
    wait "$IPERF_SRV_PID" 2>/dev/null || true
    IPERF_SRV_PID=""
  fi
  {
    echo "# DIAGNOSTIC — teardown via own PIDs (tun-smoke.sh precedent) + labctl down once for leftovers"
    if [ -n "${PID_A:-}" ]; then
      if kill -0 "$PID_A" 2>/dev/null; then
        echo "SIGINT A pid=$PID_A"
        kill -INT "$PID_A" 2>/dev/null
      else
        echo "A pid=$PID_A already exited"
      fi
    fi
    if [ -n "${PID_B:-}" ]; then
      if kill -0 "$PID_B" 2>/dev/null; then
        echo "SIGINT B pid=$PID_B"
        kill -INT "$PID_B" 2>/dev/null
      else
        echo "B pid=$PID_B already exited"
      fi
    fi
    wait_bounded "${PID_A:-}" "A"
    wait_bounded "${PID_B:-}" "B"
    if [ -f "$STATE_FILE" ]; then
      echo "state file $STATE_FILE still present -> labctl down (once, leftovers only)"
      if [ -n "${BIN:-}" ] && [ -x "${BIN:-}" ]; then
        "$BIN" down 2>&1
        echo "labctl down rc=$?"
      else
        echo "labctl binary missing; labctl down skipped"
      fi
    else
      echo "state file $STATE_FILE absent -> labctl down not needed"
    fi
  } >> "$EVIDENCE_DIR/teardown.log" 2>&1
}

cleanup() {
  local rc=$?
  if [ "${CLEANED:-0}" -eq 0 ]; then
    CLEANED=1
    if [ "${REAL_STARTED:-0}" -eq 1 ]; then
      teardown_bringup
    fi
    if [ -n "${RUN_TMP:-}" ] && [ -d "$RUN_TMP" ]; then
      rm -rf "$RUN_TMP"
    fi
  fi
  exit "$rc"
}

signal_exit() {
  echo "signal: $1 received — tearing down" >&2
  exit "$2"
}

gen_keys_configs() {
  local kg ka kb priv_a pub_a priv_b pub_b
  kg="$RUN_TMP/keygen"
  mkdir -p "$kg" || return 1
  cat > "$kg/go.mod" <<'EOF'
module keygenprobe

go 1.23.1

require (
	golang.org/x/crypto v0.37.0
	golang.zx2c4.com/wireguard/wgctrl v0.0.0-20241231184526-a9ab2273dd10
)

require (
	golang.org/x/sys v0.32.0 // indirect
)
EOF
  cat > "$kg/go.sum" <<'EOF'
golang.org/x/crypto v0.37.0 h1:kJNSjF/Xp7kU0iB2Z+9viTPMW4EqqsrywMXLJOOsXSE=
golang.org/x/crypto v0.37.0/go.mod h1:vg+k43peMZ0pUMhYmVAWysMK35e6ioLh3wB8ZCAfbVc=
golang.org/x/sys v0.32.0 h1:s77OFDvIQeibCmezSnk/q6iAfkdiQaJi4VzroCFrN20=
golang.org/x/sys v0.32.0/go.mod h1:BJP2sWEmIv4KK5OTEluFJCKSidICx8ciO85XgH3Ak8k=
golang.zx2c4.com/wireguard/wgctrl v0.0.0-20241231184526-a9ab2273dd10 h1:3GDAcqdIg1ozBNLgPy4SLT84nfcBjr6rhGtXYtrkWLU=
golang.zx2c4.com/wireguard/wgctrl v0.0.0-20241231184526-a9ab2273dd10/go.mod h1:T97yPqesLiNrOYxkwmhMI0ZIlJDm+p0PMR8eRVeR5tQ=
EOF
  cat > "$kg/main.go" <<'EOF'
package main

import (
	"encoding/base64"
	"fmt"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		fmt.Println("ERR", err)
		return
	}
	pub := priv.PublicKey()
	fmt.Println(base64.StdEncoding.EncodeToString(priv[:]))
	fmt.Println(base64.StdEncoding.EncodeToString(pub[:]))
}
EOF
  ka="$(cd "$kg" && run_go run .)" || return 1
  kb="$(cd "$kg" && run_go run .)" || return 1
  priv_a="$(printf '%s\n' "$ka" | sed -n '1p')"
  pub_a="$(printf '%s\n' "$ka" | sed -n '2p')"
  priv_b="$(printf '%s\n' "$kb" | sed -n '1p')"
  pub_b="$(printf '%s\n' "$kb" | sed -n '2p')"
  if [ "${#priv_a}" -ne 44 ] || [ "${#pub_a}" -ne 44 ] || [ "${#priv_b}" -ne 44 ] || [ "${#pub_b}" -ne 44 ]; then
    echo "FAIL: keygen did not print two 44-char base64 keys per pair" >&2
    return 1
  fi
  (
    umask 077
    config_text_a "$priv_a" "$pub_b" > "$RUN_TMP/a.yaml"
    config_text_b "$priv_b" "$pub_a" > "$RUN_TMP/b.yaml"
  ) || return 1
  chmod 600 "$RUN_TMP/a.yaml" "$RUN_TMP/b.yaml"
  echo "keys/configs: written under run tmp (0600, trap-deleted); evidence gets redacted shapes only"
  return 0
}

real_run() {
  local deadline iface_a iface_b handshake_ok default_changed ping_ok residue_ok
  local ping_log sorted_times n_replies ping_rc iperf_log i

  RUN_TMP="$(mktemp -d "${TMPDIR:-/tmp}/woobeat-darwin-real-utun.XXXXXX")" || {
    echo "FAIL: mktemp run dir failed" >&2
    exit 1
  }
  chmod 700 "$RUN_TMP"
  trap cleanup EXIT
  trap 'signal_exit INT 130' INT
  trap 'signal_exit TERM 143' TERM

  mkdir -p "$EVIDENCE_DIR" || {
    echo "FAIL: cannot create evidence dir $EVIDENCE_DIR" >&2
    exit 1
  }
  write_env_txt "real" "$SUDO_OUT" "$SUDO_RC"

  # precondition 3: build labctl darwin
  detect_go
  if [ -z "$GO_BIN" ]; then
    echo "FAIL: go toolchain not found (needed to build labctl and generate keys)" >&2
    exit 1
  fi
  if ! ( cd "$REPO_ROOT" && run_go build -o "$RUN_TMP/labctl" ./cmd/labctl ) > "$RUN_TMP/build.log" 2>&1; then
    cat "$RUN_TMP/build.log" >&2
    echo "FAIL: labctl build failed" >&2
    exit 1
  fi
  BIN="$RUN_TMP/labctl"
  echo "build: $BIN"

  gen_keys_configs || {
    echo "FAIL: key/config generation failed" >&2
    exit 1
  }
  config_shapes_redacted > "$EVIDENCE_DIR/config-shape.txt"

  # before snapshots
  snapshot_routes > "$EVIDENCE_DIR/route-before.txt"
  ifconfig > "$EVIDENCE_DIR/ifconfig-before.txt" 2>&1 || true
  netstat -rn > "$EVIDENCE_DIR/netstat-rn-before.txt" 2>&1 || true
  default_route > "$RUN_TMP/default-route-before.txt"
  utun_set > "$RUN_TMP/utun-before.txt"

  echo "DIAGNOSTIC: darwin-real-utun real run (run-id: $RUN_ID)"
  echo "starting A (${ADDR_A} -> ${ADDR_B}) and B (${ADDR_B} -> ${ADDR_A}) ..."
  "$BIN" up -c "$RUN_TMP/a.yaml" > "$EVIDENCE_DIR/a.log" 2>&1 &
  PID_A=$!
  "$BIN" up -c "$RUN_TMP/b.yaml" > "$EVIDENCE_DIR/b.log" 2>&1 &
  PID_B=$!

  # handshake wait: bounded 30s; both utun* up in ifconfig AND >=1 peer ping reply
  handshake_ok=0
  deadline=$(( $(date +%s) + HANDSHAKE_WAIT_SECS ))
  while [ "$(date +%s)" -le "$deadline" ]; do
    iface_a="$(sed -n 's/.*interface \(utun[0-9][0-9]*\) up.*/\1/p' "$EVIDENCE_DIR/a.log" 2>/dev/null | head -n 1)"
    iface_b="$(sed -n 's/.*interface \(utun[0-9][0-9]*\) up.*/\1/p' "$EVIDENCE_DIR/b.log" 2>/dev/null | head -n 1)"
    if [ -n "$iface_a" ] && [ -n "$iface_b" ] && ifconfig "$iface_a" >/dev/null 2>&1 && ifconfig "$iface_b" >/dev/null 2>&1; then
      if ping -c 1 -W 1000 "$IP_B" >/dev/null 2>&1; then
        handshake_ok=1
        break
      fi
    fi
    if ! kill -0 "$PID_A" 2>/dev/null || ! kill -0 "$PID_B" 2>/dev/null; then
      break
    fi
    sleep 0.5
  done

  "$BIN" status > "$EVIDENCE_DIR/status.txt" 2>&1
  echo "status:"
  cat "$EVIDENCE_DIR/status.txt"

  # during snapshots + hard default-route assert
  snapshot_routes > "$EVIDENCE_DIR/route-during.txt"
  ifconfig > "$EVIDENCE_DIR/ifconfig-during.txt" 2>&1 || true
  netstat -rn > "$EVIDENCE_DIR/netstat-rn-during.txt" 2>&1 || true
  default_route > "$RUN_TMP/default-route-during.txt"
  default_changed=0
  if ! diff -q "$RUN_TMP/default-route-before.txt" "$RUN_TMP/default-route-during.txt" >/dev/null 2>&1; then
    default_changed=1
  fi

  ping_ok=0
  if [ "$handshake_ok" -ne 1 ]; then
    echo "FAIL: bring-up/handshake not proven within ${HANDSHAKE_WAIT_SECS}s (a.log/b.log):"
    cat "$EVIDENCE_DIR/a.log" "$EVIDENCE_DIR/b.log"
  fi
  if [ "$default_changed" -eq 1 ]; then
    echo "FAIL: default route changed during bring-up (hard abort):"
    diff -u "$RUN_TMP/default-route-before.txt" "$RUN_TMP/default-route-during.txt" || true
  fi

  if [ "$handshake_ok" -eq 1 ] && [ "$default_changed" -eq 0 ]; then
    # DIAGNOSTIC ping: bounded count, inline p50/p95/p99 percentiles
    ping_log="$EVIDENCE_DIR/ping.log"
    {
      echo "# DIAGNOSTIC — ping ${IP_B} from the host via the tunnel route (A->B peer tunnel IP); not gate evidence"
      echo "# cmd: ping -c ${PING_COUNT} -i 0.2 -W 1000 ${IP_B}"
    } > "$ping_log"
    ping -c "$PING_COUNT" -i 0.2 -W 1000 "$IP_B" >> "$ping_log" 2>&1
    ping_rc=$?
    sorted_times="$(awk -F'time=' '/time=/{split($2,a," "); print a[1]}' "$ping_log" | sort -n)"
    n_replies="$(printf '%s\n' "$sorted_times" | grep -cE '^[0-9]' || true)"
    {
      echo "# DIAGNOSTIC ping summary (ms): replies=$n_replies/$PING_COUNT rc=$ping_rc p50=$(printf '%s\n' "$sorted_times" | percentile_of 50) p95=$(printf '%s\n' "$sorted_times" | percentile_of 95) p99=$(printf '%s\n' "$sorted_times" | percentile_of 99)"
    } >> "$ping_log"
    if [ "$n_replies" -gt 0 ]; then
      ping_ok=1
    fi

    # optional iperf3 leg (bounded -t 5; absent -> recorded)
    iperf_log="$EVIDENCE_DIR/iperf3.log"
    if command -v iperf3 >/dev/null 2>&1; then
      {
        echo "# DIAGNOSTIC — iperf3 TCP ${IP_B} (server on B tunnel IP, client via A route), -t ${IPERF_SECS}; not gate evidence"
        echo "# cmd: iperf3 -s -B ${IP_B} -1 (background) ; iperf3 -c ${IP_B} -t ${IPERF_SECS}"
      } > "$iperf_log"
      iperf3 -s -B "$IP_B" -1 > "$EVIDENCE_DIR/iperf3-server.log" 2>&1 &
      IPERF_SRV_PID=$!
      sleep 1
      iperf3 -c "$IP_B" -t "$IPERF_SECS" >> "$iperf_log" 2>&1
      i=0
      while kill -0 "$IPERF_SRV_PID" 2>/dev/null && [ "$i" -lt 10 ]; do
        sleep 0.5
        i=$((i + 1))
      done
      if kill -0 "$IPERF_SRV_PID" 2>/dev/null; then
        kill "$IPERF_SRV_PID" 2>/dev/null || true
      fi
      wait "$IPERF_SRV_PID" 2>/dev/null || true
      IPERF_SRV_PID=""
    else
      {
        echo "# DIAGNOSTIC — iperf3 TCP leg"
        echo "iperf3: absent"
      } > "$iperf_log"
    fi
  fi

  teardown_bringup

  # after snapshots
  snapshot_routes > "$EVIDENCE_DIR/route-after.txt"
  ifconfig > "$EVIDENCE_DIR/ifconfig-after.txt" 2>&1 || true
  netstat -rn > "$EVIDENCE_DIR/netstat-rn-after.txt" 2>&1 || true
  utun_set > "$RUN_TMP/utun-after.txt"

  # residue verdict: exact default route match + utun set unchanged + no leftover /32 routes
  residue_ok=1
  {
    echo "# DIAGNOSTIC — residue verdict (after vs before)"
    echo "# default route: before vs after"
    if diff -u "$RUN_TMP/default-route-before.txt" <(default_route); then
      echo "default-route: identical"
    else
      residue_ok=0
    fi
    echo "# utun set: before vs after"
    if diff -u "$RUN_TMP/utun-before.txt" "$RUN_TMP/utun-after.txt"; then
      echo "utun-set: identical"
    else
      residue_ok=0
    fi
    echo "# leftover 10.191.0.2/10.191.0.3 routes (must be empty)"
    if netstat -rn 2>&1 | grep -E '^10\.191\.0\.(2|3)[[:space:]]'; then
      residue_ok=0
    else
      echo "peer-/32-routes: none"
    fi
  } > "$EVIDENCE_DIR/residue.txt" 2>&1

  if [ "$residue_ok" -eq 1 ]; then
    echo "residue: PASS" | tee -a "$EVIDENCE_DIR/residue.txt"
  else
    echo "residue: FAIL" | tee -a "$EVIDENCE_DIR/residue.txt"
  fi
  echo "evidence: $EVIDENCE_DIR"

  if [ "$residue_ok" -eq 1 ] && [ "$handshake_ok" -eq 1 ] && [ "$default_changed" -eq 0 ] && [ "$ping_ok" -eq 1 ]; then
    exit 0
  fi
  exit 1
}

# ---------- main ----------

if [ "$#" -gt 1 ]; then
  echo "darwin-real-utun: too many arguments (want at most --dry-run)" >&2
  usage >&2
  exit 2
fi
if [ "$#" -eq 1 ]; then
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "darwin-real-utun: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
fi

if [ "$DRY_RUN" -eq 1 ]; then
  dry_run
fi

if [ "$OS_NAME" != "Darwin" ]; then
  echo "FAIL: precondition platform: uname -s=$OS_NAME (need Darwin)" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  SUDO_OUT="$(sudo -n true 2>&1)"
  SUDO_RC=$?
  if [ "$SUDO_RC" -ne 0 ]; then
    needs_sudo_branch "$SUDO_OUT" "$SUDO_RC"
  fi
  mkdir -p "$EVIDENCE_DIR" || exit 1
  write_env_txt "needs-sudo (sudo -n available; script does not self-escalate)" "$SUDO_OUT" "$SUDO_RC"
  echo "DIAGNOSTIC: darwin-real-utun (non-root; sudo -n probe succeeded but this script never self-escalates)"
  echo "probe: sudo -n true -> exit=$SUDO_RC"
  echo "needs sudo: run  sudo bash $SCRIPT_ABS"
  echo "evidence: $EVIDENCE_DIR"
  exit 77
fi

REAL_STARTED=1
real_run
exit $?
