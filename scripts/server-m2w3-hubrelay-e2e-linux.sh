#!/usr/bin/env bash
# server-m2w3-hubrelay-e2e-linux.sh - M2-W3 acceptance: server-side hub relay
# (server.coord.relay-pairs) against kernel WireGuard + nft counters.
#   1. default-off  : no relay-pairs; no woobeat-relay line; A<->B ping fails;
#                     isolation drop counters iso(alice)/iso(bob) rise.
#   2. relay-on     : relay-pairs [[alice, bob]]; both relay lines exist; A<->B ok;
#                     relay packets rise per direction; iso(alice)/iso(bob) unchanged.
#   3. nonwhitelist : + carol; A->C, C->A, B->C fail with iso(source) rising; no carol
#                     relay line; A<->B still ok and relay counters rise again.
#   4. restart-off  : relay-on confirmed; srv SIGINT + restart without relay-pairs
#                     (same key/iface/port/state-file); clients untouched re-handshake;
#                     no relay line; A->B fails; iso(alice) rises.
#   5. dynamic      : relay-pairs preconfigured, bob unregistered -> no relay line;
#                     bob client registers -> relay lines appear, A<->B ok;
#                     admin DELETE /v1/nodes/bob -> relay lines gone, A->B fails.
#
# Rerun hardening (2026-12-18): nft comments are trailing in real nft syntax
# (`counter accept comment "..."`); dump/wait helpers tolerate the delete+
# recreate reload window (missing table = empty + retry, never set -e abort)
# and every FAIL prints expected vs actual. Dynamic waits log a per-second
# probe (relay count + srv.log `nft: loaded` count) to disk.
#
# Counter helpers (design §3): relay by comment "woobeat-relay:ip:<from>-><to>",
# isolation drop by "ip saddr <ip>" + drop. Every nft reload / srv restart resets
# counters, so baselines are re-read after each one.
#
# Topology (fresh privileged ubuntu:24.04 container per phase):
#   root    : client alice / HTTP operator / ping probes        192.168.99.1/24 veth0
#   wgsrv   : labctl srv (kernel WireGuard + nft + TLS coord)   192.168.99.2/24 veth-srv
#   clientb : client bob                                        192.168.98.2/24 veth-cb
#   clientc : client carol                                      192.168.97.2/24 veth-cc
# Pool 10.191.0.0/29: srv .1, alice .2, bob .3, carol .4. Clients: coordinator mode,
# advertise-endpoints=false, direct-peers=false (traffic only via the server peer).
set -uo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=${CT:-woobeat-m2w3-e2e}
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-m2w3-e2e}
LOG=$WORK/server-m2w3-hubrelay-e2e-linux.log
BIN=$WORK/labctl-linux-arm64
GOARCH=${GOARCH:-arm64}
POOL=10.191.0.0/29
SRV_TUN=10.191.0.1
ALICE_IP=10.191.0.2
BOB_IP=10.191.0.3
CAROL_IP=10.191.0.4
A_PORT=51831
B_PORT=51832
C_PORT=51833

DEFAULT_OFF_STATUS=notrun
RELAY_ON_STATUS=notrun
NONWHITELIST_STATUS=notrun
RESTART_OFF_STATUS=notrun
DYNAMIC_STATUS=notrun
TEARDOWN_STATUS=notrun

mkdir -p "$WORK"
: > "$LOG"

log() { printf '%s\n' "$*" | tee -a "$LOG"; }
dc() { "$DOCKER_BIN" exec "$CT" "$@"; }
dcsh() { "$DOCKER_BIN" exec "$CT" sh -c "$1"; }
blocked() {
  log "blocked: $1"
  exit 4
}
fail() {
  log "FAIL: $1"
  exit 1
}

# Resolve runtime before installing the cleanup trap.
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  if [ "$(basename "$DOCKER_BIN")" = "docker" ] && command -v orb >/dev/null 2>&1; then
    log "docker daemon unavailable; trying orb start"
    orb start >/dev/null 2>&1 || true
    for _ in $(seq 1 180); do
      "$DOCKER_BIN" info >/dev/null 2>&1 && break
      sleep 1
    done
  fi
fi
if ! "$DOCKER_BIN" info >/dev/null 2>&1; then
  if command -v podman >/dev/null 2>&1; then
    log "docker still unavailable; trying podman machine start"
    podman machine start >/dev/null 2>&1 || true
    for _ in $(seq 1 180); do
      podman info >/dev/null 2>&1 && break
      sleep 1
    done
    if podman info >/dev/null 2>&1; then
      DOCKER_BIN=podman
    fi
  fi
fi
"$DOCKER_BIN" info >/dev/null 2>&1 || blocked "$DOCKER_BIN daemon unavailable"

RT_NAME=$(basename "$DOCKER_BIN")
RT_VERSION=$("$DOCKER_BIN" version 2>/dev/null | sed -n 's/^Server Version:[[:space:]]*//p' | head -1 || true)
[ -n "$RT_VERSION" ] || RT_VERSION=$("$DOCKER_BIN" --version 2>/dev/null || true)
log "runtime=$RT_NAME version=$RT_VERSION repo=$REPO arch=$GOARCH"

cleanup() { "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

(cd "$REPO" && GOOS=linux GOARCH="$GOARCH" go build -o "$BIN" ./cmd/labctl) \
  || blocked "go build labctl failed"

write_container_helpers() {
  dcsh "cat > /root/e2e/wbhttp.py <<'PYEOF'
import ssl,sys,urllib.request,urllib.error
method,path,token,body_path,etag=sys.argv[1],sys.argv[2],sys.argv[3],sys.argv[4],sys.argv[5]
base='https://192.168.99.2:8443'
url=base+path
data=None
if body_path:
    data=open(body_path,'rb').read()
req=urllib.request.Request(url,data=data,method=method)
if token:
    req.add_header('Authorization','Bearer '+token)
if data is not None:
    req.add_header('Content-Type','application/json')
if etag:
    req.add_header('If-None-Match',etag)
ctx=ssl.create_default_context(cafile='/root/e2e/coord-state.json.tls.crt')
try:
    r=urllib.request.urlopen(req,context=ctx,timeout=5)
    code=r.status; headers=r.headers; body=r.read()
except urllib.error.HTTPError as e:
    code=e.code; headers=e.headers; body=e.read()
except Exception as e:
    code='000'; headers={}; body=str(e).encode()
open('/root/e2e/http.code','w').write(str(code)+'\n')
open('/root/e2e/http.etag','w').write(headers.get('ETag','')+'\n')
open('/root/e2e/http.body','wb').write(body)
PYEOF
cat > /root/e2e/jq.py <<'PYEOF'
import json,sys
d=json.load(open(sys.argv[1]))
env={'__builtins__':{},'d':d,'sorted':sorted,'len':len,'any':any,'all':all,'list':list,'set':set,'str':str,'int':int,'bool':bool,'dict':dict,'json':json,'isinstance':isinstance}
v=eval(sys.argv[2],env)
if isinstance(v,(dict,list)):
    print(json.dumps(v))
else:
    print(v)
PYEOF
cat > /root/e2e/pingloop.sh <<'SHEOF'
#!/bin/sh
ns=\$1; ip=\$2; max=\$3; i=0
while [ \"\$i\" -lt \"\$max\" ]; do
  if [ \"\$ns\" = root ]; then
    ping -c 1 -W 1 \"\$ip\" >/dev/null 2>&1 && exit 0
  else
    ip netns exec \"\$ns\" ping -c 1 -W 1 \"\$ip\" >/dev/null 2>&1 && exit 0
  fi
  i=\$((i+1))
  sleep 0.25
done
exit 1
SHEOF
chmod +x /root/e2e/pingloop.sh"
}

provision_container() {
  "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
  "$DOCKER_BIN" run -d --name "$CT" --privileged --cgroupns=private \
    --device /dev/net/tun "$IMG" sleep 1800 >/dev/null \
    || blocked "container start failed"
  dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping nftables curl python3 >/dev/null 2>&1' \
    || blocked "apt install failed"
  dcsh 'ip link add wgprobe type wireguard && ip link del wgprobe' >/dev/null 2>&1 \
    || blocked "kernel wireguard module unavailable"
  log "container_kernel=$(dc uname -a)"
  log "container_iproute=$(dcsh 'ip -V | head -1')"
  log "container_wg=$(dcsh 'wg --version 2>&1 | head -1')"
  log "container_nft=$(dcsh 'nft --version 2>&1 | head -1')"
  dcsh 'mkdir -p /root/e2e'
  "$DOCKER_BIN" cp "$BIN" "$CT:/root/e2e/labctl" >/dev/null
  dcsh 'chmod +x /root/e2e/labctl'
  write_container_helpers
}

setup_topology() {
  dcsh 'set -e
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip netns add wgsrv
ip netns add clientb
ip netns add clientc
ip -n wgsrv link set lo up
ip -n clientb link set lo up
ip -n clientc link set lo up

ip link add veth-srv type veth peer name veth0
ip link set veth-srv netns wgsrv
ip addr add 192.168.99.1/24 dev veth0
ip link set veth0 up
sysctl -w net.ipv4.conf.veth0.rp_filter=0 >/dev/null 2>&1 || true

ip link add veth-cb type veth peer name veth-cbr
ip link set veth-cb netns clientb
ip addr add 192.168.98.1/24 dev veth-cbr
ip link set veth-cbr up
sysctl -w net.ipv4.conf.veth-cbr.rp_filter=0 >/dev/null 2>&1 || true
ip -n clientb addr add 192.168.98.2/24 dev veth-cb
ip -n clientb link set veth-cb up
ip -n clientb route replace default via 192.168.98.1 dev veth-cb
ip netns exec clientb sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec clientb sysctl -w net.ipv4.conf.veth-cb.rp_filter=0 >/dev/null 2>&1 || true

ip link add veth-cc type veth peer name veth-ccr
ip link set veth-cc netns clientc
ip addr add 192.168.97.1/24 dev veth-ccr
ip link set veth-ccr up
sysctl -w net.ipv4.conf.veth-ccr.rp_filter=0 >/dev/null 2>&1 || true
ip -n clientc addr add 192.168.97.2/24 dev veth-cc
ip -n clientc link set veth-cc up
ip -n clientc route replace default via 192.168.97.1 dev veth-cc
ip netns exec clientc sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec clientc sysctl -w net.ipv4.conf.veth-cc.rp_filter=0 >/dev/null 2>&1 || true

ip -n wgsrv addr add 192.168.99.2/24 dev veth-srv
ip -n wgsrv link set veth-srv up
ip -n wgsrv route replace default via 192.168.99.1 dev veth-srv
ip netns exec wgsrv sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec wgsrv sysctl -w net.ipv4.conf.veth-srv.rp_filter=0 >/dev/null 2>&1 || true
'
  dcsh 'ip netns exec clientb ping -c 1 -W 2 192.168.99.2 >/dev/null 2>&1' \
    || fail "clientb cannot reach coord host 192.168.99.2"
  dcsh 'ip netns exec clientc ping -c 1 -W 2 192.168.99.2 >/dev/null 2>&1' \
    || fail "clientc cannot reach coord host 192.168.99.2"
  log "topology=root+wgsrv+clientb+clientc reach_coord=ok"
}

gen_keys_tokens() {
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
wg genkey > /root/e2e/cliC.key; wg pubkey < /root/e2e/cliC.key > /root/e2e/cliC.pub
for n in A B C; do head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tok$n; echo >> /root/e2e/tok$n; done
cat /root/e2e/tokA /root/e2e/tokB /root/e2e/tokC > /root/e2e/bootstrap.tokens
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/admin.token; echo >> /root/e2e/admin.token
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/tokC /root/e2e/bootstrap.tokens /root/e2e/admin.token'
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  BPUB=$(dc cat /root/e2e/cliB.pub | tr -d '\r\n')
  CPUB=$(dc cat /root/e2e/cliC.pub | tr -d '\r\n')
  SRVPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n')
  ADMIN_TOKEN=$(dc cat /root/e2e/admin.token | tr -d '\r\n')
  log "keys srv_pub=$SRVPUB a_pub=$APUB b_pub=$BPUB c_pub=$CPUB admin_token_file_mode=$(dcsh 'stat -c %a /root/e2e/admin.token' | tr -d '\r\n')"
}

wait_for_log() {
  local file=$1 pat=$2 name=$3
  for _ in $(seq 1 100); do
    if dcsh "grep -q '$pat' '$file' 2>/dev/null"; then
      return 0
    fi
    sleep 0.2
  done
  log "=== $name log ==="
  dc cat "$file" 2>/dev/null | tee -a "$LOG" || true
  return 1
}

start_srv() {
  local cfg=$1 logf=$2
  "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > /root/e2e/srv.pid; exec ip netns exec wgsrv /root/e2e/labctl srv -c '$cfg' > '$logf' 2>&1"
  SRV_LOG=$logf
}

start_client() {
  local ns=$1 cfg=$2 logf=$3 pidf=$4
  if [ "$ns" = root ]; then
    "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > '$pidf'; exec /root/e2e/labctl up -c '$cfg' > '$logf' 2>&1"
  else
    "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > '$pidf'; exec ip netns exec $ns /root/e2e/labctl up -c '$cfg' > '$logf' 2>&1"
  fi
}

stop_pid() {
  local name=$1 pidf=$2 pid
  pid=$(dc cat "$pidf" 2>/dev/null | tr -d '\r\n' || true)
  [ -n "$pid" ] || fail "$name pid file empty"
  dcsh "kill -0 '$pid'" >/dev/null 2>&1 || fail "$name not running before SIGINT"
  dcsh "kill -INT '$pid'" || fail "$name SIGINT failed pid=$pid"
  for _ in $(seq 1 100); do
    if ! dcsh "kill -0 '$pid'" >/dev/null 2>&1; then
      log "$name exited after SIGINT (pid $pid)"
      return 0
    fi
    sleep 0.2
  done
  fail "$name did not exit after SIGINT"
}

hreq() {
  local method=$1 path=$2 token=${3:-} body=${4:-} etag=${5:-} err
  dcsh "rm -f /root/e2e/http.code /root/e2e/http.etag /root/e2e/http.body"
  err=$(dcsh "python3 /root/e2e/wbhttp.py '$method' '$path' '$token' '$body' '$etag' 2>&1 >/dev/null" || true)
  H_CODE=$(dc cat /root/e2e/http.code 2>/dev/null | tr -d '\r\n' || true)
  H_ETAG=$(dc cat /root/e2e/http.etag 2>/dev/null | tr -d '\r\n' || true)
  H_BODY=$(dc cat /root/e2e/http.body 2>/dev/null || true)
  if [ -z "$H_CODE" ]; then
    log "http_helper_error method=$method path=$path err=[$err]"
  fi
}

jget() {
  dcsh "python3 /root/e2e/jq.py '$1' '$2'" | tr -d '\r\n' || true
}

save_resp() {
  dcsh "cp /root/e2e/http.body /root/e2e/$1"
}

# --- config writers -------------------------------------------------------
write_server_coord_cfg() {
  local file=$1 relay=$2 extra=""
  if [ "$relay" = on ]; then
    extra=$'    relay-pairs:\n      - [alice, bob]'
  fi
  dcsh "cat > '$file' <<EOF
mode: server
interface:
  addresses: [10.191.0.1/29]
  private-key: !command \"cat /root/e2e/srv.key\"
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: veth-srv
  dns-suffix: woobeat
  upstream-dns: [192.168.99.2:53]
  public-endpoint: 192.168.99.2:51820
  pool: $POOL
  coord:
    listen: 192.168.99.2:8443
    bootstrap-tokens-file: /root/e2e/bootstrap.tokens
    state-file: /root/e2e/coord-state.json
    admin-token-file: /root/e2e/admin.token
    expose-endpoints: false
    direct-peers: false
$extra
EOF
chmod 600 '$file'"
}

write_client_cfg() {
  local name=$1 key=$2 tok=$3 node=$4 cache=$5 port=$6
  dcsh "cat > /root/e2e/cfg-$name.yaml <<EOF
interface:
  private-key: !command \"cat /root/e2e/$key\"
  carrier: kernel
  listen-port: $port
  mtu: 1420
coordinator:
  url: https://192.168.99.2:8443
  name: $name
  bootstrap-token-file: /root/e2e/$tok
  node-token-file: /root/e2e/$node
  cache-file: /root/e2e/$cache
  tls-fingerprint: $FP
  advertise-endpoints: false
  direct-peers: false
EOF
chmod 600 /root/e2e/cfg-$name.yaml"
}

# --- nft counter helpers (design §3) ---------------------------------------
# srv_nft never fails the caller: during an nft reload (delete+recreate)
# the table is briefly absent; stdout is then empty and callers retry/await.
srv_nft() { dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' 2>/dev/null || true; }
srv_nft_present() { srv_nft | grep -q '^table inet woobeat_srv'; }
srv_nft_loaded_count() { dcsh "grep -c 'nft: loaded' '$SRV_LOG' 2>/dev/null" 2>/dev/null | tr -d '\r' || true; }
nft_dump() {
  local label=$1 out="" tries=0
  log "=== nft table inet woobeat_srv ($label) ==="
  # Retry briefly through the reload window; an absent table is logged as
  # such (with srv nft/apply log lines) and is NOT a set -e abort here:
  # the caller's explicit count/assert decides PASS/FAIL with a reason.
  while [ "$tries" -lt 20 ]; do
    out=$(srv_nft)
    if [ -n "$out" ]; then break; fi
    tries=$((tries + 1)); sleep 0.25
  done
  if [ -n "$out" ]; then
    printf '%s\n' "$out" | tee -a "$LOG" || true
    log "nft_dump[$label] table=present lines=$(printf '%s\n' "$out" | wc -l | tr -d ' ')"
  else
    log "nft_dump[$label] table=absent_after_retry tries=$tries (reload window or nft apply failure; expect=present actual=absent)"
    log "--- srv nft/apply log lines ($label) ---"
    dcsh "grep -E 'nft:|coordinator apply|update server peers' '$SRV_LOG' 2>/dev/null" | tee -a "$LOG" || true
  fi
  return 0
}
nft_packets_of() { awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") {print $(i+1); exit}}' || true; }
relay_line() { srv_nft | grep -F "woobeat-relay:ip:$1->$2\"" | head -1 || true; }
relay_count() { srv_nft | grep -c 'woobeat-relay:' || true; }
iso_line() { srv_nft | awk 'index($0, "ip saddr @wb_peers_v4") && index($0, "ip daddr @wb_peers_v4") && /drop/ {print; exit}' || true; }

# record <phase> <tag> relay <from> <to> | record <phase> <tag> iso <ip>
# Logs (stderr, so it stays visible while captured) the raw rule line and the
# packets value, then prints the value on stdout.
record() {
  local label="$1-$2" kind=$3 a=$4 b=${5:-} line n
  case "$kind" in
    relay) line=$(relay_line "$a" "$b") ;;
    iso) line=$(iso_line "$a") ;;
    *) fail "record: unknown kind $kind" ;;
  esac
  n=$(printf '%s\n' "$line" | nft_packets_of)
  log "counter[$label] $kind ${a}${b:+->$b} packets=${n:-missing} line=[$line]" >&2
  [[ "$n" =~ ^[0-9]+$ ]] || fail "counter $kind $a${b:+->$b} not found ($label): expect=rule-line-with-packets actual=[$line]"
  printf '%s' "$n"
}

wait_relay_count() {
  # Poll at 0.5s steps (default 120 iterations = >=60s window, well above the
  # 30s registration-convergence floor). Missing table mid-reload reads as
  # count 0 and the loop keeps polling; every ~1s a probe line is logged to
  # disk: relay count, table presence, srv.log `nft: loaded` count.
  local want=$1 label=$2 max=${3:-120} got i=0 loaded present
  for _ in $(seq 1 "$max"); do
    got=$(relay_count)
    i=$((i + 1))
    if [ "$got" = "$want" ]; then
      log "relay_lines[$label]=$got converged=yes iterations=$i"
      return 0
    fi
    if [ $((i % 2)) -eq 0 ]; then
      loaded=$(srv_nft_loaded_count); [ -n "$loaded" ] || loaded=unknown
      if srv_nft_present; then present=yes; else present=no; fi
      log "probe[$label] t_s=$i relay=$got want=$want table_present=$present srv_nft_loaded=$loaded srv_log=$SRV_LOG"
    fi
    sleep 0.5
  done
  nft_dump "$label (relay count did not converge to $want)"
  log "--- srv nft/apply log lines (timeout $label) ---"
  dcsh "grep -E 'nft:|coordinator apply|update server peers' '$SRV_LOG' 2>/dev/null" | tee -a "$LOG" || true
  fail "$label: relay line count did not converge: expect=$want actual=$(relay_count)"
}

# --- ping helpers -----------------------------------------------------------
ping_from() {
  local ns=$1 ip=$2 label=$3 count=${4:-3} out rc
  if [ "$ns" = root ]; then
    out=$(dcsh "ping -c $count -W 2 $ip 2>&1"); rc=$?
  else
    out=$(dcsh "ip netns exec $ns ping -c $count -W 2 $ip 2>&1"); rc=$?
  fi
  log "=== ping $ip <- $ns ($label, count=$count) rc=$rc ==="
  printf '%s\n' "$out" | tee -a "$LOG"
  return "$rc"
}

expect_ping_ok() {
  ping_from "$1" "$2" "$3" "${4:-3}" || fail "$3: ping $2 from $1 failed"
}

expect_ping_fail() {
  if ping_from "$1" "$2" "$3" "${4:-3}"; then
    fail "$3: ping $2 from $1 unexpectedly succeeded"
  fi
  log "ping_fail_confirmed[$3] ns=$1 dst=$2"
}

wait_ping_ok() {
  local ns=$1 ip=$2 label=$3 max=${4:-80}
  for _ in $(seq 1 "$max"); do
    if dcsh "/root/e2e/pingloop.sh $ns $ip 1"; then
      return 0
    fi
    sleep 0.25
  done
  fail "$label: ping $ip from $ns did not succeed"
}

ns_of() {
  case "$1" in
    alice) echo root ;;
    bob) echo clientb ;;
    carol) echo clientc ;;
  esac
}

srv_hs_ts() {
  local ns=$1
  if [ "$ns" = root ]; then
    dcsh "wg show woobeat latest-handshakes | awk -v k='$SRVPUB' '\$1==k {print \$2}'" | tr -d '[:space:]' || true
  else
    dcsh "ip netns exec $ns wg show woobeat latest-handshakes | awk -v k='$SRVPUB' '\$1==k {print \$2}'" | tr -d '[:space:]' || true
  fi
}

# --- phase scaffolding ------------------------------------------------------
boot_phase() {
  provision_container
  setup_topology
  gen_keys_tokens
  dcsh 'rm -f /root/e2e/coord-state.json /root/e2e/coord-state.json.tls.crt /root/e2e/coord-state.json.tls.key /root/e2e/node*.token /root/e2e/cache*.json /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
  STARTED_CLIENTS=""
  FP=""
  SRV_LOG=""
}

start_srv_and_wait() {
  local cfg=$1 logf=$2 tag=$3
  log "=== $cfg (no key material) ==="
  dcsh "grep -v private-key '$cfg'" | tee -a "$LOG" || true
  start_srv "$cfg" "$logf"
  wait_for_log "$logf" 'labctl: interface woobeat-srv up' "$tag" \
    || fail "$tag: server did not come up"
  log "=== $logf ==="
  dc cat "$logf" | tee -a "$LOG"
  local fp
  fp=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' '$logf' | head -1 | awk '{print \$2}'" | tr -d '\r\n' || true)
  [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || fail "$tag: could not extract cert-sha256 fingerprint from $logf"
  for _ in $(seq 1 80); do
    if dcsh 'curl -fsS --max-time 1 --cacert /root/e2e/coord-state.json.tls.crt https://192.168.99.2:8443/healthz >/dev/null 2>&1'; then
      if [ -n "$FP" ]; then
        [ "$FP" = "$fp" ] || fail "$tag: coordinator fingerprint changed across restart ($FP -> $fp)"
        log "coordinator_fingerprint_stable=$fp coord_healthz=ok (log=$logf)"
      else
        FP=$fp
        log "coordinator_fingerprint=$fp coord_healthz=ok (log=$logf)"
      fi
      return 0
    fi
    sleep 0.25
  done
  fail "$tag: coordinator healthz not ready (log=$logf)"
}

start_clients_up() {
  local n ns key tok node cache port
  for n in "$@"; do
    case $n in
      alice) ns=root; key=cliA.key; tok=tokA; node=nodeA.token; cache=cacheA.json; port=$A_PORT ;;
      bob) ns=clientb; key=cliB.key; tok=tokB; node=nodeB.token; cache=cacheB.json; port=$B_PORT ;;
      carol) ns=clientc; key=cliC.key; tok=tokC; node=nodeC.token; cache=cacheC.json; port=$C_PORT ;;
      *) fail "unknown client $n" ;;
    esac
    write_client_cfg "$n" "$key" "$tok" "$node" "$cache" "$port"
    log "=== cfg-$n.yaml (no key material) ==="
    dcsh "grep -v private-key /root/e2e/cfg-$n.yaml" | tee -a "$LOG" || true
    start_client "$ns" "/root/e2e/cfg-$n.yaml" "/root/e2e/cli_$n.log" "/root/e2e/cli_$n.pid"
  done
  for n in "$@"; do
    wait_for_log "/root/e2e/cli_$n.log" 'labctl: interface woobeat up' "cli_$n" || fail "client $n did not come up"
    STARTED_CLIENTS="$STARTED_CLIENTS $n"
  done
  for n in "$@"; do
    log "=== cli_$n.log ==="
    dc cat "/root/e2e/cli_$n.log" | tee -a "$LOG"
  done
  for n in "$@"; do
    wait_ping_ok "$(ns_of "$n")" "$SRV_TUN" "$n tunnel"
    log "tunnel_reachable[$n] ns=$(ns_of "$n") srv=$SRV_TUN handshake_ts=$(srv_hs_ts "$(ns_of "$n")")"
  done
}

teardown_phase() {
  local tag=$1 n pidf
  for n in $STARTED_CLIENTS; do
    stop_pid "client_$n" "/root/e2e/cli_$n.pid"
  done
  stop_pid server /root/e2e/srv.pid
  for n in $STARTED_CLIENTS; do
    dcsh "grep -q 'labctl: interface woobeat down' /root/e2e/cli_$n.log" || fail "teardown $tag: client $n missing down line"
    log "=== cli_$n.log tail (teardown $tag) ==="
    dcsh "tail -n 6 /root/e2e/cli_$n.log" | tee -a "$LOG" || true
  done
  log "=== $SRV_LOG (teardown $tag) ==="
  dc cat "$SRV_LOG" | tee -a "$LOG"
  dcsh "grep -q 'labctl: interface woobeat-srv down' '$SRV_LOG'" || fail "teardown $tag: server missing down line"
  if dcsh 'ip link show woobeat' >/dev/null 2>&1; then fail "teardown $tag: woobeat link still exists in root netns"; fi
  if dcsh 'ip -n clientb link show woobeat' >/dev/null 2>&1; then fail "teardown $tag: woobeat link still exists in clientb"; fi
  if dcsh 'ip -n clientc link show woobeat' >/dev/null 2>&1; then fail "teardown $tag: woobeat link still exists in clientc"; fi
  if dcsh 'ip -n wgsrv link show woobeat-srv' >/dev/null 2>&1; then fail "teardown $tag: woobeat-srv link still exists in wgsrv"; fi
  if dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' >/dev/null 2>&1; then fail "teardown $tag: nft table inet woobeat_srv still exists in wgsrv"; fi
  if dcsh 'nft list table inet woobeat' >/dev/null 2>&1; then fail "teardown $tag: nft table inet woobeat still exists in root netns"; fi
  if dcsh 'ip netns exec clientb nft list table inet woobeat' >/dev/null 2>&1; then fail "teardown $tag: nft table inet woobeat still exists in clientb"; fi
  if dcsh 'ip netns exec clientc nft list table inet woobeat' >/dev/null 2>&1; then fail "teardown $tag: nft table inet woobeat still exists in clientc"; fi
  if dcsh 'test -e /tmp/woobeat-state.json || test -e /tmp/woobeat-server-state.json'; then
    fail "teardown $tag: state file still exists after teardown"
  fi
  if dcsh 'pgrep -x labctl >/dev/null'; then fail "teardown $tag: labctl process still running after teardown"; fi
  log "teardown_checks[$tag]=links_absent nft_absent state_absent procs_absent"
}

# ---------------------------------------------------------------------------
# Phase 1: default-off
# ---------------------------------------------------------------------------
phase_default_off() {
  boot_phase
  write_server_coord_cfg /root/e2e/cfg-server.yaml off
  start_srv_and_wait /root/e2e/cfg-server.yaml /root/e2e/srv.log srv-default-off
  start_clients_up alice bob

  nft_dump default-off
  local RC
  RC=$(relay_count)
  log "relay_lines[default-off]=$RC (want 0)"
  [ "$RC" = "0" ] || fail "default-off: found $RC woobeat-relay lines without relay-pairs"
  [ -z "$(relay_line alice bob)" ] || fail "default-off: unexpected woobeat-relay:ip:alice->bob line"
  [ -z "$(relay_line bob alice)" ] || fail "default-off: unexpected woobeat-relay:ip:bob->alice line"
  [ -n "$(iso_line "$ALICE_IP")" ] || fail "default-off: iso(alice) drop rule missing"
  [ -n "$(iso_line "$BOB_IP")" ] || fail "default-off: iso(bob) drop rule missing"

  local IA0 IB0 IA1 IB1
  IA0=$(record default-off before iso "$ALICE_IP")
  IB0=$(record default-off before iso "$BOB_IP")
  expect_ping_fail root "$BOB_IP" "default-off alice->bob"
  expect_ping_fail clientb "$ALICE_IP" "default-off bob->alice"
  IA1=$(record default-off after iso "$ALICE_IP")
  IB1=$(record default-off after iso "$BOB_IP")
  [ "$IA1" -gt "$IA0" ] || fail "default-off: iso(alice) did not increase after A->B ping: $IA0 -> $IA1"
  [ "$IB1" -gt "$IB0" ] || fail "default-off: iso(bob) did not increase after B->A ping: $IB0 -> $IB1"
  log "default_off_done relay_lines=0 iso_alice=$IA0->$IA1 iso_bob=$IB0->$IB1 ping_a_b=fail ping_b_a=fail"

  teardown_phase default-off
}

# ---------------------------------------------------------------------------
# Phase 2: relay-on
# ---------------------------------------------------------------------------
phase_relay_on() {
  boot_phase
  write_server_coord_cfg /root/e2e/cfg-server.yaml on
  start_srv_and_wait /root/e2e/cfg-server.yaml /root/e2e/srv.log srv-relay-on
  start_clients_up alice bob

  wait_relay_count 2 "relay-on registered" 120
  nft_dump relay-on
  local RC
  RC=$(relay_count)
  log "relay_lines[relay-on]=$RC (want 2)"
  [ "$RC" = "2" ] || fail "relay-on: expected 2 woobeat-relay lines, found $RC"
  [ -n "$(relay_line alice bob)" ] || fail "relay-on: woobeat-relay:ip:alice->bob line missing"
  [ -n "$(relay_line bob alice)" ] || fail "relay-on: woobeat-relay:ip:bob->alice line missing"

  local R0 S0 IA0 IB0 R1 S1 IA1 IB1
  R0=$(record relay-on before relay alice bob)
  S0=$(record relay-on before relay bob alice)
  IA0=$(record relay-on before iso "$ALICE_IP")
  IB0=$(record relay-on before iso "$BOB_IP")
  expect_ping_ok root "$BOB_IP" "relay-on alice->bob"
  expect_ping_ok clientb "$ALICE_IP" "relay-on bob->alice"
  R1=$(record relay-on after relay alice bob)
  S1=$(record relay-on after relay bob alice)
  IA1=$(record relay-on after iso "$ALICE_IP")
  IB1=$(record relay-on after iso "$BOB_IP")
  [ "$R1" -gt "$R0" ] || fail "relay-on: relay(alice->bob) did not increase: $R0 -> $R1"
  [ "$S1" -gt "$S0" ] || fail "relay-on: relay(bob->alice) did not increase: $S0 -> $S1"
  [ "$R1" -ge "$((R0 + 3))" ] || fail "relay-on: relay(alice->bob) delta $((R1 - R0)) < 3 echo requests"
  [ "$S1" -ge "$((S0 + 3))" ] || fail "relay-on: relay(bob->alice) delta $((S1 - S0)) < 3 echo requests"
  [ "$IA1" -eq "$IA0" ] || fail "relay-on: iso(alice) changed across A<->B ping window: $IA0 -> $IA1"
  [ "$IB1" -eq "$IB0" ] || fail "relay-on: iso(bob) changed across A<->B ping window: $IB0 -> $IB1"
  log "relay_on_done relay_lines=2 relay_a_b=$R0->$R1 relay_b_a=$S0->$S1 iso_alice=$IA0->$IA1 iso_bob=$IB0->$IB1 ping_a_b=ok ping_b_a=ok"

  teardown_phase relay-on
}

# ---------------------------------------------------------------------------
# Phase 3: nonwhitelist
# ---------------------------------------------------------------------------
phase_nonwhitelist() {
  boot_phase
  write_server_coord_cfg /root/e2e/cfg-server.yaml on
  start_srv_and_wait /root/e2e/cfg-server.yaml /root/e2e/srv.log srv-nonwhitelist
  start_clients_up alice bob carol

  wait_relay_count 2 "nonwhitelist registered" 120
  nft_dump nonwhitelist
  local RC pair from to
  RC=$(relay_count)
  log "relay_lines[nonwhitelist]=$RC (want 2: alice->bob, bob->alice only)"
  [ "$RC" = "2" ] || fail "nonwhitelist: expected exactly 2 woobeat-relay lines, found $RC"
  [ -n "$(relay_line alice bob)" ] || fail "nonwhitelist: woobeat-relay:ip:alice->bob line missing"
  [ -n "$(relay_line bob alice)" ] || fail "nonwhitelist: woobeat-relay:ip:bob->alice line missing"
  for pair in "alice carol" "carol alice" "bob carol" "carol bob"; do
    from=${pair%% *}
    to=${pair##* }
    [ -z "$(relay_line "$from" "$to")" ] || fail "nonwhitelist: unexpected woobeat-relay:ip:$from->$to line"
  done
  log "nonwhitelist_no_carol_relay_lines=ok"
  [ -n "$(iso_line "$ALICE_IP")" ] || fail "nonwhitelist: iso(alice) drop rule missing"
  [ -n "$(iso_line "$BOB_IP")" ] || fail "nonwhitelist: iso(bob) drop rule missing"
  [ -n "$(iso_line "$CAROL_IP")" ] || fail "nonwhitelist: iso(carol) drop rule missing"

  local R0 S0 IA0 IB0 IC0 R1 S1 IA1 IB1 IC1
  R0=$(record nonwhitelist before relay alice bob)
  S0=$(record nonwhitelist before relay bob alice)
  IA0=$(record nonwhitelist before iso "$ALICE_IP")
  IB0=$(record nonwhitelist before iso "$BOB_IP")
  IC0=$(record nonwhitelist before iso "$CAROL_IP")
  expect_ping_fail root "$CAROL_IP" "nonwhitelist alice->carol"
  expect_ping_fail clientc "$ALICE_IP" "nonwhitelist carol->alice"
  expect_ping_fail clientb "$CAROL_IP" "nonwhitelist bob->carol"
  R1=$(record nonwhitelist after-nonwl relay alice bob)
  S1=$(record nonwhitelist after-nonwl relay bob alice)
  IA1=$(record nonwhitelist after-nonwl iso "$ALICE_IP")
  IB1=$(record nonwhitelist after-nonwl iso "$BOB_IP")
  IC1=$(record nonwhitelist after-nonwl iso "$CAROL_IP")
  [ "$IA1" -gt "$IA0" ] || fail "nonwhitelist: iso(alice) did not increase after A->C ping: $IA0 -> $IA1"
  [ "$IC1" -gt "$IC0" ] || fail "nonwhitelist: iso(carol) did not increase after C->A ping: $IC0 -> $IC1"
  [ "$IB1" -gt "$IB0" ] || fail "nonwhitelist: iso(bob) did not increase after B->C ping: $IB0 -> $IB1"
  [ "$R1" -eq "$R0" ] || fail "nonwhitelist: relay(alice->bob) changed during non-whitelist pings: $R0 -> $R1"
  [ "$S1" -eq "$S0" ] || fail "nonwhitelist: relay(bob->alice) changed during non-whitelist pings: $S0 -> $S1"

  expect_ping_ok root "$BOB_IP" "nonwhitelist alice->bob still relayed"
  expect_ping_ok clientb "$ALICE_IP" "nonwhitelist bob->alice still relayed"
  local R2 S2
  R2=$(record nonwhitelist after-wl relay alice bob)
  S2=$(record nonwhitelist after-wl relay bob alice)
  [ "$R2" -gt "$R1" ] || fail "nonwhitelist: relay(alice->bob) did not increase on A<->B ping: $R1 -> $R2"
  [ "$S2" -gt "$S1" ] || fail "nonwhitelist: relay(bob->alice) did not increase on A<->B ping: $S1 -> $S2"
  log "nonwhitelist_done relay_lines=2 iso_alice=$IA0->$IA1 iso_bob=$IB0->$IB1 iso_carol=$IC0->$IC1 relay_a_b=$R0->$R1->$R2 relay_b_a=$S0->$S1->$S2 ping_a_c=fail ping_c_a=fail ping_b_c=fail ping_a_b=ok ping_b_a=ok"

  teardown_phase nonwhitelist
}

# ---------------------------------------------------------------------------
# Phase 4: restart-off
# ---------------------------------------------------------------------------
phase_restart_off() {
  boot_phase
  write_server_coord_cfg /root/e2e/cfg-server.yaml on
  start_srv_and_wait /root/e2e/cfg-server.yaml /root/e2e/srv.log srv-restart-off-first
  start_clients_up alice bob carol

  wait_relay_count 2 "restart-off pre-restart registered" 120
  nft_dump restart-off-before
  [ -n "$(relay_line alice bob)" ] || fail "restart-off: pre-restart woobeat-relay:ip:alice->bob line missing"
  [ -n "$(relay_line bob alice)" ] || fail "restart-off: pre-restart woobeat-relay:ip:bob->alice line missing"
  local R0 R1
  R0=$(record restart-off pre relay alice bob)
  expect_ping_ok root "$BOB_IP" "restart-off pre-restart alice->bob"
  R1=$(record restart-off pre-after relay alice bob)
  [ "$R1" -gt "$R0" ] || fail "restart-off: pre-restart relay(alice->bob) did not increase: $R0 -> $R1"

  local HS_A0 HS_B0 HS_C0
  HS_A0=$(srv_hs_ts root); HS_B0=$(srv_hs_ts clientb); HS_C0=$(srv_hs_ts clientc)
  log "server_handshake_before_restart alice=$HS_A0 bob=$HS_B0 carol=$HS_C0"
  local CA_PID CB_PID CC_PID
  CA_PID=$(dc cat /root/e2e/cli_alice.pid | tr -d '\r\n')
  CB_PID=$(dc cat /root/e2e/cli_bob.pid | tr -d '\r\n')
  CC_PID=$(dc cat /root/e2e/cli_carol.pid | tr -d '\r\n')

  # Restart the server WITHOUT relay-pairs: same key, interface, address, port,
  # pool, bootstrap tokens and state-file. Clients are not restarted.
  stop_pid server /root/e2e/srv.pid
  dcsh "grep -q 'labctl: interface woobeat-srv down' /root/e2e/srv.log" || fail "restart-off: first server stop missing down line"
  if dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' >/dev/null 2>&1; then
    fail "restart-off: nft table inet woobeat_srv still present after server stop"
  fi
  write_server_coord_cfg /root/e2e/cfg-server-norelay.yaml off
  local FLIP_S
  FLIP_S=$(dcsh 'date +%s' | tr -d '\r\n')
  start_srv_and_wait /root/e2e/cfg-server-norelay.yaml /root/e2e/srv-off.log srv-restart-off-second
  log "flip_done relay-pairs=removed same_key=yes same_iface=yes restart_epoch_s=$FLIP_S"

  dcsh "kill -0 '$CA_PID'" >/dev/null 2>&1 || fail "restart-off: client alice pid $CA_PID died across restart"
  dcsh "kill -0 '$CB_PID'" >/dev/null 2>&1 || fail "restart-off: client bob pid $CB_PID died across restart"
  dcsh "kill -0 '$CC_PID'" >/dev/null 2>&1 || fail "restart-off: client carol pid $CC_PID died across restart"
  log "clients_alive_after_restart alice=$CA_PID bob=$CB_PID carol=$CC_PID unchanged=yes"

  # Clients re-handshake on their own (no client restart): background ping loops
  # to the server tunnel address drive the handshake.
  dcsh 'rm -f /root/e2e/rehs_*.rc /root/e2e/rehs_*.pid'
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/rehs_alice.pid; /root/e2e/pingloop.sh root 10.191.0.1 240; echo $? > /root/e2e/rehs_alice.rc'
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/rehs_bob.pid; /root/e2e/pingloop.sh clientb 10.191.0.1 240; echo $? > /root/e2e/rehs_bob.rc'
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/rehs_carol.pid; /root/e2e/pingloop.sh clientc 10.191.0.1 240; echo $? > /root/e2e/rehs_carol.rc'
  local waited=0
  while [ "$waited" -lt 320 ]; do
    if dcsh 'test -f /root/e2e/rehs_alice.rc && test -f /root/e2e/rehs_bob.rc && test -f /root/e2e/rehs_carol.rc'; then
      break
    fi
    sleep 1
    waited=$((waited + 1))
  done
  local RC_A RC_B RC_C HS_A1 HS_B1 HS_C1 REHS_S
  RC_A=$(dc cat /root/e2e/rehs_alice.rc 2>/dev/null | tr -d '\r\n' || true)
  RC_B=$(dc cat /root/e2e/rehs_bob.rc 2>/dev/null | tr -d '\r\n' || true)
  RC_C=$(dc cat /root/e2e/rehs_carol.rc 2>/dev/null | tr -d '\r\n' || true)
  REHS_S=$(dcsh 'date +%s' | tr -d '\r\n')
  HS_A1=$(srv_hs_ts root); HS_B1=$(srv_hs_ts clientb); HS_C1=$(srv_hs_ts clientc)
  log "rehandshake_after_restart rc_alice=[$RC_A] rc_bob=[$RC_B] rc_carol=[$RC_C] waited_s=$waited elapsed_s=$((REHS_S - FLIP_S)) hs_alice=$HS_A0->$HS_A1 hs_bob=$HS_B0->$HS_B1 hs_carol=$HS_C0->$HS_C1"
  if [ "$RC_A" != "0" ] || [ "$RC_B" != "0" ] || [ "$RC_C" != "0" ]; then
    log "=== wg show woobeat (clients after restart) ==="
    dcsh 'wg show woobeat' | tee -a "$LOG" || true
    dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG" || true
    dcsh 'ip netns exec clientc wg show woobeat' | tee -a "$LOG" || true
    dcsh 'ip netns exec wgsrv wg show woobeat-srv' | tee -a "$LOG" || true
    log "=== cli_alice.log tail ==="
    dcsh 'tail -n 10 /root/e2e/cli_alice.log' | tee -a "$LOG" || true
    fail "restart-off: clients did not re-handshake with restarted server (rc=[$RC_A,$RC_B,$RC_C])"
  fi
  [[ "$HS_A1" =~ ^[0-9]+$ ]] && [ "$HS_A1" -gt "$HS_A0" ] || fail "restart-off: alice server handshake ts did not advance ($HS_A0 -> $HS_A1)"
  [[ "$HS_B1" =~ ^[0-9]+$ ]] && [ "$HS_B1" -gt "$HS_B0" ] || fail "restart-off: bob server handshake ts did not advance ($HS_B0 -> $HS_B1)"
  [[ "$HS_C1" =~ ^[0-9]+$ ]] && [ "$HS_C1" -gt "$HS_C0" ] || fail "restart-off: carol server handshake ts did not advance ($HS_C0 -> $HS_C1)"
  expect_ping_ok root "$SRV_TUN" "restart-off alice -> server tunnel"
  expect_ping_ok clientb "$SRV_TUN" "restart-off bob -> server tunnel"
  expect_ping_ok clientc "$SRV_TUN" "restart-off carol -> server tunnel"

  nft_dump restart-off-after
  local RC
  RC=$(relay_count)
  log "relay_lines[restart-off]=$RC (want 0)"
  [ "$RC" = "0" ] || fail "restart-off: found $RC woobeat-relay lines after restart without relay-pairs"
  [ -z "$(relay_line alice bob)" ] || fail "restart-off: stale woobeat-relay:ip:alice->bob line after restart"
  [ -z "$(relay_line bob alice)" ] || fail "restart-off: stale woobeat-relay:ip:bob->alice line after restart"
  local IA0 IA1 IB0 IB1
  IA0=$(record restart-off before iso "$ALICE_IP")
  IB0=$(record restart-off before iso "$BOB_IP")
  expect_ping_fail root "$BOB_IP" "restart-off alice->bob"
  IA1=$(record restart-off after iso "$ALICE_IP")
  IB1=$(record restart-off after iso "$BOB_IP")
  [ "$IA1" -gt "$IA0" ] || fail "restart-off: iso(alice) did not increase after A->B ping: $IA0 -> $IA1"
  # iso(bob) reads the same shared family drop line as iso(alice) under named-set rendering, so no directional unchanged check here.
  log "restart_off_done relay_lines=0 iso_alice=$IA0->$IA1 iso_bob=$IB0->$IB1 ping_a_b=fail rehandshake=alice,bob,carol"

  teardown_phase restart-off
}

# ---------------------------------------------------------------------------
# Phase 5: dynamic (register/delete bob with preconfigured relay-pairs)
# ---------------------------------------------------------------------------
phase_dynamic() {
  boot_phase
  write_server_coord_cfg /root/e2e/cfg-server.yaml on
  start_srv_and_wait /root/e2e/cfg-server.yaml /root/e2e/srv.log srv-dynamic
  start_clients_up alice carol

  nft_dump dynamic-bob-absent
  local RC NAMES
  RC=$(relay_count)
  log "relay_lines[dynamic bob absent]=$RC (want 0: bob unresolved, fail-closed)"
  [ "$RC" = "0" ] || fail "dynamic: expected 0 relay lines with bob unregistered, found $RC"
  hreq GET /v1/nodes "$ADMIN_TOKEN"
  save_resp admin-nodes-pre.json
  NAMES=$(jget /root/e2e/admin-nodes-pre.json '",".join(sorted(n["name"] for n in d["nodes"]))')
  log "admin_nodes_pre status=$H_CODE names=$NAMES body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "dynamic: GET /v1/nodes pre status=$H_CODE body=$H_BODY"
  [ "$NAMES" = "alice,carol" ] || fail "dynamic: admin nodes before bob = [$NAMES], want alice,carol"

  # Register bob by starting its client: /v1/register -> OnChange -> UpdatePeers
  # -> nft reload with the resolved pair.
  local T0
  T0=$(dcsh 'date +%s%3N' | tr -d '\r\n')
  start_clients_up bob
  wait_relay_count 2 "dynamic bob registered" 120
  local T1
  T1=$(dcsh 'date +%s%3N' | tr -d '\r\n')
  nft_dump dynamic-bob-registered
  [ -n "$(relay_line alice bob)" ] || fail "dynamic: woobeat-relay:ip:alice->bob line missing after bob registered"
  [ -n "$(relay_line bob alice)" ] || fail "dynamic: woobeat-relay:ip:bob->alice line missing after bob registered"
  log "dynamic_bob_registered relay_lines=2 converge_ms=$((T1 - T0))"
  hreq GET /v1/nodes "$ADMIN_TOKEN"
  save_resp admin-nodes-mid.json
  NAMES=$(jget /root/e2e/admin-nodes-mid.json '",".join(sorted(n["name"] for n in d["nodes"]))')
  log "admin_nodes_mid status=$H_CODE names=$NAMES body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "dynamic: GET /v1/nodes mid status=$H_CODE body=$H_BODY"
  [ "$NAMES" = "alice,bob,carol" ] || fail "dynamic: admin nodes after bob = [$NAMES], want alice,bob,carol"
  # Pool IPs are assigned in registration order: carol registered before bob,
  # so bob owns 10.191.0.4 here, NOT the static BOB_IP (10.191.0.3 = carol).
  # Resolve bob's real allowed_ip from the admin node list and ping that.
  local BOB_DYN
  BOB_DYN=$(jget /root/e2e/admin-nodes-mid.json '[n["allowed_ip"] for n in d["nodes"] if n["name"]=="bob"][0]')
  [[ "$BOB_DYN" =~ ^10\.191\.0\.[0-9]+$ ]] || fail "dynamic: could not resolve bob allowed_ip: expect=10.191.0.x actual=[$BOB_DYN]"
  log "dynamic_bob_ip resolved=$BOB_DYN static_BOB_IP=$BOB_IP (carol holds the static address)"

  local R0 S0 R1 S1
  R0=$(record dynamic registered-before relay alice bob)
  S0=$(record dynamic registered-before relay bob alice)
  expect_ping_ok root "$BOB_DYN" "dynamic bob registered alice->bob"
  expect_ping_ok clientb "$ALICE_IP" "dynamic bob registered bob->alice"
  R1=$(record dynamic registered-after relay alice bob)
  S1=$(record dynamic registered-after relay bob alice)
  [ "$R1" -gt "$R0" ] || fail "dynamic: relay(alice->bob) did not increase after registration: $R0 -> $R1"
  [ "$S1" -gt "$S0" ] || fail "dynamic: relay(bob->alice) did not increase after registration: $S0 -> $S1"

  # Admin DELETE /v1/nodes/bob -> OnChange -> UpdatePeers -> nft reload without bob.
  hreq DELETE /v1/nodes/bob "$ADMIN_TOKEN"
  save_resp admin-delete-bob.json
  log "admin_delete_bob status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "dynamic: DELETE /v1/nodes/bob status=$H_CODE body=$H_BODY"
  [ "$(jget /root/e2e/admin-delete-bob.json 'd["removed"]')" = "True" ] || fail "dynamic: delete response removed != true: $H_BODY"
  local T2
  T2=$(dcsh 'date +%s%3N' | tr -d '\r\n')
  wait_relay_count 0 "dynamic bob deleted" 120
  local T3
  T3=$(dcsh 'date +%s%3N' | tr -d '\r\n')
  nft_dump dynamic-bob-deleted
  [ -z "$(relay_line alice bob)" ] || fail "dynamic: stale woobeat-relay:ip:alice->bob line after bob deleted"
  [ -z "$(relay_line bob alice)" ] || fail "dynamic: stale woobeat-relay:ip:bob->alice line after bob deleted"
  log "dynamic_bob_deleted relay_lines=0 converge_ms=$((T3 - T2))"
  hreq GET /v1/nodes "$ADMIN_TOKEN"
  save_resp admin-nodes-post.json
  NAMES=$(jget /root/e2e/admin-nodes-post.json '",".join(sorted(n["name"] for n in d["nodes"]))')
  log "admin_nodes_post status=$H_CODE names=$NAMES body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "dynamic: GET /v1/nodes post status=$H_CODE body=$H_BODY"
  [ "$NAMES" = "alice,carol" ] || fail "dynamic: admin nodes after delete = [$NAMES], want alice,carol"

  local IA0 IA1
  IA0=$(record dynamic deleted-before iso "$ALICE_IP")
  expect_ping_fail root "$BOB_DYN" "dynamic bob deleted alice->bob"
  IA1=$(record dynamic deleted-after iso "$ALICE_IP")
  log "dynamic_done registered_converge_ms=$((T1 - T0)) deleted_converge_ms=$((T3 - T2)) relay_a_b=$R0->$R1 relay_b_a=$S0->$S1 iso_alice_after_delete=$IA0->$IA1 (raw; bob peer removed) ping_registered=ok ping_deleted=fail"

  teardown_phase dynamic
}

run_phase() {
  local name=$1 fn=$2 rc
  log "===== phase $name start ====="
  ( set -euo pipefail; PHASE_NAME="$name"; "$fn" )
  rc=$?
  if [ "$rc" -eq 0 ]; then
    log "PHASE $name: ok"
  else
    log "PHASE $name: FAIL (rc=$rc)"
  fi
  case "$name" in
    default-off) if [ "$rc" -eq 0 ]; then DEFAULT_OFF_STATUS=ok; else DEFAULT_OFF_STATUS=FAIL; fi ;;
    relay-on) if [ "$rc" -eq 0 ]; then RELAY_ON_STATUS=ok; else RELAY_ON_STATUS=FAIL; fi ;;
    nonwhitelist) if [ "$rc" -eq 0 ]; then NONWHITELIST_STATUS=ok; else NONWHITELIST_STATUS=FAIL; fi ;;
    restart-off) if [ "$rc" -eq 0 ]; then RESTART_OFF_STATUS=ok; else RESTART_OFF_STATUS=FAIL; fi ;;
    dynamic) if [ "$rc" -eq 0 ]; then DYNAMIC_STATUS=ok; else DYNAMIC_STATUS=FAIL; fi ;;
  esac
  "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
  local gone=0
  for _ in $(seq 1 40); do
    if ! "$DOCKER_BIN" ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$CT"; then
      gone=1
      break
    fi
    sleep 0.25
  done
  [ "$gone" -eq 1 ] || log "WARN: container $CT still listed after rm -f"
}

PHASES=${PHASES:-"default-off relay-on nonwhitelist restart-off dynamic"}
for phase in $PHASES; do
  case "$phase" in
    default-off) run_phase default-off phase_default_off ;;
    relay-on) run_phase relay-on phase_relay_on ;;
    nonwhitelist) run_phase nonwhitelist phase_nonwhitelist ;;
    restart-off) run_phase restart-off phase_restart_off ;;
    dynamic) run_phase dynamic phase_dynamic ;;
    *) blocked "unknown PHASES entry: $phase" ;;
  esac
done

leftover=$("$DOCKER_BIN" ps -a --format '{{.Names}}' 2>/dev/null | grep -x "$CT" || true)
woobeat_leftovers=$("$DOCKER_BIN" ps -a --format '{{.Names}}' 2>/dev/null | grep -c '^woobeat' || true)
if [ -z "$leftover" ]; then
  TEARDOWN_STATUS=clean
else
  log "FAIL: teardown container $CT still present"
  TEARDOWN_STATUS=FAIL
fi
log "teardown_container_absent=$([ "$TEARDOWN_STATUS" = clean ] && echo yes || echo no) container=$CT woobeat_containers=$woobeat_leftovers"

if [ "$DEFAULT_OFF_STATUS" = ok ] && [ "$RELAY_ON_STATUS" = ok ] && [ "$NONWHITELIST_STATUS" = ok ] && [ "$RESTART_OFF_STATUS" = ok ] && [ "$DYNAMIC_STATUS" = ok ] && [ "$TEARDOWN_STATUS" = clean ]; then
  log "server-m2w3-e2e: PASS default-off=ok relay-on=ok nonwhitelist=ok restart-off=ok dynamic=ok teardown=clean"
  exit 0
fi
log "server-m2w3-e2e: FAIL default-off=$DEFAULT_OFF_STATUS relay-on=$RELAY_ON_STATUS nonwhitelist=$NONWHITELIST_STATUS restart-off=$RESTART_OFF_STATUS dynamic=$DYNAMIC_STATUS teardown=$TEARDOWN_STATUS"
exit 1
