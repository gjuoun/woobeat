#!/usr/bin/env bash
# server-wave5-e2e-linux.sh - Wave5 E1 acceptance: admin API, pool exhaustion,
# cache cold start, crash-leftover down, and local status.
#
# One disposable Linux container per phase (ubuntu:24.04, kernel WireGuard):
#   admin     : coord + admin-token-file; GET/DELETE /v1/nodes; delete/re-register
#   pool      : coord pool 10.191.0.0/29 (srv .1, clients .2-.6), overflow 507
#   coldstart : warm cache, restart srv without coord, clients cold-start offline
#   status    : kernel status with two peers, peer-set convergence after delete
#   down      : client + server kill -9 leftover cleanup and idempotent re-down
#
# Topology (coord phases):
#   root    : client alice / HTTP operator / ping probes
#   wgsrv   : labctl srv (WireGuard egress + TLS coordinator)
#   clientb : client bob (same LAN 192.168.98.0/24 as root veth-cbr)
set -uo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=${CT:-woobeat-wave5-e2e}
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-wave5-e2e}
LOG=$WORK/server-wave5-e2e-linux.log
BIN=$WORK/labctl-linux-arm64
POOL=10.191.0.0/29
SRV_TUN=10.191.0.1
COORD_URL=https://192.168.99.2:8443
CLOSED_COORD_URL=https://192.168.99.2:8444
A_PORT=51831
B_PORT=51832

ADMIN_STATUS=notrun
POOL_STATUS=notrun
COLDSTART_STATUS=notrun
DOWN_STATUS=notrun
STATUS_STATUS=notrun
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
log "runtime=$RT_NAME version=$RT_VERSION repo=$REPO"
log "pool_config_field=server.pool value=$POOL (coord registry RegistryConfig.Pool)"

cleanup() { "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# 1. Build linux/arm64 labctl once from the mounted repo.
(cd "$REPO" && GOOS=linux GOARCH=arm64 go build -o "$BIN" ./cmd/labctl) \
  || blocked "go build labctl failed"

provision_container() {
  "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
  local run_args
  if [ "$RT_NAME" = "docker" ]; then
    run_args=(run -d --name "$CT" --cap-add NET_ADMIN --cap-add SYS_ADMIN
      --cgroupns=private --device /dev/net/tun
      --sysctl net.ipv4.ip_forward=1
      --sysctl net.ipv4.conf.all.route_localnet=1
      "$IMG" sleep 1800)
  else
    run_args=(run -d --name "$CT" --cap-add NET_ADMIN --cap-add SYS_ADMIN
      --device /dev/net/tun
      --sysctl net.ipv4.ip_forward=1
      --sysctl net.ipv4.conf.all.route_localnet=1
      "$IMG" sleep 1800)
  fi
  "$DOCKER_BIN" "${run_args[@]}" >/dev/null || blocked "container start failed"
  dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping nftables curl python3 >/dev/null 2>&1' \
    || blocked "apt install failed"
  dcsh 'ip link add wgprobe type wireguard && ip link del wgprobe' >/dev/null 2>&1 \
    || blocked "kernel wireguard module unavailable"
  log "container_kernel=$(dc uname -a)"
  log "container_iproute=$(dcsh 'ip -V | head -1')"
  log "container_wg=$(dcsh 'wg --version 2>&1 | head -1')"
  dcsh 'mkdir -p /root/e2e'
  "$DOCKER_BIN" cp "$BIN" "$CT:/root/e2e/labctl" >/dev/null
  dcsh 'chmod +x /root/e2e/labctl'
  write_container_helpers
}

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
cat > /root/e2e/cacheinfo.py <<'PYEOF'
import json,sys
d=json.load(open(sys.argv[1]))
mode=sys.argv[2]
arg=sys.argv[3] if len(sys.argv)>3 else ''
peers=d.get('peers') or []
if mode=='version':
    print(d.get('version',0))
elif mode=='direct_peers':
    print(str(bool(d.get('direct_peers'))).lower())
elif mode=='names':
    print(','.join(p.get('name','') for p in peers))
elif mode=='allowed_ip':
    for p in peers:
        if p.get('name')==arg:
            print(p.get('allowed_ip','')); break
elif mode=='endpoints':
    for p in peers:
        if p.get('name')==arg:
            print(','.join(p.get('endpoints') or [])); break
elif mode=='has':
    print('yes' if any(p.get('name')==arg for p in peers) else 'no')
elif mode=='keys':
    print(','.join(sorted(d.keys())))
elif mode=='node_keys':
    for p in peers:
        if p.get('name')==arg:
            print(','.join(sorted(p.keys()))); break
elif mode=='server':
    print(json.dumps(d.get('server') or {}))
elif mode=='dns_has':
    print('yes' if arg in (d.get('dns') or {}) else 'no')
else:
    sys.exit(2)
PYEOF"
}

setup_topology() {
  dcsh 'set -e
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip netns add wgsrv
ip netns add clientb
ip -n wgsrv link set lo up
ip -n clientb link set lo up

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

ip -n wgsrv addr add 192.168.99.2/24 dev veth-srv
ip -n wgsrv link set veth-srv up
ip -n wgsrv route replace default via 192.168.99.1 dev veth-srv
ip netns exec wgsrv sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec wgsrv sysctl -w net.ipv4.conf.veth-srv.rp_filter=0 >/dev/null 2>&1 || true
'
  dcsh 'ip netns exec clientb ping -c 1 -W 2 192.168.99.2 >/dev/null 2>&1' \
    || fail "clientb cannot reach coord host 192.168.99.2"
  log "topology=root+wgsrv+clientb clientb_reach_coord=ok"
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
  local cfg=$1 logf=$2 pidf=$3
  "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > '$pidf'; exec ip netns exec wgsrv /root/e2e/labctl srv -c '$cfg' > '$logf' 2>&1"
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
  dcsh "kill -INT '$pid'"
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
  dcsh "python3 /root/e2e/jq.py '$1' '$2'" | tr -d '\r\n'
}

cinfo() {
  dcsh "python3 /root/e2e/cacheinfo.py '$1' '$2' '${3:-}'" | tr -d '\r\n'
}

save_resp() {
  dcsh "cp /root/e2e/http.body /root/e2e/$1"
}

write_reg_body() {
  local path=$1 name=$2 pub=$3
  dcsh "printf '{\"name\":\"%s\",\"public_key\":\"%s\"}\n' '$name' '$pub' > '$path'"
}

write_server_coord_cfg() {
  local file=$1 admin=$2 expose=$3 direct=$4
  if [ -n "$admin" ]; then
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
    admin-token-file: $admin
    expose-endpoints: $expose
    direct-peers: $direct
EOF
chmod 600 '$file'"
  else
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
    expose-endpoints: $expose
    direct-peers: $direct
EOF
chmod 600 '$file'"
  fi
}

write_server_static_cfg() {
  local file=$1 egress=$2 apub=$3 aip=$4 bpub=$5 bip=$6
  aip=${aip%/32}
  bip=${bip%/32}
  dcsh "cat > '$file' <<EOF
mode: server
interface:
  addresses: [10.191.0.1/29]
  private-key: !command \"cat /root/e2e/srv.key\"
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: $egress
  dns-suffix: woobeat
  upstream-dns: [192.168.99.2:53]
  public-endpoint: 192.168.99.2:51820
peers:
  - name: alice
    public-key: $apub
    allowed-ips: [$aip/32]
  - name: bob
    public-key: $bpub
    allowed-ips: [$bip/32]
EOF
chmod 600 '$file'"
}

write_client_cfg() {
  # Args: name key tok node cache fp adv dp port url extra
  local name=$1 key=$2 tok=$3 node=$4 cache=$5 fp=$6 adv=$7 dp=$8 port=$9 url=${10} extra=${11:-}
  dcsh "cat > /root/e2e/cfg-$name.yaml <<EOF
interface:
  private-key: !command \"cat /root/e2e/$key\"
  carrier: kernel
  listen-port: $port
  mtu: 1420
coordinator:
  url: $url
  name: $name
  bootstrap-token-file: /root/e2e/$tok
  node-token-file: /root/e2e/$node
  cache-file: /root/e2e/$cache
  tls-fingerprint: $fp
  advertise-endpoints: $adv
  direct-peers: $dp
$extra
EOF
chmod 600 /root/e2e/cfg-$name.yaml"
}

wait_coord_ready() {
  local fp
  fp=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' /root/e2e/srv.log | head -1 | awk '{print \$2}'" | tr -d '\r\n' || true)
  [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || fail "could not extract cert-sha256 fingerprint from srv.log"
  for _ in $(seq 1 80); do
    if dcsh 'curl -fsS --max-time 1 --cacert /root/e2e/coord-state.json.tls.crt https://192.168.99.2:8443/healthz >/dev/null 2>&1'; then
      FP=$fp
      log "coordinator_fingerprint=$fp coord_healthz=ok"
      return 0
    fi
    sleep 0.25
  done
  fail "coordinator healthz not ready"
}

ping_once() {
  local ns=$1 ip=$2 label=$3 count=${4:-2} out rc
  if [ "$ns" = root ]; then
    out=$(dcsh "ping -c $count -W 2 $ip 2>&1") && rc=0 || rc=$?
  else
    out=$(dcsh "ip netns exec $ns ping -c $count -W 2 $ip 2>&1") && rc=0 || rc=$?
  fi
  log "=== ping $ip ($label, ns=$ns, count=$count) rc=$rc ==="
  printf '%s\n' "$out" | tee -a "$LOG"
  [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q ' 0% packet loss'
}

wait_ping() {
  local ns=$1 ip=$2 label=$3
  for _ in $(seq 1 80); do
    if [ "$ns" = root ]; then
      if dcsh "ping -c 1 -W 1 $ip >/dev/null 2>&1"; then return 0; fi
    else
      if dcsh "ip netns exec $ns ping -c 1 -W 1 $ip >/dev/null 2>&1"; then return 0; fi
    fi
    sleep 0.25
  done
  fail "$label: ping $ip did not succeed"
}

wait_cache_endpoints() {
  local file=$1 peer=$2
  for _ in $(seq 1 100); do
    if [ -n "$(cinfo "$file" endpoints "$peer" 2>/dev/null || true)" ]; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

wg_peers_root() { dcsh 'wg show woobeat peers' 2>/dev/null | tr -d '\r' || true; }
wg_handshake_root() {
  local pub=$1
  dcsh "wg show woobeat latest-handshakes | awk -v k='$pub' '\$1==k {print \$2}'" 2>/dev/null | tr -d ' \r\n' || true
}

# ---------------------------------------------------------------------------
# Phase 1: admin API
# ---------------------------------------------------------------------------
phase_admin() {
  provision_container
  setup_topology
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
for n in A B B2; do head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tok$n; echo >> /root/e2e/tok$n; done
cat /root/e2e/tokA /root/e2e/tokB /root/e2e/tokB2 > /root/e2e/bootstrap.tokens
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/admin.token; echo >> /root/e2e/admin.token
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/tokB2 /root/e2e/bootstrap.tokens /root/e2e/admin.token'
  local admin_mode
  admin_mode=$(dcsh 'stat -c %a /root/e2e/admin.token' | tr -d '\r\n')
  log "admin_token_file_mode=$admin_mode (want 600)"
  [ "$admin_mode" = "600" ] || fail "admin.token mode=$admin_mode, want 600"

  write_server_coord_cfg /root/e2e/cfg-server.yaml /root/e2e/admin.token false false
  start_srv /root/e2e/cfg-server.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up"
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  wait_coord_ready

  local APUB BPUB TOKA TOKB TOKB2 ADMIN_TOKEN
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  BPUB=$(dc cat /root/e2e/cliB.pub | tr -d '\r\n')
  TOKA=$(dc cat /root/e2e/tokA | tr -d '\r\n')
  TOKB=$(dc cat /root/e2e/tokB | tr -d '\r\n')
  TOKB2=$(dc cat /root/e2e/tokB2 | tr -d '\r\n')
  ADMIN_TOKEN=$(dc cat /root/e2e/admin.token | tr -d '\r\n')

  # Register alice and bob with bootstrap tokens.
  write_reg_body /root/e2e/reg-alice-req.json alice "$APUB"
  hreq POST /v1/register "$TOKA" /root/e2e/reg-alice-req.json
  save_resp reg-alice.json
  log "register_alice_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "201" ] || fail "alice register status=$H_CODE body=$H_BODY"
  local ALICE_TOKEN ALICE_IP BOB_TOKEN BOB_IP_OLD
  ALICE_TOKEN=$(jget /root/e2e/reg-alice.json 'd["node_token"]')
  ALICE_IP=$(jget /root/e2e/reg-alice.json 'd["allowed_ip"]')
  [ -n "$ALICE_TOKEN" ] || fail "alice node_token empty"
  [ "$ALICE_IP" = "10.191.0.2" ] || fail "alice allowed_ip=$ALICE_IP, want 10.191.0.2"

  write_reg_body /root/e2e/reg-bob-req.json bob "$BPUB"
  hreq POST /v1/register "$TOKB" /root/e2e/reg-bob-req.json
  save_resp reg-bob.json
  log "register_bob_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "201" ] || fail "bob register status=$H_CODE body=$H_BODY"
  BOB_TOKEN=$(jget /root/e2e/reg-bob.json 'd["node_token"]')
  BOB_IP_OLD=$(jget /root/e2e/reg-bob.json 'd["allowed_ip"]')
  [ -n "$BOB_TOKEN" ] || fail "bob node_token empty"
  [ "$BOB_IP_OLD" = "10.191.0.3" ] || fail "bob allowed_ip=$BOB_IP_OLD, want 10.191.0.3"
  log "registered_nodes alice_ip=$ALICE_IP bob_ip=$BOB_IP_OLD"

  # Pre-delete snapshot via alice token: ETag and version baseline.
  hreq GET /v1/snapshot "$ALICE_TOKEN"
  save_resp snapshot-pre.json
  log "alice_snapshot_pre_status=$H_CODE etag=$H_ETAG body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "alice snapshot pre status=$H_CODE body=$H_BODY"
  [ -n "$H_ETAG" ] || fail "alice snapshot pre missing ETag"
  local ETAG_OLD VER_OLD
  ETAG_OLD=$H_ETAG
  VER_OLD=$(jget /root/e2e/snapshot-pre.json 'd["version"]')
  [ "$(jget /root/e2e/snapshot-pre.json '",".join(sorted(p["name"] for p in d["peers"]))')" = "alice,bob" ] \
    || fail "pre-delete snapshot peers not alice,bob: $H_BODY"

  # Admin API auth: no token, wrong token, correct token.
  hreq GET /v1/nodes ""
  log "admin_nodes_no_token status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "401" ] || fail "GET /v1/nodes without token status=$H_CODE body=$H_BODY"

  hreq GET /v1/nodes "wrong-admin-token"
  log "admin_nodes_wrong_token status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "401" ] || fail "GET /v1/nodes wrong token status=$H_CODE body=$H_BODY"

  hreq GET /v1/nodes "$ADMIN_TOKEN"
  save_resp admin-nodes.json
  log "admin_nodes_ok status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "GET /v1/nodes admin status=$H_CODE body=$H_BODY"
  local NAMES LIST_KEYS
  NAMES=$(jget /root/e2e/admin-nodes.json '",".join(sorted(n["name"] for n in d["nodes"]))')
  [ "$NAMES" = "alice,bob" ] || fail "admin nodes names=[$NAMES], want alice,bob"
  # Shape check: every node has non-empty string name/public_key/allowed_ip and matches registration.
  jget /root/e2e/admin-nodes.json 'all(isinstance(n.get("name"),str) and n.get("name") and isinstance(n.get("public_key"),str) and n.get("public_key") and isinstance(n.get("allowed_ip"),str) and n.get("allowed_ip") for n in d["nodes"])' \
    | grep -qx True || fail "admin nodes shape check failed: $H_BODY"
  [ "$(jget /root/e2e/admin-nodes.json '",".join(sorted(n["name"]+"="+n["public_key"] for n in d["nodes"]))')" = "alice=$APUB,bob=$BPUB" ] \
    || fail "admin nodes public_key mismatch: $H_BODY"
  [ "$(jget /root/e2e/admin-nodes.json '",".join(sorted(n["name"]+"="+n["allowed_ip"] for n in d["nodes"]))')" = "alice=$ALICE_IP,bob=$BOB_IP_OLD" ] \
    || fail "admin nodes allowed_ip mismatch: $H_BODY"
  LIST_KEYS=$(jget /root/e2e/admin-nodes.json 'sorted(d.keys())')
  log "admin_nodes_summary names=$NAMES root_keys=$LIST_KEYS"

  # DELETE /v1/nodes/bob.
  hreq DELETE /v1/nodes/bob "$ADMIN_TOKEN"
  save_resp admin-delete-bob.json
  log "admin_delete_bob status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "DELETE /v1/nodes/bob status=$H_CODE body=$H_BODY"
  [ "$(jget /root/e2e/admin-delete-bob.json 'd["removed"]')" = "True" ] \
    || fail "delete response removed != true: $H_BODY"
  local VER_DEL
  VER_DEL=$(jget /root/e2e/admin-delete-bob.json 'd["version"]')
  [ "$VER_DEL" -eq "$((VER_OLD + 1))" ] || fail "delete version=$VER_DEL, want $((VER_OLD + 1))"
  log "admin_delete_version=$VER_DEL (pre=$VER_OLD)"

  # Old bob token stops authenticating.
  hreq GET /v1/snapshot "$BOB_TOKEN"
  log "deleted_bob_token_snapshot status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "401" ] || fail "deleted bob token status=$H_CODE, want 401"

  # Snapshot advances: conditional poll with old ETag -> 200 new ETag, no bob.
  hreq GET /v1/snapshot "$ALICE_TOKEN" "" "$ETAG_OLD"
  save_resp snapshot-post.json
  log "alice_snapshot_post status=$H_CODE etag=$H_ETAG body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "alice snapshot after delete status=$H_CODE body=$H_BODY"
  [ "$H_ETAG" != "$ETAG_OLD" ] || fail "snapshot ETag did not advance ($ETAG_OLD)"
  local ETAG_NEW VER_NEW
  ETAG_NEW=$H_ETAG
  VER_NEW=$(jget /root/e2e/snapshot-post.json 'd["version"]')
  [ "$VER_NEW" -eq "$VER_DEL" ] || fail "snapshot version=$VER_NEW, want $VER_DEL"
  [ "$(jget /root/e2e/snapshot-post.json '",".join(sorted(p["name"] for p in d["peers"]))')" = "alice" ] \
    || fail "post-delete snapshot still has other peers: $H_BODY"
  [ "$(cinfo /root/e2e/snapshot-post.json has bob)" = "no" ] || fail "post-delete snapshot still contains bob"
  [ "$(cinfo /root/e2e/snapshot-post.json dns_has bob)" = "no" ] || fail "post-delete DNS still contains bob"
  log "snapshot_advanced etag_old=$ETAG_OLD etag_new=$ETAG_NEW version_old=$VER_OLD version_new=$VER_NEW peers=$(cinfo /root/e2e/snapshot-post.json names)"

  # Alice token still polls: 304 with new ETag and 200 plain.
  hreq GET /v1/snapshot "$ALICE_TOKEN" "" "$ETAG_NEW"
  log "alice_snapshot_conditional_new status=$H_CODE etag=$H_ETAG body=$H_BODY"
  [ "$H_CODE" = "304" ] || fail "alice conditional snapshot with new ETag status=$H_CODE, want 304"
  hreq GET /v1/snapshot "$ALICE_TOKEN"
  log "alice_snapshot_poll status=$H_CODE etag=$H_ETAG body_len=${#H_BODY}"
  [ "$H_CODE" = "200" ] || fail "alice poll after delete status=$H_CODE"
  [ "$(jget /root/e2e/http.body '",".join(sorted(p["name"] for p in d["peers"]))')" = "alice" ] \
    || fail "alice poll snapshot peers changed unexpectedly"

  # Bob re-registers with a NEW bootstrap token and the SAME public key.
  write_reg_body /root/e2e/reg-bob2-req.json bob "$BPUB"
  hreq POST /v1/register "$TOKB2" /root/e2e/reg-bob2-req.json
  save_resp reg-bob2.json
  log "reregister_bob_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "201" ] || fail "bob re-register status=$H_CODE body=$H_BODY"
  local BOB_IP_NEW
  BOB_IP_NEW=$(jget /root/e2e/reg-bob2.json 'd["allowed_ip"]')
  [ "$(jget /root/e2e/reg-bob2.json 'd["created"]')" = "True" ] || fail "bob re-register created != true"
  [ "$(jget /root/e2e/reg-bob2.json 'd["name"]')" = "bob" ] || fail "bob re-register name != bob"
  [ "$BOB_IP_NEW" != "$BOB_IP_OLD" ] || fail "bob re-register reused old IP $BOB_IP_OLD"
  log "bob_reregister old_ip=$BOB_IP_OLD new_ip=$BOB_IP_NEW (not_reused=ok)"

  # Alice snapshot now sees the re-registered bob and advanced version.
  hreq GET /v1/snapshot "$ALICE_TOKEN"
  log "alice_snapshot_after_reregister status=$H_CODE etag=$H_ETAG body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "alice snapshot after bob re-register status=$H_CODE"
  [ "$(jget /root/e2e/http.body '",".join(sorted(p["name"] for p in d["peers"]))')" = "alice,bob" ] \
    || fail "snapshot after bob re-register peers != alice,bob"
  log "admin_phase_done nodes_before_delete=2 removed=true reregister_ip_changed=ok alice_poll=ok"
}

# ---------------------------------------------------------------------------
# Phase 2: pool exhaustion
# ---------------------------------------------------------------------------
phase_pool() {
  provision_container
  setup_topology
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
for n in C D E F G; do
  wg genkey > /root/e2e/cli$n.key; wg pubkey < /root/e2e/cli$n.key > /root/e2e/cli$n.pub
done
for n in A C D E F G; do head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tok$n; echo >> /root/e2e/tok$n; done
cat /root/e2e/tokA /root/e2e/tokC /root/e2e/tokD /root/e2e/tokE /root/e2e/tokF /root/e2e/tokG > /root/e2e/bootstrap.tokens
chmod 600 /root/e2e/tok* /root/e2e/bootstrap.tokens'

  # No admin-token-file: /v1/nodes must answer 404 (unconfigured Admin API).
  write_server_coord_cfg /root/e2e/cfg-server.yaml "" false false
  start_srv /root/e2e/cfg-server.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up"
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  wait_coord_ready
  hreq GET /v1/nodes ""
  log "admin_unconfigured_nodes status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "404" ] || fail "GET /v1/nodes without admin-token-file status=$H_CODE, want 404"

  write_client_cfg alice cliA.key tokA nodeA.token cacheA.json "$FP" false false 0 "$COORD_URL" ""
  start_client root /root/e2e/cfg-alice.yaml /root/e2e/cliA.log /root/e2e/cliA.pid
  wait_for_log /root/e2e/cliA.log 'labctl: interface woobeat up' cliA \
    || fail "client alice did not come up"
  log "=== cliA.log (pool register) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG"
  wait_ping root "$SRV_TUN" "alice after register"
  ping_once root "$SRV_TUN" "alice before pool exhaustion" 2 || fail "alice ping before exhaustion failed"
  local ALICE_IP_SNAP
  ALICE_IP_SNAP=$(cinfo /root/e2e/cacheA.json allowed_ip alice)
  [ "$ALICE_IP_SNAP" = "10.191.0.2" ] || fail "alice allowed_ip=$ALICE_IP_SNAP, want 10.191.0.2"
  log "pool_alice_registered ip=$ALICE_IP_SNAP pool=$POOL"

  # Fill the remaining four client slots .3-.6 via HTTP registration.
  local idx name keyf tokf pub expect_ip
  local -a names=(carol dave erin frank)
  local -a keyfs=(C D E F)
  local -a toks=(C D E F)
  local -a expect=(10.191.0.3 10.191.0.4 10.191.0.5 10.191.0.6)
  for idx in 0 1 2 3; do
    name=${names[$idx]}
    keyf=${keyfs[$idx]}
    tokf=${toks[$idx]}
    pub=$(dc cat "/root/e2e/cli$keyf.pub" | tr -d '\r\n')
    local tok
    tok=$(dc cat "/root/e2e/tok$tokf" | tr -d '\r\n')
    write_reg_body "/root/e2e/reg-$name-req.json" "$name" "$pub"
    hreq POST /v1/register "$tok" "/root/e2e/reg-$name-req.json"
    log "pool_register_${name}_status=$H_CODE body=$H_BODY"
    [ "$H_CODE" = "201" ] || fail "filler $name register status=$H_CODE body=$H_BODY"
    local got_ip
    got_ip=$(jget /root/e2e/http.body 'd["allowed_ip"]')
    [ "$got_ip" = "${expect[$idx]}" ] || fail "filler $name allowed_ip=$got_ip, want ${expect[$idx]}"
  done

  # Next registration must fail with pool exhausted.
  local gpub gtok
  gpub=$(dc cat /root/e2e/cliG.pub | tr -d '\r\n')
  gtok=$(dc cat /root/e2e/tokG | tr -d '\r\n')
  write_reg_body /root/e2e/reg-grace-req.json grace "$gpub"
  hreq POST /v1/register "$gtok" /root/e2e/reg-grace-req.json
  log "pool_exhausted_register_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "507" ] || fail "overflow register status=$H_CODE body=$H_BODY, want 507"
  printf '%s' "$H_BODY" | grep -q 'pool exhausted' || fail "overflow body missing pool exhausted: $H_BODY"
  local POOL_EXH_STATUS=$H_CODE

  # Snapshot still lists exactly 5 nodes .2-.6, no grace.
  local ALICE_NODE_TOKEN
  ALICE_NODE_TOKEN=$(dc cat /root/e2e/nodeA.token | tr -d '\r\n')
  hreq GET /v1/snapshot "$ALICE_NODE_TOKEN"
  log "pool_snapshot_nodes status=$H_CODE peers=$(jget /root/e2e/http.body '",".join(sorted(p["name"]+":"+p["allowed_ip"] for p in d["peers"]))')"
  [ "$H_CODE" = "200" ] || fail "alice snapshot after exhaustion status=$H_CODE"
  [ "$(jget /root/e2e/http.body 'len(d["peers"])')" = "5" ] \
    || fail "snapshot peers count != 5 after exhaustion"
  [ "$(cinfo /root/e2e/http.body has grace)" = "no" ] || fail "grace unexpectedly present in snapshot"

  # Already-registered node is unaffected: alice still pings the server.
  ping_once root "$SRV_TUN" "alice after pool exhaustion" 2 || fail "alice ping after pool exhaustion failed"
  log "pool_phase_done exhausted_status=$POOL_EXH_STATUS registered=5 .2-.6 alice_ping=ok"
}

# ---------------------------------------------------------------------------
# Phase 3: cache cold start (coord down, srv tunnel up)
# ---------------------------------------------------------------------------
phase_coldstart() {
  provision_container
  setup_topology
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
for n in A B; do head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tok$n; echo >> /root/e2e/tok$n; done
cat /root/e2e/tokA /root/e2e/tokB > /root/e2e/bootstrap.tokens
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/bootstrap.tokens'

  local APUB BPUB SRVPUB
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  BPUB=$(dc cat /root/e2e/cliB.pub | tr -d '\r\n')
  SRVPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n')

  write_server_coord_cfg /root/e2e/cfg-server.yaml "" true true
  start_srv /root/e2e/cfg-server.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up"
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  wait_coord_ready
  local FP_WARM=$FP

  write_client_cfg alice cliA.key tokA nodeA.token cacheA.json "$FP_WARM" true true "$A_PORT" "$COORD_URL" ""
  write_client_cfg bob cliB.key tokB nodeB.token cacheB.json "$FP_WARM" true true "$B_PORT" "$COORD_URL" ""
  start_client root /root/e2e/cfg-alice.yaml /root/e2e/cliA.log /root/e2e/cliA.pid
  start_client clientb /root/e2e/cfg-bob.yaml /root/e2e/cliB.log /root/e2e/cliB.pid
  wait_for_log /root/e2e/cliA.log 'labctl: interface woobeat up' cliA || fail "client alice did not come up"
  wait_for_log /root/e2e/cliB.log 'labctl: interface woobeat up' cliB || fail "client bob did not come up"
  log "=== cliA.log (warm register) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG"
  log "=== cliB.log (warm register) ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG"

  wait_ping root "$SRV_TUN" "alice warm tunnel"
  wait_ping clientb "$SRV_TUN" "bob warm tunnel"
  wait_cache_endpoints /root/e2e/cacheA.json bob || fail "cacheA never learned bob endpoints"
  wait_cache_endpoints /root/e2e/cacheB.json alice || fail "cacheB never learned alice endpoints"
  local AIP BIP CACHE_A_VER CACHE_B_VER
  AIP=$(cinfo /root/e2e/cacheA.json allowed_ip alice)
  BIP=$(cinfo /root/e2e/cacheA.json allowed_ip bob)
  CACHE_A_VER=$(cinfo /root/e2e/cacheA.json version)
  CACHE_B_VER=$(cinfo /root/e2e/cacheB.json version)
  log "warm_cache alice_ip=$AIP bob_ip=$BIP cacheA_version=$CACHE_A_VER cacheB_version=$CACHE_B_VER"
  log "warm_cacheA_bob_endpoints=$(cinfo /root/e2e/cacheA.json endpoints bob)"
  log "warm_cacheB_alice_endpoints=$(cinfo /root/e2e/cacheB.json endpoints alice)"
  log "warm_cacheA_direct_peers=$(cinfo /root/e2e/cacheA.json direct_peers)"
  [ "$(cinfo /root/e2e/cacheA.json direct_peers)" = "true" ] || fail "cached snapshot lacks direct_peers=true"
  [ "$AIP" = "10.191.0.2" ] || fail "warm alice ip=$AIP, want .2"
  [ "$BIP" = "10.191.0.3" ] || fail "warm bob ip=$BIP, want .3"

  # Warm A<->B direct connectivity before tearing the coordinator down.
  local ok=0
  for _ in $(seq 1 60); do
    if ping_once root "$BIP" "warm alice->bob" 1 && ping_once clientb "$AIP" "warm bob->alice" 1; then
      ok=1; break
    fi
    sleep 0.5
  done
  [ "$ok" -eq 1 ] || fail "warm A<->B ping failed before coldstart"

  # Stop clients and coord-enabled server cleanly.
  stop_pid clientA /root/e2e/cliA.pid
  stop_pid clientB /root/e2e/cliB.pid
  stop_pid server /root/e2e/srv.pid
  dcsh 'rm -f /tmp/woobeat-state.json /tmp/woobeat-server-state.json'

  # Restart the server tunnel WITHOUT coord: same key, interface, IP, port; static peers.
  write_server_static_cfg /root/e2e/cfg-server-nocoord.yaml veth-srv "$APUB" "$AIP" "$BPUB" "$BIP"
  start_srv /root/e2e/cfg-server-nocoord.yaml /root/e2e/srv-nocoord.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv-nocoord.log 'labctl: interface woobeat-srv up' srv-nocoord \
    || fail "no-coord server did not come up"
  log "=== srv-nocoord.log ==="
  dc cat /root/e2e/srv-nocoord.log | tee -a "$LOG"
  if dcsh 'ip netns exec wgsrv ss -lnt 2>/dev/null | grep -q ":8443"'; then
    fail "coord port 8443 is still listening after no-coord server start"
  fi
  log "coord_listener_after_nocoord=absent"

  # Point clients at a closed coordinator port; caches and node tokens remain.
  write_client_cfg alice cliA.key tokA nodeA.token cacheA.json "$FP_WARM" true true "$A_PORT" "$CLOSED_COORD_URL" ""
  write_client_cfg bob cliB.key tokB nodeB.token cacheB.json "$FP_WARM" true true "$B_PORT" "$CLOSED_COORD_URL" ""
  start_client clientb /root/e2e/cfg-bob.yaml /root/e2e/cliB-cold.log /root/e2e/cliB.pid
  start_client root /root/e2e/cfg-alice.yaml /root/e2e/cliA-cold.log /root/e2e/cliA.pid
  wait_for_log /root/e2e/cliA-cold.log 'labctl: interface woobeat up' cliA-cold || fail "alice coldstart did not come up"
  wait_for_log /root/e2e/cliB-cold.log 'labctl: interface woobeat up' cliB-cold || fail "bob coldstart did not come up"
  log "=== cliA-cold.log ==="
  dc cat /root/e2e/cliA-cold.log | tee -a "$LOG"
  log "=== cliB-cold.log ==="
  dc cat /root/e2e/cliB-cold.log | tee -a "$LOG"
  dcsh 'grep -q "using cached snapshot" /root/e2e/cliA-cold.log' || fail "alice coldstart did not use cached snapshot"
  dcsh 'grep -q "using cached snapshot" /root/e2e/cliB-cold.log' || fail "bob coldstart did not use cached snapshot"
  dcsh 'grep -q "coord: snapshot request failed" /root/e2e/cliA-cold.log' || fail "alice coldstart missing coord failure warning"
  dcsh 'grep -q "coord: snapshot request failed" /root/e2e/cliB-cold.log' || fail "bob coldstart missing coord failure warning"
  log "coldstart_cache_used=alice+bob raw_warning_recorded=yes"

  local A_TUN B_TUN
  A_TUN=$(dcsh 'ip -4 -o addr show woobeat | awk "{print \$4}" | cut -d/ -f1 | head -1' 2>/dev/null | tr -d '\r\n' || true)
  B_TUN=$(dcsh 'ip netns exec clientb ip -4 -o addr show woobeat | awk "{print \$4}" | cut -d/ -f1 | head -1' 2>/dev/null | tr -d '\r\n' || true)
  log "coldstart_tunnel_addrs alice=$A_TUN bob=$B_TUN"
  [ "$A_TUN" = "$AIP" ] || fail "alice coldstart tunnel addr=$A_TUN, want $AIP"
  [ "$B_TUN" = "$BIP" ] || fail "bob coldstart tunnel addr=$B_TUN, want $BIP"

  # Server tunnel reachable from both cold-started clients.
  wait_ping root "$SRV_TUN" "alice coldstart -> server"
  wait_ping clientb "$SRV_TUN" "bob coldstart -> server"
  ping_once root "$SRV_TUN" "alice coldstart server tunnel" 2 || fail "alice coldstart ping server failed"
  ping_once clientb "$SRV_TUN" "bob coldstart server tunnel" 2 || fail "bob coldstart ping server failed"

  # Record server drop counter before A<->B probes.
  local drop_before drop_after
  drop_before=$(dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' 2>/dev/null | grep 'drop' | awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") {s+=$(i+1)}} END {print s+0}' | tr -d '\r\n' || true)
  log "coldstart_server_drop_packets_before=$drop_before"

  # A<->B must ping after cold start. With cached direct_peers=true and
  # advertised endpoints, the client builds the peer's /32 direct peer; the
  # server tunnel is up and carries server traffic. A hub-relayed path is not
  # implemented in this wave (server isolation drops client-to-client hub
  # packets), so this probe rides the cached direct peer (server drop counter
  # unchanged), which is recorded explicitly below.
  local ab_ok=0
  for _ in $(seq 1 60); do
    if ping_once root "$BIP" "coldstart alice->bob" 1 && ping_once clientb "$AIP" "coldstart bob->alice" 1; then
      ab_ok=1; break
    fi
    sleep 0.5
  done
  if [ "$ab_ok" -ne 1 ]; then
    log "=== coldstart A<->B ping failed raw ==="
    ping_once root "$BIP" "coldstart alice->bob failure" 2 || true
    ping_once clientb "$AIP" "coldstart bob->alice failure" 2 || true
    fail "coldstart A<->B ping failed (coord unavailable, srv static tunnel up)"
  fi
  ping_once root "$BIP" "coldstart alice->bob final" 2 || fail "coldstart alice->bob final ping failed"
  ping_once clientb "$AIP" "coldstart bob->alice final" 2 || fail "coldstart bob->alice final ping failed"
  drop_after=$(dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' 2>/dev/null | grep 'drop' | awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") {s+=$(i+1)}} END {print s+0}' | tr -d '\r\n' || true)
  log "coldstart_ab_path=cached-direct-peer server_drop_packets_before=$drop_before after=$drop_after"
  log "=== A wg show woobeat (coldstart) ==="
  dcsh 'wg show woobeat' | tee -a "$LOG"
  log "=== B wg show woobeat (coldstart) ==="
  dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG"
  log "coldstart_alice_has_bob_peer=$(wg_peers_root | grep -c "^$BPUB$" || true)"
  wg_peers_root | grep -q "^$BPUB$" || fail "alice device missing direct bob peer after coldstart"

  # Status must show its peers while running on cached snapshot.
  local st_out st_rc=0
  st_out=$(dcsh '/root/e2e/labctl status 2>&1') || st_rc=$?
  log "=== labctl status (coldstart) rc=$st_rc ==="
  printf '%s\n' "$st_out" | tee -a "$LOG"
  [ "$st_rc" -eq 0 ] || fail "labctl status coldstart rc=$st_rc"
  printf '%s\n' "$st_out" | grep -q 'mode: client' || fail "status missing client mode"
  printf '%s\n' "$st_out" | grep -q 'interface: woobeat' || fail "status missing interface"
  printf '%s\n' "$st_out" | grep -q "peer $SRVPUB: handshake" || fail "status missing server peer handshake line"
  printf '%s\n' "$st_out" | grep -q "peer $BPUB: handshake" || fail "status missing bob peer handshake line"
  log "coldstart_phase_done cache_used=ok server_ping=ok ab_ping=ok status_peer_lines=2"
}

# ---------------------------------------------------------------------------
# Phase 4: status (two peers, convergence after node delete)
# ---------------------------------------------------------------------------
phase_status() {
  provision_container
  setup_topology
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
for n in A B; do head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tok$n; echo >> /root/e2e/tok$n; done
cat /root/e2e/tokA /root/e2e/tokB > /root/e2e/bootstrap.tokens
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/admin.token; echo >> /root/e2e/admin.token
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/bootstrap.tokens /root/e2e/admin.token'

  local APUB BPUB SRVPUB ADMIN_TOKEN
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  BPUB=$(dc cat /root/e2e/cliB.pub | tr -d '\r\n')
  SRVPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n')
  ADMIN_TOKEN=$(dc cat /root/e2e/admin.token | tr -d '\r\n')

  write_server_coord_cfg /root/e2e/cfg-server.yaml /root/e2e/admin.token true true
  start_srv /root/e2e/cfg-server.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up"
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  wait_coord_ready
  local FP_STATUS=$FP

  write_client_cfg alice cliA.key tokA nodeA.token cacheA.json "$FP_STATUS" true true "$A_PORT" "$COORD_URL" ""
  write_client_cfg bob cliB.key tokB nodeB.token cacheB.json "$FP_STATUS" true true "$B_PORT" "$COORD_URL" ""
  # Start alice first so registration order gives alice .2 and bob .3.
  start_client root /root/e2e/cfg-alice.yaml /root/e2e/cliA.log /root/e2e/cliA.pid
  wait_for_log /root/e2e/cliA.log 'labctl: interface woobeat up' cliA || fail "client alice did not come up"
  start_client clientb /root/e2e/cfg-bob.yaml /root/e2e/cliB.log /root/e2e/cliB.pid
  wait_for_log /root/e2e/cliB.log 'labctl: interface woobeat up' cliB || fail "client bob did not come up"
  log "=== cliA.log (status live) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG"
  log "=== cliB.log (status live) ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG"

  wait_ping root "$SRV_TUN" "alice status live"
  wait_ping clientb "$SRV_TUN" "bob status live"
  wait_cache_endpoints /root/e2e/cacheA.json bob || fail "cacheA never learned bob endpoints"
  wait_cache_endpoints /root/e2e/cacheB.json alice || fail "cacheB never learned alice endpoints"
  local AIP BIP
  AIP=$(cinfo /root/e2e/cacheA.json allowed_ip alice)
  BIP=$(cinfo /root/e2e/cacheA.json allowed_ip bob)
  [ "$AIP" = "10.191.0.2" ] || fail "status alice ip=$AIP"
  [ "$BIP" = "10.191.0.3" ] || fail "status bob ip=$BIP"

  # Bring up the direct peer and handshakes for both server + bob.
  local ok=0
  for _ in $(seq 1 60); do
    if ping_once root "$BIP" "status alice->bob" 1 && ping_once clientb "$AIP" "status bob->alice" 1; then
      ok=1; break
    fi
    sleep 0.5
  done
  [ "$ok" -eq 1 ] || fail "status A<->B direct ping did not come up"
  ping_once root "$SRV_TUN" "status alice->server" 2 || fail "status alice ping server failed"
  # Wait for both peer handshakes to be non-zero.
  local hs_srv hs_bob
  for _ in $(seq 1 60); do
    hs_srv=$(wg_handshake_root "$SRVPUB")
    hs_bob=$(wg_handshake_root "$BPUB")
    if [[ "$hs_srv" =~ ^[0-9]+$ ]] && [ "$hs_srv" -gt 0 ] && [[ "$hs_bob" =~ ^[0-9]+$ ]] && [ "$hs_bob" -gt 0 ]; then
      break
    fi
    sleep 0.5
  done
  log "status_handshakes server_epoch=$hs_srv bob_epoch=$hs_bob"
  [[ "$hs_srv" =~ ^[0-9]+$ ]] && [ "$hs_srv" -gt 0 ] || fail "server peer handshake not observed"
  [[ "$hs_bob" =~ ^[0-9]+$ ]] && [ "$hs_bob" -gt 0 ] || fail "bob peer handshake not observed"

  local st_out st_rc=0
  st_out=$(dcsh '/root/e2e/labctl status 2>&1') || st_rc=$?
  log "=== labctl status (live, rc=$st_rc) ==="
  printf '%s\n' "$st_out" | tee -a "$LOG"
  [ "$st_rc" -eq 0 ] || fail "labctl status live rc=$st_rc"
  printf '%s\n' "$st_out" | grep -q 'mode: client' || fail "status live missing mode: client"
  printf '%s\n' "$st_out" | grep -q 'interface: woobeat' || fail "status live missing interface: woobeat"
  printf '%s\n' "$st_out" | grep -q 'carrier: kernel' || fail "status live missing carrier: kernel"
  local srv_line bob_line
  srv_line=$(printf '%s\n' "$st_out" | grep -F "peer $SRVPUB: handshake" | head -1 || true)
  bob_line=$(printf '%s\n' "$st_out" | grep -F "peer $BPUB: handshake" | head -1 || true)
  log "status_peer_line_server=$srv_line"
  log "status_peer_line_bob=$bob_line"
  printf '%s' "$srv_line" | grep -Eq 'handshake [0-9]+(m[0-9]+s|s|h[0-9]+m[0-9]+s) ago' || fail "server peer handshake age not numeric: [$srv_line]"
  printf '%s' "$bob_line" | grep -Eq 'handshake [0-9]+(m[0-9]+s|s|h[0-9]+m[0-9]+s) ago' || fail "bob peer handshake age not numeric: [$bob_line]"
  log "status_live_peers=2 mode=client interface=woobeat"

  # DELETE bob via admin API; alice must converge its peer set on the next poll.
  local CACHE_A_VER_BEFORE
  CACHE_A_VER_BEFORE=$(cinfo /root/e2e/cacheA.json version)
  hreq DELETE /v1/nodes/bob "$ADMIN_TOKEN"
  log "status_delete_bob_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "DELETE bob status=$H_CODE body=$H_BODY"

  local wait_start now elapsed=0 converged=0
  wait_start=$(date +%s)
  while [ "$elapsed" -lt 40 ]; do
    if ! wg_peers_root | grep -q "^$BPUB$"; then
      converged=1
      break
    fi
    sleep 1
    now=$(date +%s)
    elapsed=$((now - wait_start))
  done
  log "status_peer_converge_wait_s=$elapsed (cap 40s)"
  [ "$converged" -eq 1 ] || fail "alice device still lists bob peer after 40s"
  local CACHE_A_VER_AFTER
  CACHE_A_VER_AFTER=$(cinfo /root/e2e/cacheA.json version)
  log "alice_cache_version_before_delete=$CACHE_A_VER_BEFORE after_delete=$CACHE_A_VER_AFTER"

  st_out=$(dcsh '/root/e2e/labctl status 2>&1') || st_rc=$?
  log "=== labctl status (after bob delete, rc=$st_rc) ==="
  printf '%s\n' "$st_out" | tee -a "$LOG"
  [ "$st_rc" -eq 0 ] || fail "labctl status after delete rc=$st_rc"
  printf '%s\n' "$st_out" | grep -q "peer $SRVPUB: handshake" || fail "status after delete missing server peer"
  if printf '%s\n' "$st_out" | grep -q "peer $BPUB:"; then
    fail "status after delete still lists bob peer"
  fi
  log "status_peer_converged peers=1 (server only) wait_s=$elapsed"

  # Alice still reaches the server after bob deletion.
  ping_once root "$SRV_TUN" "alice after bob delete" 2 || fail "alice ping server after bob delete failed"
}

# ---------------------------------------------------------------------------
# Phase 5: kill -9 leftover down (client + server) and status after down
# ---------------------------------------------------------------------------
phase_down() {
  provision_container
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
chmod 600 /root/e2e/srv.key /root/e2e/cliA.key'
  local SRVPUB APUB EGRESS
  SRVPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n')
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')

  # --- client kernel tunnel with policy (kills -9, leftovers remain) ---
  dcsh "cat > /root/e2e/cfg-client-down.yaml <<EOF
interface:
  addresses: [10.191.0.2/24]
  private-key: !command \"cat /root/e2e/cliA.key\"
  carrier: kernel
  listen-port: 0
  mtu: 1420
peers:
  - name: srv
    public-key: $SRVPUB
    endpoint: 10.191.0.1:51820
    allowed-ips: [10.191.0.0/24]
rules:
  - match:
      destination-cidr: [198.18.77.0/24]
    action: tunnel
EOF
chmod 600 /root/e2e/cfg-client-down.yaml"
  dcsh 'rm -f /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cli-down.pid; exec /root/e2e/labctl up -c /root/e2e/cfg-client-down.yaml > /root/e2e/cli-down.log 2>&1'
  wait_for_log /root/e2e/cli-down.log 'labctl: interface woobeat up' cli-down || fail "client down-phase did not come up"
  log "=== cli-down.log ==="
  dc cat /root/e2e/cli-down.log | tee -a "$LOG"
  local CLI_PID
  CLI_PID=$(dc cat /root/e2e/cli-down.pid | tr -d '\r\n')
  # Preconditions: interface, mark rule, table 51820 route, nft table, state file.
  dcsh 'ip link show woobeat >/dev/null 2>&1' || fail "client interface missing before kill"
  dcsh 'ip rule show | grep -q "fwmark 0x51820"' || fail "client ip rule 0x51820 missing before kill"
  dcsh 'ip route show table 51820 | grep -q "dev woobeat"' || fail "client table 51820 route missing before kill"
  dcsh 'nft list table inet woobeat >/dev/null 2>&1' || fail "client nft table woobeat missing before kill"
  dcsh 'test -e /tmp/woobeat-state.json' || fail "client state file missing before kill"
  log "client_down_pre link=woobeat rule_51820=present table_51820_route=woobeat nft_woobeat=present state=present pid=$CLI_PID"
  log "=== ip rule (client pre) ==="
  dcsh 'ip rule show' | tee -a "$LOG"
  log "=== ip route table 51820 (client pre) ==="
  dcsh 'ip route show table 51820' | tee -a "$LOG"
  log "=== nft tables (client pre) ==="
  dcsh 'nft list tables' | tee -a "$LOG"

  # kill -9: abrupt process death leaves state + interface + policy behind.
  dcsh "kill -9 '$CLI_PID'"
  for _ in $(seq 1 50); do
    if ! dcsh "kill -0 '$CLI_PID'" >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
  dcsh "kill -0 '$CLI_PID'" >/dev/null 2>&1 && fail "client labctl pid $CLI_PID still alive after kill -9"
  dcsh 'test -e /tmp/woobeat-state.json' || fail "client state vanished after kill -9"
  dcsh 'ip link show woobeat >/dev/null 2>&1' || fail "client interface vanished after kill -9"
  dcsh 'nft list table inet woobeat >/dev/null 2>&1' || fail "client nft vanished after kill -9"
  log "client_kill9 pid=$CLI_PID proc_dead=yes state_present=yes link_present=yes nft_present=yes"

  local down_rc=0 down_out
  down_out=$(dcsh '/root/e2e/labctl down 2>&1') || down_rc=$?
  log "client_down_rc=$down_rc"
  log "=== labctl down (client after kill -9) ==="
  printf '%s\n' "$down_out" | tee -a "$LOG"
  [ "$down_rc" -eq 0 ] || fail "client down rc=$down_rc"
  if dcsh 'ip link show woobeat >/dev/null 2>&1'; then fail "woobeat interface still exists after down"; fi
  local RULE_AFTER ROUTE_AFTER NFT_AFTER
  RULE_AFTER=$(dcsh 'ip rule show' 2>&1 || true)
  ROUTE_AFTER=$(dcsh 'ip route show table 51820' 2>&1 || true)
  NFT_AFTER=$(dcsh 'nft list tables' 2>&1 || true)
  log "=== ip rule (client after down) ==="
  printf '%s\n' "$RULE_AFTER" | tee -a "$LOG"
  log "=== ip route table 51820 (client after down) ==="
  printf '%s\n' "$ROUTE_AFTER" | tee -a "$LOG"
  log "=== nft tables (client after down) ==="
  printf '%s\n' "$NFT_AFTER" | tee -a "$LOG"
  if printf '%s\n' "$RULE_AFTER" | grep -q '0x51820'; then fail "ip rule still has 51820 mark after client down"; fi
  if printf '%s\n' "$RULE_AFTER" | grep -Eq 'pref 518[0-9]'; then fail "ip rule still has pref 518x after client down"; fi
  if printf '%s\n' "$ROUTE_AFTER" | grep -q 'woobeat'; then fail "route table 51820 still has woobeat after client down"; fi
  if printf '%s\n' "$NFT_AFTER" | grep -Eq 'woobeat(_srv)?'; then fail "nft still lists woobeat/woobeat_srv after client down"; fi
  if dcsh 'test -e /tmp/woobeat-state.json || test -e /tmp/woobeat-server-state.json'; then
    fail "state file still exists after client down"
  fi
  log "client_down_checks link=absent rule_51820=absent table_51820_woobeat=absent nft_woobeat_absent=yes state=deleted"

  # Repeated down is idempotent.
  local again_rc=0 again_out
  again_out=$(dcsh '/root/e2e/labctl down 2>&1') || again_rc=$?
  log "client_down_repeat_rc=$again_rc"
  log "=== labctl down (client repeat) ==="
  printf '%s\n' "$again_out" | tee -a "$LOG"
  [ "$again_rc" -eq 0 ] || fail "client repeat down rc=$again_rc"
  printf '%s\n' "$again_out" | grep -q 'already cleaned' || fail "repeat down output missing already cleaned"

  # status after down exits 1.
  local st_rc=0 st_out
  st_out=$(dcsh '/root/e2e/labctl status 2>&1') || st_rc=$?
  log "status_after_down_rc=$st_rc"
  log "=== labctl status (after down) ==="
  printf '%s\n' "$st_out" | tee -a "$LOG"
  [ "$st_rc" -eq 1 ] || fail "status after down rc=$st_rc, want 1"
  printf '%s\n' "$st_out" | grep -q 'no state found' || fail "status after down output missing no state found"

  # --- server kernel tunnel (kill -9, leftovers removed; ip_forward intact) ---
  EGRESS=$(dcsh 'ip route | awk "/^default/ {print \$5; exit}"' | tr -d '\r\n')
  [ -n "$EGRESS" ] || EGRESS=$(dcsh 'ip -o link show | awk -F": " "\$2 !~ /^(lo|woobeat)/ {print \$2; exit}"' | tr -d '\r\n')
  local IPFWD_BEFORE IPFWD_AFTER
  IPFWD_BEFORE=$(dcsh 'cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "container_ip_forward_before_server=$IPFWD_BEFORE egress=$EGRESS"
  dcsh "cat > /root/e2e/cfg-server-down.yaml <<EOF
mode: server
interface:
  addresses: [10.191.0.1/29]
  private-key: !command \"cat /root/e2e/srv.key\"
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: $EGRESS
  dns-suffix: woobeat
  upstream-dns: [192.168.99.1:53]
  public-endpoint: 192.168.99.2:51820
peers:
  - name: alice
    public-key: $APUB
    allowed-ips: [10.191.0.2/32]
EOF
chmod 600 /root/e2e/cfg-server-down.yaml"
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/srv-down.pid; exec /root/e2e/labctl srv -c /root/e2e/cfg-server-down.yaml > /root/e2e/srv-down.log 2>&1'
  wait_for_log /root/e2e/srv-down.log 'labctl: interface woobeat-srv up' srv-down || fail "server down-phase did not come up"
  log "=== srv-down.log ==="
  dc cat /root/e2e/srv-down.log | tee -a "$LOG"
  local SRV_PID IPFWD_STARTED ORIG_FIELD
  SRV_PID=$(dc cat /root/e2e/srv-down.pid | tr -d '\r\n')
  IPFWD_STARTED=$(dcsh 'cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  ORIG_FIELD=$(dcsh "python3 -c 'import json; d=json.load(open(\"/tmp/woobeat-server-state.json\")); print(d.get(\"ip_forward_orig\",\"unset\"))'" | tr -d '\r\n')
  log "server_ip_forward inherited=$IPFWD_BEFORE after_start=$IPFWD_STARTED state_ip_forward_orig=$ORIG_FIELD (unchanged when inherited 1)"
  if [ "$IPFWD_BEFORE" = "1" ]; then
    [ "$IPFWD_STARTED" = "1" ] || fail "server changed ip_forward from 1 to $IPFWD_STARTED"
    dcsh 'grep -q "sysctl: /proc/sys/net/ipv4/ip_forward" /root/e2e/srv-down.log' && fail "server wrote sysctl despite inherited ip_forward=1"
  fi
  dcsh 'ip link show woobeat-srv >/dev/null 2>&1' || fail "server interface missing before kill"
  dcsh 'nft list table inet woobeat_srv >/dev/null 2>&1' || fail "server nft table missing before kill"
  dcsh 'test -e /tmp/woobeat-server-state.json' || fail "server state missing before kill"
  log "server_down_pre link=woobeat-srv nft_woobeat_srv=present state=present pid=$SRV_PID"

  dcsh "kill -9 '$SRV_PID'"
  for _ in $(seq 1 50); do
    if ! dcsh "kill -0 '$SRV_PID'" >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
  dcsh "kill -0 '$SRV_PID'" >/dev/null 2>&1 && fail "server labctl pid $SRV_PID still alive after kill -9"
  dcsh 'test -e /tmp/woobeat-server-state.json' || fail "server state vanished after kill -9"
  dcsh 'ip link show woobeat-srv >/dev/null 2>&1' || fail "server interface vanished after kill -9"
  dcsh 'nft list table inet woobeat_srv >/dev/null 2>&1' || fail "server nft vanished after kill -9"
  log "server_kill9 pid=$SRV_PID proc_dead=yes state_present=yes link_present=yes nft_present=yes"

  down_rc=0
  down_out=$(dcsh '/root/e2e/labctl down 2>&1') || down_rc=$?
  log "server_down_rc=$down_rc"
  log "=== labctl down (server after kill -9) ==="
  printf '%s\n' "$down_out" | tee -a "$LOG"
  [ "$down_rc" -eq 0 ] || fail "server down rc=$down_rc"
  if dcsh 'ip link show woobeat-srv >/dev/null 2>&1'; then fail "woobeat-srv interface still exists after down"; fi
  if dcsh 'nft list table inet woobeat_srv >/dev/null 2>&1'; then fail "nft woobeat_srv still exists after down"; fi
  NFT_AFTER=$(dcsh 'nft list tables' 2>&1 || true)
  log "=== nft tables (server after down) ==="
  printf '%s\n' "$NFT_AFTER" | tee -a "$LOG"
  if printf '%s\n' "$NFT_AFTER" | grep -Eq 'woobeat(_srv)?'; then fail "nft still lists woobeat/woobeat_srv after server down"; fi
  if dcsh 'test -e /tmp/woobeat-server-state.json || test -e /tmp/woobeat-state.json'; then
    fail "state file still exists after server down"
  fi
  IPFWD_AFTER=$(dcsh 'cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "server_ip_forward_after_down=$IPFWD_AFTER (before=$IPFWD_BEFORE)"
  [ "$IPFWD_AFTER" = "$IPFWD_BEFORE" ] || fail "ip_forward changed after server down ($IPFWD_BEFORE -> $IPFWD_AFTER)"

  again_rc=0
  again_out=$(dcsh '/root/e2e/labctl down 2>&1') || again_rc=$?
  log "server_down_repeat_rc=$again_rc"
  log "=== labctl down (server repeat) ==="
  printf '%s\n' "$again_out" | tee -a "$LOG"
  [ "$again_rc" -eq 0 ] || fail "server repeat down rc=$again_rc"
  printf '%s\n' "$again_out" | grep -q 'already cleaned' || fail "server repeat down output missing already cleaned"

  st_rc=0
  st_out=$(dcsh '/root/e2e/labctl status 2>&1') || st_rc=$?
  log "status_after_server_down_rc=$st_rc"
  [ "$st_rc" -eq 1 ] || fail "status after server down rc=$st_rc, want 1"
  log "down_phase_done client_kill9_cleanup=ok server_kill9_cleanup=ok ip_forward_orig=$IPFWD_BEFORE after=$IPFWD_AFTER repeat_down=idempotent status_after_down_rc=1"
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
    admin) if [ "$rc" -eq 0 ]; then ADMIN_STATUS=ok; else ADMIN_STATUS=FAIL; fi ;;
    pool) if [ "$rc" -eq 0 ]; then POOL_STATUS=ok; else POOL_STATUS=FAIL; fi ;;
    coldstart) if [ "$rc" -eq 0 ]; then COLDSTART_STATUS=ok; else COLDSTART_STATUS=FAIL; fi ;;
    down) if [ "$rc" -eq 0 ]; then DOWN_STATUS=ok; else DOWN_STATUS=FAIL; fi ;;
    status) if [ "$rc" -eq 0 ]; then STATUS_STATUS=ok; else STATUS_STATUS=FAIL; fi ;;
  esac
  "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
}

PHASES=${PHASES:-"admin pool coldstart down status"}
for phase in $PHASES; do
  case "$phase" in
    admin) run_phase admin phase_admin ;;
    pool) run_phase pool phase_pool ;;
    coldstart) run_phase coldstart phase_coldstart ;;
    down) run_phase down phase_down ;;
    status) run_phase status phase_status ;;
    *) blocked "unknown PHASES entry: $phase" ;;
  esac
done

# Final teardown check: the container must be gone.
leftover=$("$DOCKER_BIN" ps -a --format '{{.Names}}' 2>/dev/null | grep -x "$CT" || true)
if [ -z "$leftover" ]; then
  TEARDOWN_STATUS=clean
else
  log "FAIL: teardown container $CT still present"
  TEARDOWN_STATUS=FAIL
fi
log "teardown_container_absent=$([ "$TEARDOWN_STATUS" = clean ] && echo yes || echo no) container=$CT"

if [ "$ADMIN_STATUS" = ok ] && [ "$POOL_STATUS" = ok ] && [ "$COLDSTART_STATUS" = ok ] && [ "$DOWN_STATUS" = ok ] && [ "$STATUS_STATUS" = ok ] && [ "$TEARDOWN_STATUS" = clean ]; then
  log "server-wave5-e2e: PASS admin=ok pool=ok coldstart=ok down=ok status=ok teardown=clean"
  exit 0
fi
log "server-wave5-e2e: FAIL admin=$ADMIN_STATUS pool=$POOL_STATUS coldstart=$COLDSTART_STATUS down=$DOWN_STATUS status=$STATUS_STATUS teardown=$TEARDOWN_STATUS"
exit 1
