#!/usr/bin/env bash
# server-m2w2-e2e-linux.sh - M2-W2 acceptance:
#   1. nodes-version : GET /v1/nodes top-level version == snapshot version; DELETE advances it; 401.
#   2. ipforward     : wgsrv netns ip_forward 0 -> srv up 1 -> kill -9 -> labctl down 0.
#   3. localnet      : DNS redirect 127.0.0.53:53 -> route_localnet 0 -> 1 -> kill -9 -> down -> orig.
#   4. direct-off    : B2 direct peer established; srv restart with coord direct-peers=false (same
#                      keys/iface/IP, clients untouched, re-handshake); A direct peer removed by
#                      snapshot desired disappearance <=20s; ping A->B fails; server drop rises.
set -uo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=${CT:-woobeat-m2w2-e2e}
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-m2w2-e2e}
LOG=$WORK/server-m2w2-e2e-linux.log
BIN=$WORK/labctl-linux-arm64
POOL=10.191.0.0/29
A_PORT=51831
B_PORT=51832

NODES_VERSION_STATUS=notrun
IPFORWARD_STATUS=notrun
LOCALNET_STATUS=notrun
DIRECT_OFF_STATUS=notrun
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

cleanup() { "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

(cd "$REPO" && GOOS=linux GOARCH=arm64 go build -o "$BIN" ./cmd/labctl) \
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
cat > /root/e2e/epcheck.py <<'PYEOF'
import json,sys
def load(p):
    d=json.load(open(p))
    return d.get('peers') or d.get('nodes') or []
def find(p,n):
    for x in load(p):
        if x.get('name')==n:
            return x
    return None
mode=sys.argv[1]
path=sys.argv[2]
if mode=='peers':
    print(json.dumps(load(path),indent=1))
    sys.exit(0)
if mode=='direct':
    d=json.load(open(path))
    print(bool(d.get('direct_peers')))
    sys.exit(0)
if mode=='version':
    d=json.load(open(path))
    print(d.get('version'))
    sys.exit(0)
name=sys.argv[3]
node=find(path,name)
if mode=='eps':
    print(','.join(node.get('endpoints') or []) if node else '')
elif mode=='allowed':
    print(node.get('allowed_ip','') if node else '')
else:
    sys.exit(2)
PYEOF
cat > /root/e2e/wgpeer.py <<'PYEOF'
import sys
pub = sys.argv[1].strip()
blocks = []
cur = []
for line in sys.stdin.read().splitlines():
    if line.startswith('peer:'):
        if cur:
            blocks.append(cur)
        cur = [line]
    elif cur:
        cur.append(line)
if cur:
    blocks.append(cur)
for b in blocks:
    if b[0].split(':', 1)[1].strip() == pub:
        print('\n'.join(b))
        sys.exit(0)
sys.exit(1)
PYEOF
cat > /root/e2e/pingloop.sh <<'SHEOF'
#!/bin/sh
ns=\$1; ip=\$2; max=\$3; i=0
while [ "\$i" -lt "\$max" ]; do
  if [ "\$ns" = root ]; then
    ping -c 1 -W 1 "\$ip" >/dev/null 2>&1 && exit 0
  else
    ip netns exec "\$ns" ping -c 1 -W 1 "\$ip" >/dev/null 2>&1 && exit 0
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
  dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping nftables dnsmasq curl python3 dnsutils >/dev/null 2>&1' \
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

setup_topology_3ns() {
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

stop_by_pidfile() {
  local name=$1 pidfile=$2 label=$3 pid
  pid=$(dc cat "$pidfile" 2>/dev/null || true)
  [ -n "$pid" ] || fail "$name pid file empty ($label)"
  dcsh "kill -0 $pid" >/dev/null 2>&1 || fail "$name not running before SIGINT ($label)"
  dcsh "kill -INT $pid"
  for _ in $(seq 1 100); do
    if ! dcsh "kill -0 $pid" >/dev/null 2>&1; then
      log "$name exited after SIGINT (pid $pid, $label)"
      return 0
    fi
    sleep 0.2
  done
  fail "$name did not exit after SIGINT ($label)"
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

write_b2_server_cfg() {
  local file=$1 direct=$2
  dcsh "cat > '$file' <<EOF
mode: server
interface:
  addresses: [10.191.0.1/24]
  private-key: !command \"cat /root/e2e/srv.key\"
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: veth-srv
  dns-suffix: woobeat
  upstream-dns: [192.168.99.2:53]
  public-endpoint: 192.168.99.2:51820
  pool: 10.191.0.0/24
  coord:
    listen: 192.168.99.2:8443
    bootstrap-tokens-file: /root/e2e/bootstrap.tokens
    state-file: /root/e2e/coord-state.json
    expose-endpoints: true
    direct-peers: $direct
EOF
chmod 600 '$file'"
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

wait_coord_ready_file() {
  local logf=$1
  for _ in $(seq 1 80); do
    if dcsh 'curl -fsS --max-time 1 --cacert /root/e2e/coord-state.json.tls.crt https://192.168.99.2:8443/healthz >/dev/null 2>&1'; then
      log "coord_healthz=ok (log=$logf)"
      return 0
    fi
    sleep 0.25
  done
  log "=== $logf ==="
  dc cat "$logf" 2>/dev/null | tee -a "$LOG" || true
  fail "coordinator healthz not ready (log=$logf)"
}

write_client_cfg() {
  local name=$1 key=$2 tok=$3 node=$4 cache=$5 extra=$6 fp=$7 adv=$8 port=$9
  local dp=${10}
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
  tls-fingerprint: $fp
  advertise-endpoints: $adv
  direct-peers: $dp
$extra
EOF
chmod 600 /root/e2e/cfg-$name.yaml"
}

# --- B2 helpers ---
eps_of() { dcsh "python3 /root/e2e/epcheck.py eps $1 $2" 2>/dev/null || true; }
allowed_of() { dcsh "python3 /root/e2e/epcheck.py allowed $1 $2" 2>/dev/null || true; }
direct_of() { dcsh "python3 /root/e2e/epcheck.py direct $1" 2>/dev/null | tr -d '\r\n' || true; }
snap_version_of() { dcsh "python3 /root/e2e/epcheck.py version $1" 2>/dev/null | tr -d '\r\n' || true; }
a_peer_block() { dcsh "wg show woobeat | python3 /root/e2e/wgpeer.py '$BPUB'" 2>/dev/null || true; }
b_peer_block() { dcsh "ip netns exec clientb wg show woobeat | python3 /root/e2e/wgpeer.py '$APUB'" 2>/dev/null || true; }
a_hs_ts() { dcsh "wg show woobeat latest-handshakes | awk -v k='$BPUB' '\$1==k {print \$2}'" 2>/dev/null | tr -d '[:space:]' || true; }
a_srv_hs_ts() { dcsh "wg show woobeat latest-handshakes | awk -v k='$SRVPUB' '\$1==k {print \$2}'" 2>/dev/null | tr -d '[:space:]' || true; }
b_srv_hs_ts() { dcsh "ip netns exec clientb wg show woobeat latest-handshakes | awk -v k='$SRVPUB' '\$1==k {print \$2}'" 2>/dev/null | tr -d '[:space:]' || true; }
a_peer_endpoint() {
  local block
  block=$(a_peer_block)
  printf '%s\n' "$block" | sed -n 's/^[[:space:]]*endpoint:[[:space:]]*//p' | head -1 | tr -d '\r'
}
a_peer_has_direct() {
  local block
  block=$(a_peer_block)
  [ -n "$block" ] && printf '%s\n' "$block" | grep -q '10\.191\.0\.3/32'
}
oldest_recent_hs() {
  local ts now age
  ts=$(a_hs_ts)
  now=$(dcsh 'date +%s' | tr -d '[:space:]')
  if [[ "$ts" =~ ^[0-9]+$ ]] && [ "$ts" -gt 0 ]; then
    age=$((now - ts))
    printf '%s' "$age"
  else
    printf 'none'
  fi
}
srv_drop_line() {
  dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' 2>/dev/null \
    | grep -F 'ip saddr @wb_peers_v4' | grep -F 'ip daddr @wb_peers_v4' | grep -F 'drop' | head -1 || true
}
srv_drop_packets() {
  local line
  line=$(srv_drop_line)
  printf '%s\n' "$line" | awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") {print $(i+1); exit}}'
}
record_srv_counter() {
  local label=$1 line n
  line=$(srv_drop_line)
  n=$(srv_drop_packets)
  log "srv_drop_counter[$label] packets=${n:-missing} line=$line" >&2
  [[ "$n" =~ ^[0-9]+$ ]] || fail "srv drop counter not found ($label): line=[$line]"
  printf '%s' "$n"
}
ping_a_b() {
  local count=$1 label=$2 out rc
  if out=$(dc ping -c "$count" -W 2 10.191.0.3 2>&1); then rc=0; else rc=$?; fi
  log "=== ping 10.191.0.3 (A -> B, $label) rc=$rc ==="
  printf '%s\n' "$out" | tee -a "$LOG" >/dev/null
  return "$rc"
}

# ---------------------------------------------------------------------------
# Phase 1: nodes-version
# ---------------------------------------------------------------------------
phase_nodes_version() {
  provision_container
  setup_topology_3ns
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
for n in A B; do head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tok$n; echo >> /root/e2e/tok$n; done
cat /root/e2e/tokA /root/e2e/tokB > /root/e2e/bootstrap.tokens
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/admin.token; echo >> /root/e2e/admin.token
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/bootstrap.tokens /root/e2e/admin.token'
  local APUB BPUB TOKA TOKB ADMIN_TOKEN
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  BPUB=$(dc cat /root/e2e/cliB.pub | tr -d '\r\n')
  TOKA=$(dc cat /root/e2e/tokA | tr -d '\r\n')
  TOKB=$(dc cat /root/e2e/tokB | tr -d '\r\n')
  ADMIN_TOKEN=$(dc cat /root/e2e/admin.token | tr -d '\r\n')
  log "phase_nodes_version_keys a_pub=$APUB b_pub=$BPUB"

  write_server_coord_cfg /root/e2e/cfg-server.yaml /root/e2e/admin.token false false
  start_srv /root/e2e/cfg-server.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up"
  log "=== srv.log (nodes-version) ==="
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  wait_coord_ready

  write_reg_body /root/e2e/reg-alice-req.json alice "$APUB"
  hreq POST /v1/register "$TOKA" /root/e2e/reg-alice-req.json
  save_resp reg-alice.json
  log "register_alice_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "201" ] || fail "alice register status=$H_CODE body=$H_BODY"
  local ALICE_TOKEN
  ALICE_TOKEN=$(jget /root/e2e/reg-alice.json 'd["node_token"]')
  [ -n "$ALICE_TOKEN" ] || fail "alice node_token empty"

  write_reg_body /root/e2e/reg-bob-req.json bob "$BPUB"
  hreq POST /v1/register "$TOKB" /root/e2e/reg-bob-req.json
  save_resp reg-bob.json
  log "register_bob_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "201" ] || fail "bob register status=$H_CODE body=$H_BODY"

  hreq GET /v1/snapshot "$ALICE_TOKEN"
  save_resp snapshot-pre.json
  local SNAP_KEYS VER_SNAP
  SNAP_KEYS=$(jget /root/e2e/snapshot-pre.json 'sorted(d.keys())')
  VER_SNAP=$(jget /root/e2e/snapshot-pre.json 'd.get("version")')
  log "snapshot_pre_status=$H_CODE etag=$H_ETAG root_keys=$SNAP_KEYS version=$VER_SNAP body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "snapshot pre status=$H_CODE body=$H_BODY"
  printf '%s' "$VER_SNAP" | grep -Eq '^[0-9]+$' || fail "snapshot pre version missing/not int: [$VER_SNAP]"

  hreq GET /v1/nodes "$ADMIN_TOKEN"
  save_resp admin-nodes-pre.json
  local NODES_KEYS VER_NODES NAMES
  NODES_KEYS=$(jget /root/e2e/admin-nodes-pre.json 'sorted(d.keys())')
  VER_NODES=$(jget /root/e2e/admin-nodes-pre.json 'd.get("version")')
  NAMES=$(jget /root/e2e/admin-nodes-pre.json '",".join(sorted(n["name"] for n in d["nodes"]))')
  log "admin_nodes_pre_status=$H_CODE etag=$H_ETAG root_keys=$NODES_KEYS version=$VER_NODES names=$NAMES body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "GET /v1/nodes admin status=$H_CODE body=$H_BODY"
  printf '%s' "$NODES_KEYS" | grep -q 'version' || fail "GET /v1/nodes missing top-level version key: keys=$NODES_KEYS body=$H_BODY"
  printf '%s' "$VER_NODES" | grep -Eq '^[0-9]+$' || fail "GET /v1/nodes version not int: [$VER_NODES] body=$H_BODY"
  [ "$VER_NODES" = "$VER_SNAP" ] || fail "GET /v1/nodes version=$VER_NODES != snapshot version=$VER_SNAP"
  [ "$NAMES" = "alice,bob" ] || fail "admin nodes pre names=[$NAMES], want alice,bob"
  log "nodes_version_matches_snapshot nodes=$VER_NODES snapshot=$VER_SNAP ok=yes"

  hreq GET /v1/nodes ""
  log "admin_nodes_no_token_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "401" ] || fail "GET /v1/nodes without token status=$H_CODE body=$H_BODY"

  hreq DELETE /v1/nodes/bob "$ADMIN_TOKEN"
  save_resp admin-delete-bob.json
  local VER_DEL REMOVED
  VER_DEL=$(jget /root/e2e/admin-delete-bob.json 'd.get("version")')
  REMOVED=$(jget /root/e2e/admin-delete-bob.json 'd.get("removed")')
  log "admin_delete_bob_status=$H_CODE body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "DELETE /v1/nodes/bob status=$H_CODE body=$H_BODY"
  [ "$REMOVED" = "True" ] || fail "delete removed=[$REMOVED] body=$H_BODY"
  printf '%s' "$VER_DEL" | grep -Eq '^[0-9]+$' || fail "delete version not int: [$VER_DEL] body=$H_BODY"
  [ "$VER_DEL" -gt "$VER_SNAP" ] || fail "delete version=$VER_DEL did not advance past pre=$VER_SNAP"
  log "delete_version_advanced pre=$VER_SNAP delete=$VER_DEL"

  hreq GET /v1/nodes "$ADMIN_TOKEN"
  save_resp admin-nodes-post.json
  local VER_NODES_POST NAMES_POST
  VER_NODES_POST=$(jget /root/e2e/admin-nodes-post.json 'd.get("version")')
  NAMES_POST=$(jget /root/e2e/admin-nodes-post.json '",".join(sorted(n["name"] for n in d["nodes"]))')
  log "admin_nodes_post_status=$H_CODE etag=$H_ETAG version=$VER_NODES_POST names=$NAMES_POST body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "GET /v1/nodes post status=$H_CODE body=$H_BODY"
  [ "$VER_NODES_POST" = "$VER_DEL" ] || fail "GET /v1/nodes post version=$VER_NODES_POST != delete version=$VER_DEL"
  [ "$VER_NODES_POST" -gt "$VER_SNAP" ] || fail "GET /v1/nodes post version=$VER_NODES_POST did not advance"
  [ "$NAMES_POST" = "alice" ] || fail "admin nodes post names=[$NAMES_POST], want alice"

  hreq GET /v1/snapshot "$ALICE_TOKEN"
  save_resp snapshot-post.json
  local VER_SNAP_POST
  VER_SNAP_POST=$(jget /root/e2e/snapshot-post.json 'd.get("version")')
  log "snapshot_post_status=$H_CODE etag=$H_ETAG version=$VER_SNAP_POST body=$H_BODY"
  [ "$H_CODE" = "200" ] || fail "snapshot post status=$H_CODE body=$H_BODY"
  [ "$VER_SNAP_POST" = "$VER_NODES_POST" ] || fail "snapshot post version=$VER_SNAP_POST != nodes post version=$VER_NODES_POST"

  log "nodes_version_done pre_snapshot=$VER_SNAP pre_nodes=$VER_NODES delete=$VER_DEL post_nodes=$VER_NODES_POST post_snapshot=$VER_SNAP_POST no_token_401=ok"
  stop_pid server /root/e2e/srv.pid
}

# ---------------------------------------------------------------------------
# Phase 2: ipforward
# ---------------------------------------------------------------------------
phase_ipforward() {
  provision_container
  dcsh 'set -e
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip netns add wgsrv
ip -n wgsrv link set lo up
ip link add veth-srv type veth peer name veth0
ip link set veth-srv netns wgsrv
ip addr add 192.168.99.1/24 dev veth0
ip link set veth0 up
ip -n wgsrv addr add 192.168.99.2/24 dev veth-srv
ip -n wgsrv link set veth-srv up
ip -n wgsrv route replace default via 192.168.99.1 dev veth-srv
ip netns exec wgsrv sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec wgsrv sysctl -w net.ipv4.conf.veth-srv.rp_filter=0 >/dev/null 2>&1 || true
'
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
chmod 600 /root/e2e/srv.key /root/e2e/cliA.key'
  local APUB
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  dcsh "cat > /root/e2e/cfg-server-ipfwd.yaml <<EOF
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
peers:
  - name: alice
    public-key: $APUB
    allowed-ips: [10.191.0.2/32]
EOF
chmod 600 /root/e2e/cfg-server-ipfwd.yaml"
  dcsh 'rm -f /tmp/woobeat-state.json /tmp/woobeat-server-state.json'

  local IPF_INIT IPF_SET_RC=0 IPF_SET_OUT
  IPF_INIT=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "ip_forward_wgsrv_init=$IPF_INIT"
  IPF_SET_OUT=$(dcsh 'ip netns exec wgsrv sysctl -w net.ipv4.ip_forward=0 2>&1') || IPF_SET_RC=$?
  log "ip_forward_set0_rc=$IPF_SET_RC output=[$IPF_SET_OUT]"
  [ "$IPF_SET_RC" -eq 0 ] || fail "sysctl -w ip_forward=0 rc=$IPF_SET_RC output=[$IPF_SET_OUT]"
  local IPF_BEFORE
  IPF_BEFORE=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "ip_forward_wgsrv_before_srv=$IPF_BEFORE"
  [ "$IPF_BEFORE" = "0" ] || fail "ip_forward before srv=$IPF_BEFORE, want 0"

  start_srv /root/e2e/cfg-server-ipfwd.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up"
  log "=== srv.log (ipforward) ==="
  dc cat /root/e2e/srv.log | tee -a "$LOG"

  local IPF_UP
  IPF_UP=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "ip_forward_wgsrv_up=$IPF_UP (want 1)"
  [ "$IPF_UP" = "1" ] || fail "ip_forward after srv up=$IPF_UP, want 1"

  local STATE_ORIG
  STATE_ORIG=$(dcsh "python3 -c 'import json; d=json.load(open(\"/tmp/woobeat-server-state.json\")); print(d.get(\"ip_forward_orig\",\"unset\"))'" | tr -d '\r\n')
  log "state_ip_forward_orig=$STATE_ORIG (want 0)"
  [ "$STATE_ORIG" = "0" ] || fail "state ip_forward_orig=$STATE_ORIG, want 0"

  dcsh 'ip netns exec wgsrv ip link show woobeat-srv >/dev/null 2>&1' || fail "server interface missing before kill"
  dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv >/dev/null 2>&1' || fail "server nft missing before kill"
  dcsh 'test -e /tmp/woobeat-server-state.json' || fail "server state missing before kill"
  local SRV_PID
  SRV_PID=$(dc cat /root/e2e/srv.pid | tr -d '\r\n')
  dcsh "kill -9 '$SRV_PID'"
  for _ in $(seq 1 50); do
    if ! dcsh "kill -0 '$SRV_PID'" >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
  dcsh "kill -0 '$SRV_PID'" >/dev/null 2>&1 && fail "server pid $SRV_PID still alive after kill -9"
  local IPF_KILLED
  IPF_KILLED=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "ip_forward_wgsrv_after_kill9=$IPF_KILLED (leftover, want 1)"
  [ "$IPF_KILLED" = "1" ] || fail "ip_forward after kill -9=$IPF_KILLED, want 1 leftover"
  dcsh 'test -e /tmp/woobeat-server-state.json' || fail "server state vanished after kill -9"
  dcsh 'ip netns exec wgsrv ip link show woobeat-srv >/dev/null 2>&1' || fail "server interface vanished after kill -9"

  local down_rc=0 down_out
  down_out=$(dcsh 'ip netns exec wgsrv /root/e2e/labctl down 2>&1') || down_rc=$?
  log "server_down_rc=$down_rc"
  log "=== labctl down (wgsrv, after kill -9) ==="
  printf '%s\n' "$down_out" | tee -a "$LOG"
  [ "$down_rc" -eq 0 ] || fail "server down rc=$down_rc"

  local IPF_DOWN
  IPF_DOWN=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv4/ip_forward' | tr -d '\r\n')
  log "ip_forward_wgsrv_down=$IPF_DOWN (want 0)"
  [ "$IPF_DOWN" = "0" ] || fail "ip_forward after down=$IPF_DOWN, want 0"

  if dcsh 'ip netns exec wgsrv ip link show woobeat-srv >/dev/null 2>&1'; then fail "woobeat-srv still exists after down"; fi
  if dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv >/dev/null 2>&1'; then fail "nft woobeat_srv still exists after down"; fi
  if dcsh 'test -e /tmp/woobeat-server-state.json || test -e /tmp/woobeat-state.json'; then fail "state file still exists after down"; fi
  log "ipforward_done pre0=0 up=$IPF_UP state_orig=$STATE_ORIG kill9=$IPF_KILLED down=$IPF_DOWN link_absent=yes nft_absent=yes state_absent=yes"
}

# ---------------------------------------------------------------------------
# Phase 3: localnet
# ---------------------------------------------------------------------------
phase_localnet() {
  provision_container
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
chmod 600 /root/e2e/srv.key /root/e2e/cliA.key'
  local SRVPUB APUB
  SRVPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n')
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  dcsh "cat > /root/e2e/cfg-client-localnet.yaml <<EOF
interface:
  addresses: [10.191.0.2/24]
  private-key: !command \"cat /root/e2e/cliA.key\"
  carrier: kernel
  listen-port: 0
  mtu: 1420
dns:
  listen: 127.0.0.53:53
  tunnel-upstream: [10.191.0.1:53]
  redirect: true
peers:
  - name: srv
    public-key: $SRVPUB
    endpoint: 192.168.99.2:51820
    allowed-ips: [10.191.0.0/24]
rules:
  - match:
      destination-cidr: [198.18.77.0/24]
    action: tunnel
EOF
chmod 600 /root/e2e/cfg-client-localnet.yaml"
  dcsh 'rm -f /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
  log "=== cfg-client-localnet.yaml (no key material) ==="
  dcsh "grep -v private-key /root/e2e/cfg-client-localnet.yaml" | tee -a "$LOG"

  local RL_ORIG RL_UP RL_KILLED RL_DOWN
  RL_ORIG=$(dc cat /proc/sys/net/ipv4/conf/all/route_localnet | tr -d '\r\n')
  log "route_localnet_initial=$RL_ORIG (expect 0; restore assertion uses this value)"
  printf '%s' "$RL_ORIG" | grep -Eq '^[0-9]+$' || fail "route_localnet initial not int: [$RL_ORIG]"

  start_client root /root/e2e/cfg-client-localnet.yaml /root/e2e/cli.log /root/e2e/cli.pid
  wait_for_log /root/e2e/cli.log 'labctl: interface woobeat up' cli \
    || fail "client localnet did not come up"
  log "=== cli.log (localnet) ==="
  dc cat /root/e2e/cli.log | tee -a "$LOG"

  RL_UP=$(dc cat /proc/sys/net/ipv4/conf/all/route_localnet | tr -d '\r\n')
  log "route_localnet_after_up=$RL_UP (want 1)"
  [ "$RL_UP" = "1" ] || fail "route_localnet after up=$RL_UP, want 1"

  local STATE_RL
  STATE_RL=$(dcsh "python3 -c 'import json; d=json.load(open(\"/tmp/woobeat-state.json\")); print(d.get(\"route_localnet_orig\",\"unset\"))'" | tr -d '\r\n')
  log "state_route_localnet_orig=$STATE_RL (initial=$RL_ORIG)"
  if [ "$RL_ORIG" = "0" ]; then
    [ "$STATE_RL" = "0" ] || fail "state route_localnet_orig=$STATE_RL, want 0"
  fi

  dcsh 'ip link show woobeat >/dev/null 2>&1' || fail "client interface missing before kill"
  dcsh 'ip rule show | grep -q "fwmark 0x51820"' || fail "client ip rule 0x51820 missing before kill"
  dcsh 'ip route show table 51820 | grep -q "dev woobeat"' || fail "client table 51820 route missing before kill"
  dcsh 'nft list table inet woobeat >/dev/null 2>&1' || fail "client nft table woobeat missing before kill"
  dcsh 'test -e /tmp/woobeat-state.json' || fail "client state file missing before kill"
  log "=== nft woobeat dnat line (pre) ==="
  dcsh 'nft list table inet woobeat | grep -F "127.0.0.53"' | tee -a "$LOG" || true
  log "=== ip rule (client pre) ==="
  dcsh 'ip rule show' | tee -a "$LOG"
  log "=== ip route table 51820 (client pre) ==="
  dcsh 'ip route show table 51820' | tee -a "$LOG"

  local CLI_PID
  CLI_PID=$(dc cat /root/e2e/cli.pid | tr -d '\r\n')
  dcsh "kill -9 '$CLI_PID'"
  for _ in $(seq 1 50); do
    if ! dcsh "kill -0 '$CLI_PID'" >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
  dcsh "kill -0 '$CLI_PID'" >/dev/null 2>&1 && fail "client pid $CLI_PID still alive after kill -9"
  dcsh 'test -e /tmp/woobeat-state.json' || fail "client state vanished after kill -9"
  dcsh 'ip link show woobeat >/dev/null 2>&1' || fail "client interface vanished after kill -9"
  dcsh 'nft list table inet woobeat >/dev/null 2>&1' || fail "client nft vanished after kill -9"
  RL_KILLED=$(dc cat /proc/sys/net/ipv4/conf/all/route_localnet | tr -d '\r\n')
  log "route_localnet_after_kill9=$RL_KILLED (leftover, want 1)"
  [ "$RL_KILLED" = "1" ] || fail "route_localnet after kill -9=$RL_KILLED, want 1 leftover"
  log "client_kill9 pid=$CLI_PID proc_dead=yes state_present=yes link_present=yes nft_present=yes route_localnet=$RL_KILLED"

  local down_rc=0 down_out
  down_out=$(dcsh '/root/e2e/labctl down 2>&1') || down_rc=$?
  log "client_down_rc=$down_rc"
  log "=== labctl down (client after kill -9) ==="
  printf '%s\n' "$down_out" | tee -a "$LOG"
  [ "$down_rc" -eq 0 ] || fail "client down rc=$down_rc"

  RL_DOWN=$(dc cat /proc/sys/net/ipv4/conf/all/route_localnet | tr -d '\r\n')
  log "route_localnet_after_down=$RL_DOWN (orig=$RL_ORIG)"
  [ "$RL_DOWN" = "$RL_ORIG" ] || fail "route_localnet after down=$RL_DOWN, want original $RL_ORIG"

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
  log "client_down_checks link=absent rule_51820=absent table_51820_woobeat=absent nft_woobeat_absent=yes state=deleted route_localnet=$RL_DOWN"

  local again_rc=0 again_out
  again_out=$(dcsh '/root/e2e/labctl down 2>&1') || again_rc=$?
  log "client_down_repeat_rc=$again_rc"
  log "=== labctl down (client repeat) ==="
  printf '%s\n' "$again_out" | tee -a "$LOG"
  [ "$again_rc" -eq 0 ] || fail "client repeat down rc=$again_rc"
  printf '%s\n' "$again_out" | grep -q 'already cleaned' || fail "repeat down output missing already cleaned"

  local st_rc=0 st_out
  st_out=$(dcsh '/root/e2e/labctl status 2>&1') || st_rc=$?
  log "status_after_down_rc=$st_rc"
  [ "$st_rc" -eq 1 ] || fail "status after down rc=$st_rc, want 1"
  printf '%s\n' "$st_out" | grep -q 'no state found' || fail "status after down output missing no state found"
  log "localnet_done initial=$RL_ORIG up=$RL_UP state_orig=$STATE_RL kill9=$RL_KILLED down=$RL_DOWN restored=ok residues=absent"
}

# ---------------------------------------------------------------------------
# Phase 4: direct-off
# ---------------------------------------------------------------------------
phase_direct_off() {
  provision_container
  setup_topology_3ns
  dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tokA; echo >> /root/e2e/tokA
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tokB; echo >> /root/e2e/tokB
cat /root/e2e/tokA /root/e2e/tokB > /root/e2e/bootstrap.tokens
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/bootstrap.tokens'
  dcsh 'rm -f /root/e2e/coord-state.json /root/e2e/coord-state.json.tls.crt /root/e2e/coord-state.json.tls.key /root/e2e/nodeA.token /root/e2e/nodeB.token /root/e2e/cacheA.json /root/e2e/cacheB.json /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
  APUB=$(dc cat /root/e2e/cliA.pub | tr -d '\r\n')
  BPUB=$(dc cat /root/e2e/cliB.pub | tr -d '\r\n')
  SRVPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n')
  log "phase_direct_off_keys a_pub=$APUB b_pub=$BPUB srv_pub=$SRVPUB"

  write_b2_server_cfg /root/e2e/cfg-server.yaml true
  start_srv /root/e2e/cfg-server.yaml /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'labctl: interface woobeat-srv up' srv \
    || fail "server did not come up (direct-off)"
  log "=== srv.log (first start) ==="
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  local FP
  FP=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' /root/e2e/srv.log | head -1 | awk '{print \$2}'")
  [[ "$FP" =~ ^[0-9a-f]{64}$ ]] || fail "could not extract cert-sha256 fingerprint from srv.log"
  log "coordinator_fingerprint=$FP"

  write_client_cfg alice cliA.key tokA nodeA.token cacheA.json $'dns:\n  listen: 127.0.0.53:53\nrules:\n  - match:\n      destination-cidr: [198.18.77.0/24]\n    action: tunnel' "$FP" true "$A_PORT" true
  write_client_cfg bob cliB.key tokB nodeB.token cacheB.json "" "$FP" true "$B_PORT" true
  log "=== cfg-server.yaml (direct-peers true, no key material) ==="
  dcsh "grep -v private-key /root/e2e/cfg-server.yaml" | tee -a "$LOG"
  log "=== cfg-alice.yaml (no key material) ==="
  dcsh "grep -v private-key /root/e2e/cfg-alice.yaml" | tee -a "$LOG"
  log "=== cfg-bob.yaml (no key material) ==="
  dcsh "grep -v private-key /root/e2e/cfg-bob.yaml" | tee -a "$LOG"

  start_client root /root/e2e/cfg-alice.yaml /root/e2e/cliA.log /root/e2e/cliA.pid
  wait_for_log /root/e2e/cliA.log 'labctl: interface woobeat up' cliA \
    || fail "client A did not come up"
  log "=== cliA.log ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG"
  for _ in $(seq 1 80); do
    if dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then break; fi
    sleep 0.25
  done
  dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1' || fail "client A cannot reach server tunnel IP after bringup"

  start_client clientb /root/e2e/cfg-bob.yaml /root/e2e/cliB.log /root/e2e/cliB.pid
  wait_for_log /root/e2e/cliB.log 'labctl: interface woobeat up' cliB \
    || fail "client B did not come up"
  log "=== cliB.log ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG"
  local B_PING_SRV=0
  for _ in $(seq 1 80); do
    if dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then B_PING_SRV=1; break; fi
    sleep 0.25
  done
  [ "$B_PING_SRV" -eq 1 ] || fail "client B ping to 10.191.0.1 failed after bringup"

  local A_WG_PORT B_WG_PORT
  A_WG_PORT=$(dcsh 'wg show woobeat listen-port' | tr -d '[:space:]')
  B_WG_PORT=$(dcsh 'ip netns exec clientb wg show woobeat listen-port' | tr -d '[:space:]')
  log "wg_listen_port A=$A_WG_PORT B=$B_WG_PORT (want A=$A_PORT B=$B_PORT)"
  [ "$A_WG_PORT" = "$A_PORT" ] || fail "A wg listen-port=$A_WG_PORT want $A_PORT"
  [ "$B_WG_PORT" = "$B_PORT" ] || fail "B wg listen-port=$B_WG_PORT want $B_PORT"

  local DIRECT_UP=0 WAIT_START EP EPS_B AGE
  WAIT_START=$(date +%s)
  while [ $(( $(date +%s) - WAIT_START )) -lt 60 ]; do
    dc ping -c 1 -W 1 10.191.0.3 >/dev/null 2>&1 || true
    sleep 0.3
    log "=== wait_direct_up t=$(( $(date +%s) - WAIT_START ))s A wg show woobeat ==="
    dcsh 'wg show woobeat' | tee -a "$LOG"
    log "wait_direct_up_probe cacheA_bob_eps=[$(eps_of /root/e2e/cacheA.json bob)] cacheA_direct_peers=[$(direct_of /root/e2e/cacheA.json)]"
    if a_peer_has_direct; then
      EP=$(a_peer_endpoint)
      EPS_B=$(eps_of /root/e2e/cacheA.json bob)
      AGE=$(oldest_recent_hs)
      log "direct_probe endpoint=[$EP] b_cache_eps=[$EPS_B] hs_age=${AGE}s"
      if printf ',%s,' "$EPS_B" | grep -qF ",$EP," \
         && printf '%s' "$EP" | grep -qE '^[0-9.]+:51832$' \
         && [ "$EP" != "192.168.99.2:51820" ] \
         && [ "$AGE" != "none" ] && [ "$AGE" -le 60 ]; then
        DIRECT_UP=1
        break
      fi
    fi
    sleep 2
  done
  if [ "$DIRECT_UP" -ne 1 ]; then
    log "=== cliA.log (direct wait failure) ==="
    dc cat /root/e2e/cliA.log | tee -a "$LOG" || true
    log "=== cliB.log (direct wait failure) ==="
    dc cat /root/e2e/cliB.log | tee -a "$LOG" || true
    fail "A did not establish a fresh direct peer to B within 60s; wg show=[$(dcsh 'wg show woobeat')] eps_b=[$(eps_of /root/e2e/cacheA.json bob)] direct=[$(direct_of /root/e2e/cacheA.json)]"
  fi
  log "=== A wg show woobeat (direct up raw) ==="
  dcsh 'wg show woobeat' | tee -a "$LOG"
  log "=== B wg show woobeat (direct up raw) ==="
  dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG"
  log "=== A direct peer block (raw) ==="
  a_peer_block | tee -a "$LOG"
  EP=$(a_peer_endpoint)
  AGE=$(oldest_recent_hs)
  log "direct_peer endpoint=$EP allowed_ip=$(allowed_of /root/e2e/cacheA.json bob) hs_age=${AGE}s"
  printf '%s' "$EP" | grep -q '192.168.99.2' && fail "direct endpoint is the server address: $EP"
  [ "$EP" != "192.168.99.2:51820" ] || fail "direct endpoint is the server endpoint"
  log "direct_endpoint_not_server=ok endpoint=$EP not_in=192.168.99.2:51820"

  local C0 C1 DELTA
  C0=$(record_srv_counter before-direct-ping)
  log "=== ping 10.191.0.3 (A -> B, direct path baseline) ==="
  if PING_OUT=$(dc ping -c 3 -W 2 10.191.0.3 2>&1); then PING_RC=0; else PING_RC=$?; fi
  printf '%s\n' "$PING_OUT" | tee -a "$LOG"
  [ "$PING_RC" -eq 0 ] || fail "A ping B 10.191.0.3 failed on the direct path (rc=$PING_RC)"
  printf '%s\n' "$PING_OUT" | grep -q ' 0% packet loss' || fail "A ping B 10.191.0.3 did not report 0% packet loss"
  C1=$(record_srv_counter after-direct-ping)
  DELTA=$((C1 - C0))
  log "srv_drop_counter_direct_delta=$DELTA (before=$C0 after=$C1)"
  [ "$C1" -eq "$C0" ] || fail "srv drop counter increased across direct ping: $C0 -> $C1"
  local V_PRE HS_B_BEFORE
  V_PRE=$(snap_version_of /root/e2e/cacheA.json)
  HS_B_BEFORE=$(a_hs_ts)
  log "direct_baseline cacheA_version=$V_PRE cacheA_direct_peers=$(direct_of /root/e2e/cacheA.json) a_to_b_hs_ts=$HS_B_BEFORE"
  printf '%s' "$HS_B_BEFORE" | grep -Eq '^[0-9]+$' || fail "A->B handshake ts not numeric before flip: [$HS_B_BEFORE]"

  local CLIA_PID CLIB_PID
  CLIA_PID=$(dc cat /root/e2e/cliA.pid | tr -d '\r\n')
  CLIB_PID=$(dc cat /root/e2e/cliB.pid | tr -d '\r\n')
  log "client_pids_before_flip A=$CLIA_PID B=$CLIB_PID"

  # Flip: restart srv tunnel with coord direct-peers=false, same keys/iface/IP.
  stop_by_pidfile server /root/e2e/srv.pid srv-flip
  log "=== srv.log (first stop) ==="
  dc cat /root/e2e/srv.log | tee -a "$LOG"
  dcsh 'grep -q "labctl: interface woobeat-srv down" /root/e2e/srv.log' || fail "first server stop missing down line"
  write_b2_server_cfg /root/e2e/cfg-server.yaml false
  log "=== cfg-server.yaml (restart, direct-peers false, no key material) ==="
  dcsh "grep -v private-key /root/e2e/cfg-server.yaml" | tee -a "$LOG"
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/srv.pid; exec ip netns exec wgsrv /root/e2e/labctl srv -c /root/e2e/cfg-server.yaml > /root/e2e/srv-off.log 2>&1'
  wait_for_log /root/e2e/srv-off.log 'labctl: interface woobeat-srv up' srv-off \
    || fail "restarted server (direct-peers false) did not come up"
  local FLIP_MS
  FLIP_MS=$(dcsh 'date +%s%3N' | tr -d '\r\n')
  log "=== srv-off.log (direct-peers false) ==="
  dc cat /root/e2e/srv-off.log | tee -a "$LOG"
  wait_coord_ready_file /root/e2e/srv-off.log
  log "flip_done direct_peers=false restart_ts_ms=$FLIP_MS same_key=yes"

  # Clients were not restarted: same PIDs alive. Trigger re-handshake with the
  # restarted server in the background (server traffic only; no A<->B traffic)
  # so the desired-removal timer is not blocked by WireGuard session rekey delay.
  dcsh "kill -0 '$CLIA_PID'" >/dev/null 2>&1 || fail "client A pid $CLIA_PID died across flip"
  dcsh "kill -0 '$CLIB_PID'" >/dev/null 2>&1 || fail "client B pid $CLIB_PID died across flip"
  log "clients_alive_after_flip A=$CLIA_PID B=$CLIB_PID unchanged=yes"
  local A_SRV_HS_BEFORE B_SRV_HS_BEFORE
  A_SRV_HS_BEFORE=$(a_srv_hs_ts)
  B_SRV_HS_BEFORE=$(b_srv_hs_ts)
  log "server_handshake_before_flip a=$A_SRV_HS_BEFORE b=$B_SRV_HS_BEFORE"
  dcsh 'rm -f /root/e2e/rehsA.rc /root/e2e/rehsB.rc'
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/rehsA.pid; /root/e2e/pingloop.sh root 10.191.0.1 120; echo $? > /root/e2e/rehsA.rc'
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/rehsB.pid; /root/e2e/pingloop.sh clientb 10.191.0.1 120; echo $? > /root/e2e/rehsB.rc'

  # Wait for desired disappearance: no A<->B traffic, poll must delete direct peer <=20s.
  local REMOVED=0 REM_MS REM_ELAPSED_MS CACHE_DP CACHE_VER REM_HS_AGE_S NOW_MS
  while :; do
    NOW_MS=$(dcsh 'date +%s%3N' | tr -d '\r\n')
    if ! a_peer_has_direct; then
      REM_MS=$NOW_MS
      REMOVED=1
      break
    fi
    if [ $((NOW_MS - FLIP_MS)) -gt 20000 ]; then
      break
    fi
    sleep 0.3
  done
  if [ "$REMOVED" -ne 1 ]; then
    NOW_MS=$(dcsh 'date +%s%3N' | tr -d '\r\n')
    log "=== A wg show woobeat (direct peer NOT removed by deadline) ==="
    dcsh 'wg show woobeat' | tee -a "$LOG"
    log "=== cliA.log (direct-off failure) ==="
    dc cat /root/e2e/cliA.log | tee -a "$LOG" || true
    log "direct_peer_not_removed elapsed_ms=$((NOW_MS - FLIP_MS)) cacheA_direct_peers=$(direct_of /root/e2e/cacheA.json) cacheA_version=$(snap_version_of /root/e2e/cacheA.json)"
    fail "A direct peer to B still present after $(( (NOW_MS - FLIP_MS) / 1000 ))s (>20s) with coord direct-peers=false"
  fi
  REM_ELAPSED_MS=$((REM_MS - FLIP_MS))
  log "direct_peer_removed_at_ms=$REM_MS elapsed_ms=$REM_ELAPSED_MS elapsed_s=$(awk -v ms="$REM_ELAPSED_MS" 'BEGIN {printf "%.2f", ms/1000}')"
  log "=== A wg show woobeat (after desired removal) ==="
  dcsh 'wg show woobeat' | tee -a "$LOG"
  log "=== A direct peer block (after removal, raw) ==="
  a_peer_block | tee -a "$LOG"
  log "direct_peer_after_desired_removal=[$(a_peer_endpoint)] allowed_direct_32=$(a_peer_has_direct && echo present || echo absent)"
  CACHE_DP=$(direct_of /root/e2e/cacheA.json)
  CACHE_VER=$(snap_version_of /root/e2e/cacheA.json)
  log "snapshot_after_flip cacheA_direct_peers=$CACHE_DP cacheA_version_pre=$V_PRE cacheA_version_post=$CACHE_VER"
  [ "$CACHE_DP" = "False" ] || fail "cacheA direct_peers=$CACHE_DP after flip, want False (snapshot not applied)"
  REM_HS_AGE_S=$((REM_MS / 1000 - HS_B_BEFORE))
  log "desired_removal_not_stale elapsed_ms=$REM_ELAPSED_MS hs_age_s=$REM_HS_AGE_S (stale timeout 30s)"
  [ "$REM_ELAPSED_MS" -le 20000 ] || fail "direct peer removal took ${REM_ELAPSED_MS}ms (>20000ms)"
  [ "$REM_HS_AGE_S" -lt 30 ] || fail "A->B handshake age $REM_HS_AGE_S s at removal >= 30s stale timeout (not desired removal path)"
  log "=== cliA.log tail (after removal) ==="
  dcsh 'tail -n 8 /root/e2e/cliA.log' | tee -a "$LOG" || true

  # Verify the untouched clients re-handshook with the restarted server.
  for _ in $(seq 1 160); do
    if dcsh 'test -f /root/e2e/rehsA.rc && test -f /root/e2e/rehsB.rc'; then break; fi
    sleep 0.25
  done
  local A_REHS_RC B_REHS_RC A_SRV_HS_AFTER B_SRV_HS_AFTER A_REHS_OUT B_REHS_OUT
  A_REHS_RC=$(dc cat /root/e2e/rehsA.rc 2>/dev/null | tr -d '\r\n' || true)
  B_REHS_RC=$(dc cat /root/e2e/rehsB.rc 2>/dev/null | tr -d '\r\n' || true)
  A_SRV_HS_AFTER=$(a_srv_hs_ts)
  B_SRV_HS_AFTER=$(b_srv_hs_ts)
  A_REHS_OUT=$(dc ping -c 2 -W 2 10.191.0.1 2>&1 || true)
  B_REHS_OUT=$(dcsh 'ip netns exec clientb ping -c 2 -W 2 10.191.0.1 2>&1' || true)
  log "=== re-handshake ping A -> server ==="
  printf '%s\n' "$A_REHS_OUT" | tee -a "$LOG"
  log "=== re-handshake ping B -> server ==="
  printf '%s\n' "$B_REHS_OUT" | tee -a "$LOG"
  [ "$A_REHS_RC" = "0" ] || fail "client A did not re-handshake with restarted server (rc=[$A_REHS_RC])"
  [ "$B_REHS_RC" = "0" ] || fail "client B did not re-handshake with restarted server (rc=[$B_REHS_RC])"
  [[ "$A_SRV_HS_AFTER" =~ ^[0-9]+$ ]] && [ "$A_SRV_HS_AFTER" -gt "$A_SRV_HS_BEFORE" ] \
    || fail "A server handshake ts did not advance ($A_SRV_HS_BEFORE -> $A_SRV_HS_AFTER)"
  [[ "$B_SRV_HS_AFTER" =~ ^[0-9]+$ ]] && [ "$B_SRV_HS_AFTER" -gt "$B_SRV_HS_BEFORE" ] \
    || fail "B server handshake ts did not advance ($B_SRV_HS_BEFORE -> $B_SRV_HS_AFTER)"
  log "rehandshake_after_flip A=ok B=ok a_srv_hs=$A_SRV_HS_BEFORE->$A_SRV_HS_AFTER b_srv_hs=$B_SRV_HS_BEFORE->$B_SRV_HS_AFTER"

  local C2 C3
  C2=$(record_srv_counter before-direct-off-ping)
  if ping_a_b 2 "direct-off, desired peer removed"; then
    fail "A ping B 10.191.0.3 unexpectedly succeeded after direct-off"
  fi
  C3=$(record_srv_counter after-direct-off-ping)
  log "direct_off_counter_before=$C2 after=$C3 delta=$((C3 - C2))"
  [ "$C3" -gt "$C2" ] || fail "srv drop counter did not increase after direct-off: $C2 -> $C3"
  log "=== nft woobeat_srv drop rule (direct-off) ==="
  srv_drop_line | tee -a "$LOG"
  log "direct_off_done removed_elapsed_ms=$REM_ELAPSED_MS hs_age_s=$REM_HS_AGE_S cacheA_direct_peers=$CACHE_DP ping_a_b_failed=yes drop_delta=$((C3 - C2))"

  # Teardown.
  stop_by_pidfile clientB /root/e2e/cliB.pid cliB-final
  stop_by_pidfile clientA /root/e2e/cliA.pid cliA-final
  stop_by_pidfile server /root/e2e/srv.pid srv-final
  log "=== cliB.log (teardown) ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG"
  log "=== cliA.log (teardown) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG"
  log "=== srv-off.log (teardown) ==="
  dc cat /root/e2e/srv-off.log | tee -a "$LOG"
  dcsh 'grep -q "labctl: interface woobeat down" /root/e2e/cliB.log' || fail "clientB missing down line"
  dcsh 'grep -q "labctl: interface woobeat down" /root/e2e/cliA.log' || fail "clientA missing down line"
  dcsh 'grep -q "labctl: interface woobeat-srv down" /root/e2e/srv-off.log' || fail "server (restarted) missing down line"
  if dc ip link show woobeat >/dev/null 2>&1; then fail "woobeat link still exists in root netns"; fi
  if dcsh 'ip -n clientb link show woobeat' >/dev/null 2>&1; then fail "woobeat link still exists in clientb netns"; fi
  if dcsh 'ip -n wgsrv link show woobeat-srv' >/dev/null 2>&1; then fail "woobeat-srv link still exists in wgsrv netns"; fi
  if dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' >/dev/null 2>&1; then fail "nft table inet woobeat_srv still exists in wgsrv"; fi
  if dcsh 'nft list table inet woobeat' >/dev/null 2>&1; then fail "nft table inet woobeat still exists in root netns"; fi
  if dcsh 'test -e /tmp/woobeat-state.json || test -e /tmp/woobeat-server-state.json'; then
    fail "state file still exists after teardown"
  fi
  if dcsh 'pgrep -x labctl >/dev/null'; then fail "labctl process still running after teardown"; fi
  log "teardown_checks=links_absent nft_absent state_absent procs_absent"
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
    nodes-version) if [ "$rc" -eq 0 ]; then NODES_VERSION_STATUS=ok; else NODES_VERSION_STATUS=FAIL; fi ;;
    ipforward) if [ "$rc" -eq 0 ]; then IPFORWARD_STATUS=ok; else IPFORWARD_STATUS=FAIL; fi ;;
    localnet) if [ "$rc" -eq 0 ]; then LOCALNET_STATUS=ok; else LOCALNET_STATUS=FAIL; fi ;;
    direct-off) if [ "$rc" -eq 0 ]; then DIRECT_OFF_STATUS=ok; else DIRECT_OFF_STATUS=FAIL; fi ;;
  esac
  "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
}

PHASES=${PHASES:-"nodes-version ipforward localnet direct-off"}
for phase in $PHASES; do
  case "$phase" in
    nodes-version) run_phase nodes-version phase_nodes_version ;;
    ipforward) run_phase ipforward phase_ipforward ;;
    localnet) run_phase localnet phase_localnet ;;
    direct-off) run_phase direct-off phase_direct_off ;;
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

if [ "$NODES_VERSION_STATUS" = ok ] && [ "$IPFORWARD_STATUS" = ok ] && [ "$LOCALNET_STATUS" = ok ] && [ "$DIRECT_OFF_STATUS" = ok ] && [ "$TEARDOWN_STATUS" = clean ]; then
  log "server-m2w2-e2e: PASS nodes-version=ok ipforward=ok localnet=ok direct-off=ok teardown=clean"
  exit 0
fi
log "server-m2w2-e2e: FAIL nodes-version=$NODES_VERSION_STATUS ipforward=$IPFORWARD_STATUS localnet=$LOCALNET_STATUS direct-off=$DIRECT_OFF_STATUS teardown=$TEARDOWN_STATUS"
exit 1
