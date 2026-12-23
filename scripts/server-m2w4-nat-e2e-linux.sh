#!/usr/bin/env bash
# server-m2w4-nat-e2e-linux.sh - M2-W4 NAT rebind/fallback/switch-off acceptance in one
# disposable Linux container with four netns (plus a link-local hub-only veth in scenario b):
#   root netns : client A (alice, coordinator client, local split DNS)
#   wgsrv      : wooctl srv (coordinator + WireGuard egress node)
#   clientb    : client B (bob, coordinator client)
#   upstream   : HTTP echo target 198.18.77.10:8080 behind wgsrv's veth-srv egress
set -euo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=woobeat-server-m2w4-nat-e2e
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-m2w4-nat-e2e}
LOG=$WORK/server-m2w4-nat-e2e-linux.log
BIN=$WORK/wooctl-linux-arm64
A_PORT=51831
B_PORT=51832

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

cleanup() { "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# Clear any stale same-name container before starting the single instance.
"$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true

# 1. Build linux/arm64 wooctl from the mounted repo.
(cd "$REPO" && GOOS=linux GOARCH=arm64 go build -o "$BIN" ./cmd/wooctl) \
  || fail "go build wooctl failed"

# 2. Provision disposable container.
RUN_ARGS=(run -d --name "$CT" --cap-add NET_ADMIN --cap-add SYS_ADMIN
  --device /dev/net/tun
  --sysctl net.ipv4.ip_forward=1
  --sysctl net.ipv4.conf.all.route_localnet=1
  "$IMG" sleep 1800)
if [ "$RT_NAME" = "docker" ]; then
  RUN_ARGS=(run -d --name "$CT" --cap-add NET_ADMIN --cap-add SYS_ADMIN
    --cgroupns=private --device /dev/net/tun
    --sysctl net.ipv4.ip_forward=1
    --sysctl net.ipv4.conf.all.route_localnet=1
    "$IMG" sleep 1800)
fi
"$DOCKER_BIN" ${RUN_ARGS[@]} >/dev/null || blocked "container start failed"

dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping nftables dnsmasq curl python3 dnsutils >/dev/null 2>&1' \
  || blocked "apt install failed"

dcsh 'ip link add wgprobe type wireguard && ip link del wgprobe' >/dev/null 2>&1 \
  || blocked "kernel wireguard module unavailable"

log "container_kernel=$(dc uname -a)"
log "container_iproute=$(dcsh 'ip -V | head -1')"
log "container_wg=$(dcsh 'wg --version 2>&1 | head -1')"
log "container_dig=$(dcsh 'dig -v 2>&1 | head -1')"
log "container_python=$(dcsh 'python3 --version 2>&1')"

dcsh 'mkdir -p /root/e2e'
"$DOCKER_BIN" cp "$BIN" "$CT:/root/e2e/wooctl" >/dev/null
dcsh 'chmod +x /root/e2e/wooctl'
dcsh 'umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tokA; echo >> /root/e2e/tokA
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tokB; echo >> /root/e2e/tokB
cat /root/e2e/tokA /root/e2e/tokB > /root/e2e/bootstrap.tokens
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/bootstrap.tokens'
dcsh 'rm -f /root/e2e/coord-state.json /root/e2e/coord-state.json.tls.crt /root/e2e/coord-state.json.tls.key /root/e2e/nodeA.token /root/e2e/nodeB.token /root/e2e/cacheA.json /root/e2e/cacheB.json /root/e2e/cacheB-off.json /root/e2e/cacheA-us.json /root/e2e/cacheB-us.json /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
APUB=$(dc cat /root/e2e/cliA.pub)
BPUB=$(dc cat /root/e2e/cliB.pub)
SRV_PUB=$(dc cat /root/e2e/srv.pub)
log "a_pub=$APUB b_pub=$BPUB srv_pub=$SRV_PUB"

# 3. Topology.
#    root(A) -- veth0/veth-srv -- wgsrv(server)
#    root(A) -- veth-up/veth-echo -- upstream(echo)
#    root -- veth-cbr/veth-cb -- clientb(B)
dcsh 'set -e
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip netns add wgsrv
ip netns add clientb
ip netns add upstream
ip -n wgsrv link set lo up
ip -n clientb link set lo up
ip -n upstream link set lo up

ip link add veth-srv type veth peer name veth0
ip link set veth-srv netns wgsrv
ip addr add 192.168.99.1/24 dev veth0
ip link set veth0 up
sysctl -w net.ipv4.conf.veth0.rp_filter=0 >/dev/null 2>&1 || true

ip link add veth-up type veth peer name veth-echo
ip link set veth-echo netns upstream
ip addr add 192.168.100.1/24 dev veth-up
ip link set veth-up up
sysctl -w net.ipv4.conf.veth-up.rp_filter=0 >/dev/null 2>&1 || true

ip link add veth-cb type veth peer name veth-cbr
ip link set veth-cb netns clientb
ip addr add 192.168.98.1/24 dev veth-cbr
ip link set veth-cbr up
sysctl -w net.ipv4.conf.veth-cbr.rp_filter=0 >/dev/null 2>&1 || true
ip -n clientb addr add 192.168.98.2/24 dev veth-cb
ip -n clientb link set veth-cb up

# Dedicated hub-only uplink between wgsrv and clientb; root blackholes the B
# hub address so A can never use it for direct traffic. The B coordinator/WG hub
# path stays on 192.168.96.2 while its LAN direct candidates change.
# (comments are inside the quoted dcsh body: avoid apostrophes)
ip link add veth-hb type veth peer name veth-bh
ip link set veth-hb netns wgsrv
ip link set veth-bh netns clientb
ip -n wgsrv addr add 192.168.96.3/24 dev veth-hb
ip -n wgsrv link set veth-hb up
ip -n clientb addr add 192.168.96.2/24 dev veth-bh
ip -n clientb link set veth-bh up
ip -n clientb route replace default via 192.168.96.3 dev veth-bh
ip route add blackhole 192.168.96.2/32
ip netns exec wgsrv sysctl -w net.ipv4.conf.veth-hb.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec clientb sysctl -w net.ipv4.conf.veth-bh.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec clientb sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec clientb sysctl -w net.ipv4.conf.veth-cb.rp_filter=0 >/dev/null 2>&1 || true

ip -n wgsrv addr add 192.168.99.2/24 dev veth-srv
ip -n wgsrv link set veth-srv up
ip -n wgsrv route replace default via 192.168.99.1 dev veth-srv
ip netns exec wgsrv sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec wgsrv sysctl -w net.ipv4.conf.veth-srv.rp_filter=0 >/dev/null 2>&1 || true

ip -n upstream addr add 192.168.100.2/24 dev veth-echo
ip -n upstream link set veth-echo up
ip -n upstream addr add 198.18.77.10/32 dev lo
ip -n upstream route replace default via 192.168.100.1 dev veth-echo
ip netns exec upstream sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec upstream sysctl -w net.ipv4.conf.veth-echo.rp_filter=0 >/dev/null 2>&1 || true

ip route add 198.18.77.10/32 via 192.168.100.2 dev veth-up table 100
ip rule add pref 100 iif veth0 lookup 100
'

ROOT_IPFWD=$(dc cat /proc/sys/net/ipv4/ip_forward)
SRV_IPFWD_BEFORE=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv4/ip_forward')
log "ip_forward_before root=$ROOT_IPFWD wgsrv=$SRV_IPFWD_BEFORE"
log "clientb_reach_coord_host=$(dcsh 'ip netns exec clientb ping -c 1 -W 2 192.168.99.2 >/dev/null 2>&1 && echo ok || echo no')"

# 4. Echo HTTP server in upstream netns.
dcsh "cat > /root/e2e/echo_http.py <<'PYEOF'
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        ip = self.client_address[0]
        path = 'tunnel' if ip.startswith('10.191.') else 'egress-nat'
        body = json.dumps({'path': path, 'remote': ip, 'host': self.headers.get('Host', '')}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

HTTPServer(('0.0.0.0', 8080), H).serve_forever()
PYEOF"
"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/echo.pid; exec ip netns exec upstream python3 /root/e2e/echo_http.py > /root/e2e/echo.log 2>&1'
for _ in $(seq 1 40); do
  if dcsh 'ip netns exec upstream curl -fsS --max-time 1 http://127.0.0.1:8080/ >/dev/null 2>&1'; then
    break
  fi
  sleep 0.25
done
dcsh 'ip netns exec upstream curl -fsS --max-time 1 http://127.0.0.1:8080/ >/dev/null 2>&1' \
  || fail "echo server did not start"
log "echo_sanity=$(dcsh 'ip netns exec upstream curl -fsS --max-time 2 http://127.0.0.1:8080/')"

# 5. Upstream DNS stub inside wgsrv: 192.168.99.2:53 answers forward.example only.
"$DOCKER_BIN" exec "$CT" ip netns exec wgsrv dnsmasq --port=53 \
  --listen-address=192.168.99.2 --bind-interfaces --no-resolv --no-hosts \
  --address=/forward.example/198.18.77.10 \
  --pid-file=/root/e2e/dns-stub.pid --user=root \
  --log-queries --log-facility=/root/e2e/dns-stub.log
sleep 0.4
dcsh 'ip netns exec wgsrv ss -ulnp | grep :53' | tee -a "$LOG"

# 6. Configs. Server: coordinator on the intranet veth address only, no static peers.
dcsh "cat > /root/e2e/cfg-server.yaml <<EOF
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
    direct-peers: true
EOF
chmod 600 /root/e2e/cfg-server.yaml"

# Client config: coordinator only, no static addresses or peers.
# Args: name key tok node cache extra fp adv listen_port direct_peers [carrier]
write_client_cfg() {
  local name=$1 key=$2 tok=$3 node=$4 cache=$5 extra=$6 fp=$7 adv=$8 port=$9 dp=${10} carrier=${11:-kernel}
  dcsh "cat > /root/e2e/cfg-$name.yaml <<EOF
interface:
  private-key: !command \"cat /root/e2e/$key\"
  carrier: $carrier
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

# --- B2 helpers ---
dcsh "cat > /root/e2e/epcheck.py <<'PYEOF'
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
    print(d.get('direct_peers'))
    sys.exit(0)
name=sys.argv[3]
node=find(path,name)
if mode=='eps':
    print(','.join(node.get('endpoints') or []) if node else '')
elif mode=='allowed':
    print(node.get('allowed_ip','') if node else '')
else:
    sys.exit(2)
PYEOF"

dcsh "cat > /root/e2e/wgpeer.py <<'PYEOF'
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
PYEOF"

eps_of() { dcsh "python3 /root/e2e/epcheck.py eps $1 $2" 2>/dev/null || true; }
allowed_of() { dcsh "python3 /root/e2e/epcheck.py allowed $1 $2" 2>/dev/null || true; }
direct_of() { dcsh "python3 /root/e2e/epcheck.py direct $1" 2>/dev/null || true; }
a_peer_block() { dcsh "wg show woobeat | python3 /root/e2e/wgpeer.py '$BPUB'" 2>/dev/null || true; }
b_peer_block() { dcsh "ip netns exec clientb wg show woobeat | python3 /root/e2e/wgpeer.py '$APUB'" 2>/dev/null || true; }
a_hs_ts() { dcsh "wg show woobeat latest-handshakes | awk -v k='$BPUB' '\$1==k {print \$2}'" 2>/dev/null | tr -d '[:space:]' || true; }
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
b_peer_endpoint() {
  local block
  block=$(b_peer_block)
  printf '%s\n' "$block" | sed -n 's/^[[:space:]]*endpoint:[[:space:]]*//p' | head -1 | tr -d '\r'
}
b_peer_has_direct() {
  local block
  block=$(b_peer_block)
  [ -n "$block" ] && printf '%s\n' "$block" | grep -q '10\.191\.0\.2/32'
}
a_hub_block() { dcsh "wg show woobeat | python3 /root/e2e/wgpeer.py '$SRV_PUB'" 2>/dev/null || true; }
b_hub_block() { dcsh "ip netns exec clientb wg show woobeat | python3 /root/e2e/wgpeer.py '$SRV_PUB'" 2>/dev/null || true; }
a_has_hub() { [ -n "$(a_hub_block)" ]; }
b_has_hub() { [ -n "$(b_hub_block)" ]; }
ping_b_srv() {
  dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1' || true
}
start_server() {
  local logfile=$1
  "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > /root/e2e/srv.pid; exec ip netns exec wgsrv /root/e2e/wooctl srv -c /root/e2e/cfg-server.yaml > $logfile 2>&1"
  wait_for_log "$logfile" 'wooctl: interface woobeat-srv up' srv \
    || fail "server did not come up ($logfile)"
  log "=== $logfile ==="
  dc cat "$logfile" | tee -a "$LOG"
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
ping_a_srv() {
  local out
  out=$(dc ping -c 2 -W 2 10.191.0.1 2>&1 || true)
  log "=== ping 10.191.0.1 (A -> server) ==="
  printf '%s\n' "$out" | tee -a "$LOG" >/dev/null
  printf '%s\n' "$out" | grep -q ' 0% packet loss'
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

# Assertion 1 (direct): start srv, then A, then B; both advertise and opt in to direct peers.
"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/srv.pid; exec ip netns exec wgsrv /root/e2e/wooctl srv -c /root/e2e/cfg-server.yaml > /root/e2e/srv.log 2>&1'
wait_for_log /root/e2e/srv.log 'wooctl: interface woobeat-srv up' srv \
  || fail "server did not come up"
log "=== srv.log (first start) ==="
dc cat /root/e2e/srv.log | tee -a "$LOG"

FP=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' /root/e2e/srv.log | head -1 | awk '{print \$2}'")
[[ "$FP" =~ ^[0-9a-f]{64}$ ]] || fail "could not extract cert-sha256 fingerprint from srv.log"
log "coordinator_fingerprint=$FP"

write_client_cfg alice cliA.key tokA nodeA.token cacheA.json $'dns:\n  listen: 127.0.0.53:53\nrules:\n  - match:\n      destination-cidr: [198.18.77.0/24]\n    action: tunnel' "$FP" true "$A_PORT" true
write_client_cfg bob cliB.key tokB nodeB.token cacheB.json "" "$FP" true "$B_PORT" true
log "=== cfg-alice.yaml (no key material) ==="
dcsh "grep -v private-key /root/e2e/cfg-alice.yaml" | tee -a "$LOG"
log "=== cfg-bob.yaml (no key material) ==="
dcsh "grep -v private-key /root/e2e/cfg-bob.yaml" | tee -a "$LOG"
log "=== cfg-server.yaml (no key material) ==="
dcsh "grep -v private-key /root/e2e/cfg-server.yaml" | tee -a "$LOG"

"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliA.pid; exec /root/e2e/wooctl up -c /root/e2e/cfg-alice.yaml > /root/e2e/cliA.log 2>&1'
wait_for_log /root/e2e/cliA.log 'wooctl: interface woobeat up' cliA \
  || fail "client A did not come up"
log "=== cliA.log ==="
dc cat /root/e2e/cliA.log | tee -a "$LOG"
for _ in $(seq 1 80); do
  if dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then break; fi
  sleep 0.25
done
dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1' || fail "client A cannot reach server tunnel IP after bringup"

"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliB.pid; exec ip netns exec clientb /root/e2e/wooctl up -c /root/e2e/cfg-bob.yaml > /root/e2e/cliB.log 2>&1'
wait_for_log /root/e2e/cliB.log 'wooctl: interface woobeat up' cliB \
  || fail "client B did not come up"
log "=== cliB.log ==="
dc cat /root/e2e/cliB.log | tee -a "$LOG"
B_PING_SRV=0
for _ in $(seq 1 80); do
  if dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then B_PING_SRV=1; break; fi
  sleep 0.25
done
[ "$B_PING_SRV" -eq 1 ] || fail "client B ping to 10.191.0.1 failed after bringup"

A_WG_PORT=$(dcsh 'wg show woobeat listen-port' | tr -d '[:space:]')
B_WG_PORT=$(dcsh 'ip netns exec clientb wg show woobeat listen-port' | tr -d '[:space:]')
log "wg_listen_port A=$A_WG_PORT B=$B_WG_PORT (want A=$A_PORT B=$B_PORT)"
[ "$A_WG_PORT" = "$A_PORT" ] || fail "A wg listen-port=$A_WG_PORT want $A_PORT"
[ "$B_WG_PORT" = "$B_PORT" ] || fail "B wg listen-port=$B_WG_PORT want $B_PORT"

# Wait up to 60s for A to learn B's endpoints via poll and establish the direct peer.
DIRECT_UP=0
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
[ "$EP" = "192.168.98.2:$B_PORT" ] || fail "initial direct endpoint=$EP want 192.168.98.2:$B_PORT"
a_has_hub || fail "A hub peer missing before rebind"
b_has_hub || fail "B hub peer missing before rebind"

C0=$(record_srv_counter before-direct-ping)
log "=== ping 10.191.0.3 (A -> B, direct path) ==="
if PING_OUT=$(dc ping -c 3 -W 2 10.191.0.3 2>&1); then PING_RC=0; else PING_RC=$?; fi
printf '%s\n' "$PING_OUT" | tee -a "$LOG"
[ "$PING_RC" -eq 0 ] || fail "A ping B 10.191.0.3 failed on the direct path (rc=$PING_RC)"
printf '%s\n' "$PING_OUT" | grep -q ' 0% packet loss' || fail "A ping B 10.191.0.3 did not report 0% packet loss"
C1=$(record_srv_counter after-direct-ping)
DELTA=$((C1 - C0))
log "srv_drop_counter_direct_delta=$DELTA (before=$C0 after=$C1)"
[ "$C1" -eq "$C0" ] || fail "srv drop counter increased across direct ping: $C0 -> $C1"
ping_a_srv || fail "A ping server tunnel IP failed while direct peer is up"
BOB_DIG=$(dcsh 'dig +time=3 +tries=1 +short @10.191.0.1 bob.woobeat A' || true)
LOCAL_BOB_DIG=$(dcsh 'dig +time=3 +tries=1 +short @127.0.0.53 bob.woobeat A' || true)
log "dig bob.woobeat direct=$BOB_DIG local=$LOCAL_BOB_DIG"
[ "$BOB_DIG" = "10.191.0.3" ] || fail "bob.woobeat direct dig = $BOB_DIG, want 10.191.0.3"
[ "$LOCAL_BOB_DIG" = "10.191.0.3" ] || fail "bob.woobeat local dig = $LOCAL_BOB_DIG, want 10.191.0.3"
log "assert_direct=ok"

# --- Scenario a: rebind self-heal (kernel client pair) ---
# Baseline direct peer is up (assert_direct above). Add a same-subnet /24 alias
# on B's outer veth BEFORE deleting the old address, then delete the old one.
dcsh 'ip -n clientb addr add 192.168.98.3/24 dev veth-cb'
dcsh 'ip -n clientb addr show dev veth-cb' | tee -a "$LOG"
dcsh 'ip -n clientb addr del 192.168.98.2/24 dev veth-cb'
dcsh 'ip -n clientb addr show dev veth-cb' | tee -a "$LOG"
if dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98.2/24"'; then
  fail "B old address 192.168.98.2/24 still present after delete"
fi
if dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98.3/24"'; then :; else
  log "addr_del_flushed_same_subnet_alias=yes; re-adding 192.168.98.3/24"
  dcsh 'ip -n clientb addr add 192.168.98.3/24 dev veth-cb'
fi
dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98.3/24"' \
  || fail "B alias 192.168.98.3/24 missing after deleting old 192.168.98.2/24"
log "rebind_break applied: B outer addrs=[$(dcsh 'ip -n clientb -brief addr show dev veth-cb')]"

REBIND_OK=0
REBIND_START=$(date +%s)
while [ $(( $(date +%s) - REBIND_START )) -lt 150 ]; do
  ping_b_srv
  dc ping -c 1 -W 1 10.191.0.3 >/dev/null 2>&1 || true
  EP=$(a_peer_endpoint)
  AGE=$(oldest_recent_hs)
  log "=== wait_rebind t=$(( $(date +%s) - REBIND_START ))s endpoint=[$EP] hs_age=${AGE}s cache_bob_eps=[$(eps_of /root/e2e/cacheA.json bob)] ==="
  if [ "$EP" = "192.168.98.3:$B_PORT" ] && [[ "$AGE" =~ ^[0-9]+$ ]] && [ "$AGE" -le 30 ]; then
    if ping_a_b 2 "rebind recovered probe"; then
      REBIND_OK=1
      break
    fi
  fi
  sleep 5
done
REBIND_ELAPSED=$(( $(date +%s) - REBIND_START ))
if [ "$REBIND_OK" -ne 1 ]; then
  log "=== cliA.log (rebind failure) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG" || true
  log "=== cliB.log (rebind failure) ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG" || true
  log "=== A wg show woobeat (rebind failure) ==="
  dcsh 'wg show woobeat' | tee -a "$LOG" || true
  log "=== B wg show woobeat (rebind failure) ==="
  dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG" || true
  log "=== srv drop rule (rebind failure) ==="
  srv_drop_line | tee -a "$LOG" || true
  fail "rebind self-heal did not recover within 150s (elapsed=${REBIND_ELAPSED}s)"
fi
EP=$(a_peer_endpoint)
AGE=$(oldest_recent_hs)
[ "$EP" = "192.168.98.3:$B_PORT" ] || fail "recovered direct endpoint=$EP want 192.168.98.3:$B_PORT"
[[ "$AGE" =~ ^[0-9]+$ ]] && [ "$AGE" -le 30 ] || fail "recovered direct handshake not fresh: age=${AGE}s"
log "rebind_converged elapsed=${REBIND_ELAPSED}s endpoint=$EP hs_age=${AGE}s"
log "=== A wg show woobeat (after rebind) ==="
dcsh 'wg show woobeat' | tee -a "$LOG"
log "=== B wg show woobeat (after rebind) ==="
dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG"
C_REBIND_0=$(record_srv_counter before-rebind-direct-ping)
if PING_OUT=$(dc ping -c 3 -W 2 10.191.0.3 2>&1); then PING_RC=0; else PING_RC=$?; fi
printf '%s\n' "$PING_OUT" | tee -a "$LOG"
[ "$PING_RC" -eq 0 ] || fail "A ping B failed after rebind recovery"
printf '%s\n' "$PING_OUT" | grep -q ' 0% packet loss' || fail "A ping B after rebind not 0% loss"
C_REBIND_1=$(record_srv_counter after-rebind-direct-ping)
log "rebind_counter_before=$C_REBIND_0 after=$C_REBIND_1 delta=$((C_REBIND_1 - C_REBIND_0))"
[ "$C_REBIND_1" -eq "$C_REBIND_0" ] || fail "srv drop counter increased across recovered direct ping: $C_REBIND_0 -> $C_REBIND_1"
a_has_hub || fail "A hub peer missing after rebind"
b_has_hub || fail "B hub peer missing after rebind"
log "assert_rebind=ok elapsed=${REBIND_ELAPSED}s"

# --- Scenario b: fallback isolation ---
# B's hub uplink (192.168.96.2) stays alive and is root-blackholed from A. Delete
# B's last LAN direct candidate address (the alias) so only the hub path remains.
log "hub_only_uplink=192.168.96.2/24 root_blackhole=[$(dc ip route show 192.168.96.2/32)]"
log "pre_fallback_direct_endpoint=[$(a_peer_endpoint)] cache_bob_eps=[$(eps_of /root/e2e/cacheA.json bob)]"

dcsh 'ip -n clientb addr del 192.168.98.3/24 dev veth-cb'
dcsh 'ip -n clientb addr show dev veth-cb' | tee -a "$LOG"
if dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98."'; then
  fail "clientb veth-cb still has a direct candidate address after deletion"
fi

FALLBACK_GONE=0
ROTATED_TO_HUB=0
FALLBACK_START=$(date +%s)
while [ $(( $(date +%s) - FALLBACK_START )) -lt 150 ]; do
  ping_b_srv
  dc ping -c 1 -W 1 10.191.0.3 >/dev/null 2>&1 || true
  EP=$(a_peer_endpoint)
  EPS_B=$(eps_of /root/e2e/cacheA.json bob)
  log "=== wait_fallback t=$(( $(date +%s) - FALLBACK_START ))s A_endpoint=[$EP] cache_bob_eps=[$EPS_B] ==="
  [ "$EP" = "192.168.96.2:$B_PORT" ] && ROTATED_TO_HUB=1
  if ! a_peer_has_direct && ! printf ',%s,' "$EPS_B" | grep -q '192\.168\.98\.'; then
    FALLBACK_GONE=1
    break
  fi
  sleep 5
done
if [ "$FALLBACK_GONE" -ne 1 ]; then
  log "=== A wg show woobeat (fallback failure) ==="
  dcsh 'wg show woobeat' | tee -a "$LOG" || true
  log "=== B wg show woobeat (fallback failure) ==="
  dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG" || true
  log "=== srv drop rule (fallback failure) ==="
  srv_drop_line | tee -a "$LOG" || true
  log "=== cliA.log (fallback failure) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG" || true
  log "=== cliB.log (fallback failure) ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG" || true
  fail "fallback did not converge within 150s (A direct still present or deleted LAN candidate still in snapshot): A=[$(a_peer_block)] eps=[$(eps_of /root/e2e/cacheA.json bob)]"
fi
log "fallback_direct_peer_removed elapsed=$(( $(date +%s) - FALLBACK_START ))s rotated_to_hub=$ROTATED_TO_HUB"
EPS_B=$(eps_of /root/e2e/cacheA.json bob)
if printf ',%s,' "$EPS_B" | grep -q '192\.168\.98\.'; then
  fail "cacheA bob endpoints still carry deleted 192.168.98.* candidate: $EPS_B"
fi
log "fallback_candidates_after_removal=[$EPS_B]"
log "=== A wg show woobeat (after fallback removal) ==="
dcsh 'wg show woobeat' | tee -a "$LOG"
log "=== B wg show woobeat (after fallback removal) ==="
dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG"
a_has_hub || fail "A hub peer missing after fallback"
b_has_hub || fail "B hub peer missing after fallback"
[ -z "$(a_peer_block)" ] || fail "A still has a non-hub peer to B: [$(a_peer_block)]"
C_FB0=$(record_srv_counter before-fallback-ping)
if ping_a_b 2 "fallback, direct peer removed"; then fail "A ping B 10.191.0.3 unexpectedly succeeded after direct peer removal"; fi
C_FB1=$(record_srv_counter after-fallback-ping)
log "fallback_counter_before=$C_FB0 after=$C_FB1 delta=$((C_FB1 - C_FB0))"
[ "$C_FB1" -gt "$C_FB0" ] || fail "srv drop counter did not increase on fallback ping: $C_FB0 -> $C_FB1"
log "=== nft woobeat_srv drop rule (fallback) ==="
srv_drop_line | tee -a "$LOG"
log "assert_fallback=ok"

# --- Scenario c: switch-off ---
# Restore B's LAN candidate. Both clients had rotated/cooldown entries from the
# fallback isolation, so restart them fresh on the restored LAN address to
# deterministically rebuild the direct peer, then restart srv with
# direct-peers: false; both clients' desired disappears and must drop direct.
dcsh 'ip -n clientb addr add 192.168.98.3/24 dev veth-cb'
stop_by_pidfile clientB /root/e2e/cliB.pid cliB-kernel-rebuild
stop_by_pidfile clientA /root/e2e/cliA.pid cliA-kernel-rebuild
dcsh 'rm -f /root/e2e/cacheA.json /root/e2e/cacheB.json /tmp/woobeat-state.json'
"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliA.pid; exec /root/e2e/wooctl up -c /root/e2e/cfg-alice.yaml > /root/e2e/cliA.log 2>&1'
wait_for_log /root/e2e/cliA.log 'wooctl: interface woobeat up' cliA-rebuild \
  || fail "client A did not come up for direct rebuild"
"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliB.pid; exec ip netns exec clientb /root/e2e/wooctl up -c /root/e2e/cfg-bob.yaml > /root/e2e/cliB.log 2>&1'
wait_for_log /root/e2e/cliB.log 'wooctl: interface woobeat up' cliB-rebuild \
  || fail "client B did not come up for direct rebuild"
A_REBUILD_PING=0
for _ in $(seq 1 80); do
  if dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then A_REBUILD_PING=1; break; fi
  sleep 0.25
done
[ "$A_REBUILD_PING" -eq 1 ] || fail "client A cannot reach server tunnel IP after direct rebuild start"
B_REBUILD_PING=0
for _ in $(seq 1 80); do
  if dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then B_REBUILD_PING=1; break; fi
  sleep 0.25
done
[ "$B_REBUILD_PING" -eq 1 ] || fail "client B cannot reach server tunnel IP after direct rebuild start"
REBUILD_OK=0
REBUILD_START=$(date +%s)
while [ $(( $(date +%s) - REBUILD_START )) -lt 150 ]; do
  ping_b_srv
  dc ping -c 1 -W 1 10.191.0.3 >/dev/null 2>&1 || true
  EP=$(a_peer_endpoint)
  AGE=$(oldest_recent_hs)
  log "=== wait_rebuild_direct t=$(( $(date +%s) - REBUILD_START ))s endpoint=[$EP] hs_age=${AGE}s cache_bob_eps=[$(eps_of /root/e2e/cacheA.json bob)] ==="
  if a_peer_has_direct && [ "$EP" = "192.168.98.3:$B_PORT" ] && [[ "$AGE" =~ ^[0-9]+$ ]] && [ "$AGE" -le 30 ]; then
    if ping_a_b 2 "direct rebuild probe"; then
      REBUILD_OK=1
      break
    fi
  fi
  sleep 5
done
REBUILD_ELAPSED=$(( $(date +%s) - REBUILD_START ))
[ "$REBUILD_OK" -eq 1 ] || fail "direct peer did not rebuild within 150s after restoring B LAN address (endpoint=[$(a_peer_endpoint)])"
log "direct_rebuild=ok elapsed=${REBUILD_ELAPSED}s endpoint=$(a_peer_endpoint) hs_age=$(oldest_recent_hs)s"

stop_by_pidfile server /root/e2e/srv.pid srv-restart-off
dcsh "sed -i 's/^    direct-peers: .*/    direct-peers: false/' /root/e2e/cfg-server.yaml"
dcsh 'grep -n "direct-peers" /root/e2e/cfg-server.yaml' | tee -a "$LOG"
start_server /root/e2e/srv-off.log
FP2=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' /root/e2e/srv-off.log | head -1 | awk '{print \$2}'")
[ "$FP2" = "$FP" ] || fail "server cert fingerprint changed across restart: $FP -> $FP2"
log "server_restart_direct_peers_false_fp_same=$FP2"

OFF_GONE=0
OFF_START=$(date +%s)
while [ $(( $(date +%s) - OFF_START )) -lt 90 ]; do
  dc ping -c 1 -W 1 10.191.0.3 >/dev/null 2>&1 || true
  ping_b_srv
  log "=== wait_switchoff t=$(( $(date +%s) - OFF_START ))s A_direct=[$(a_peer_endpoint)] B_direct=[$(b_peer_endpoint)] cacheA_direct=[$(direct_of /root/e2e/cacheA.json)] ==="
  if ! a_peer_has_direct && ! b_peer_has_direct; then
    OFF_GONE=1
    break
  fi
  sleep 5
done
[ "$OFF_GONE" -eq 1 ] || fail "direct peers still present 90s after srv restart with direct-peers false: A=[$(a_peer_block)] B=[$(b_peer_block)]"
log "switchoff_elapsed=$(( $(date +%s) - OFF_START ))s"
log "=== A wg show woobeat (after switch-off) ==="
dcsh 'wg show woobeat' | tee -a "$LOG"
log "=== B wg show woobeat (after switch-off) ==="
dcsh 'ip netns exec clientb wg show woobeat' | tee -a "$LOG"
a_has_hub || fail "A hub peer missing after switch-off"
b_has_hub || fail "B hub peer missing after switch-off"
[ -z "$(a_peer_block)" ] || fail "A non-hub direct peer residual after switch-off: [$(a_peer_block)]"
[ -z "$(b_peer_block)" ] || fail "B non-hub direct peer residual after switch-off: [$(b_peer_block)]"
# Server restart: existing kernel WireGuard sessions need a rekey (~120s
# REKEY_AFTER_TIME) before hub traffic decrypts again; wait for both hub pings.
HUB_REUP=0
HUB_START=$(date +%s)
while [ $(( $(date +%s) - HUB_START )) -lt 180 ]; do
  ping_b_srv
  dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1' || true
  A_SRV_OK=0; B_SRV_OK=0
  dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1' && A_SRV_OK=1
  dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1' && B_SRV_OK=1
  log "=== wait_hub_rekey t=$(( $(date +%s) - HUB_START ))s A_hub=$( [ $A_SRV_OK -eq 1 ] && echo ok || echo no ) B_hub=$( [ $B_SRV_OK -eq 1 ] && echo ok || echo no ) ==="
  if [ "$A_SRV_OK" -eq 1 ] && [ "$B_SRV_OK" -eq 1 ]; then
    HUB_REUP=1
    break
  fi
  sleep 5
done
[ "$HUB_REUP" -eq 1 ] || fail "hub sessions did not re-establish within 180s after srv restart with direct-peers false"
log "hub_rekey_after_srv_restart=ok elapsed=$(( $(date +%s) - HUB_START ))s"
[ -z "$(a_peer_block)" ] || fail "A direct peer reappeared after hub rekey: [$(a_peer_block)]"
[ -z "$(b_peer_block)" ] || fail "B direct peer reappeared after hub rekey: [$(b_peer_block)]"
C_OFF0=$(record_srv_counter before-switchoff-ping)
if ping_a_b 2 "switch-off, direct peer removed"; then fail "A ping B 10.191.0.3 unexpectedly succeeded after switch-off"; fi
C_OFF1=$(record_srv_counter after-switchoff-ping)
log "switchoff_counter_before=$C_OFF0 after=$C_OFF1 delta=$((C_OFF1 - C_OFF0))"
[ "$C_OFF1" -gt "$C_OFF0" ] || fail "srv drop counter did not increase after switch-off: $C_OFF0 -> $C_OFF1"
ping_a_srv || fail "A ping server tunnel IP failed after switch-off"
B_PING_SRV3=0
for _ in $(seq 1 40); do
  if dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then B_PING_SRV3=1; break; fi
  sleep 0.5
done
[ "$B_PING_SRV3" -eq 1 ] || fail "B ping server tunnel IP failed after switch-off"
log "=== nft woobeat_srv drop rule (switch-off) ==="
srv_drop_line | tee -a "$LOG"
log "assert_switch_off=ok"

# --- Scenario d: userspace carrier pair establish + rebind self-heal ---
stop_by_pidfile clientB /root/e2e/cliB.pid cliB-kernel-final
stop_by_pidfile clientA /root/e2e/cliA.pid cliA-kernel-final
stop_by_pidfile server /root/e2e/srv.pid srv-restart-on
dcsh "sed -i 's/^    direct-peers: .*/    direct-peers: true/' /root/e2e/cfg-server.yaml"
dcsh 'grep -n "direct-peers" /root/e2e/cfg-server.yaml' | tee -a "$LOG"
dcsh 'rm -f /root/e2e/cacheA-us.json /root/e2e/cacheB-us.json /tmp/woobeat-state.json'
start_server /root/e2e/srv-us.log
FP3=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' /root/e2e/srv-us.log | head -1 | awk '{print \$2}'")
[ "$FP3" = "$FP" ] || fail "server cert fingerprint changed across restart (userspace): $FP -> $FP3"

write_client_cfg alice cliA.key tokA nodeA.token cacheA-us.json $'dns:\n  listen: 127.0.0.53:53\nrules:\n  - match:\n      destination-cidr: [198.18.77.0/24]\n    action: tunnel' "$FP" true "$A_PORT" true userspace
write_client_cfg bob cliB.key tokB nodeB.token cacheB-us.json "" "$FP" true "$B_PORT" true userspace
log "=== cfg-alice.yaml (userspace, no key material) ==="
dcsh "grep -v private-key /root/e2e/cfg-alice.yaml" | tee -a "$LOG"
log "=== cfg-bob.yaml (userspace, no key material) ==="
dcsh "grep -v private-key /root/e2e/cfg-bob.yaml" | tee -a "$LOG"

"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliA.pid; exec /root/e2e/wooctl up -c /root/e2e/cfg-alice.yaml > /root/e2e/cliA-us.log 2>&1'
wait_for_log /root/e2e/cliA-us.log 'wooctl: interface woobeat up' cliA-us \
  || fail "userspace client A did not come up"
log "=== cliA-us.log ==="
dc cat /root/e2e/cliA-us.log | tee -a "$LOG"
dcsh 'grep -q "wooctl: carrier userspace" /root/e2e/cliA-us.log' || fail "client A did not report carrier userspace"
A_PING_SRV=0
for _ in $(seq 1 80); do
  if dcsh 'ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then A_PING_SRV=1; break; fi
  sleep 0.25
done
[ "$A_PING_SRV" -eq 1 ] || fail "userspace client A cannot reach server tunnel IP after bringup"
STATUS_US=$(dc /root/e2e/wooctl status 2>&1 || true)
log "=== wooctl status (userspace A) ==="
printf '%s\n' "$STATUS_US" | tee -a "$LOG"
printf '%s\n' "$STATUS_US" | grep -qF 'carrier: userspace' || fail "status missing carrier userspace: [$STATUS_US]"

"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliB.pid; exec ip netns exec clientb /root/e2e/wooctl up -c /root/e2e/cfg-bob.yaml > /root/e2e/cliB-us.log 2>&1'
wait_for_log /root/e2e/cliB-us.log 'wooctl: interface woobeat up' cliB-us \
  || fail "userspace client B did not come up"
log "=== cliB-us.log ==="
dc cat /root/e2e/cliB-us.log | tee -a "$LOG"
dcsh 'grep -q "wooctl: carrier userspace" /root/e2e/cliB-us.log' || fail "client B did not report carrier userspace"
B_PING_SRV_US=0
for _ in $(seq 1 80); do
  if dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then B_PING_SRV_US=1; break; fi
  sleep 0.25
done
[ "$B_PING_SRV_US" -eq 1 ] || fail "userspace client B cannot reach server tunnel IP after bringup"
A_UDP=$(dcsh "ss -ulnp | grep -F ':$A_PORT ' | head -1" 2>/dev/null || true)
B_UDP=$(dcsh "ip netns exec clientb ss -ulnp | grep -F ':$B_PORT ' | head -1" 2>/dev/null || true)
log "userspace_udp_socket A=[$A_UDP] B=[$B_UDP]"
[ -n "$A_UDP" ] || fail "A userspace UDP listen socket :$A_PORT not found"
[ -n "$B_UDP" ] || fail "B userspace UDP listen socket :$B_PORT not found"

US_DIRECT=0
US_START=$(date +%s)
while [ $(( $(date +%s) - US_START )) -lt 90 ]; do
  ping_b_srv
  C_PROBE_PRE=$(srv_drop_packets)
  [[ "$C_PROBE_PRE" =~ ^[0-9]+$ ]] || fail "srv drop counter not found during userspace direct wait: [$(srv_drop_line)]"
  if OUT=$(dc ping -c 1 -W 2 10.191.0.3 2>&1); then PROBE_RC=0; else PROBE_RC=$?; fi
  EPS_B=$(eps_of /root/e2e/cacheA-us.json bob)
  log "=== wait_userspace_direct t=$(( $(date +%s) - US_START ))s ping_rc=$PROBE_RC cache_bob_eps=[$EPS_B] ==="
  if [ "$PROBE_RC" -eq 0 ]; then
    sleep 0.3
    C_PROBE_POST=$(record_srv_counter userspace-direct-wait)
    if [ "$C_PROBE_POST" -eq "$C_PROBE_PRE" ]; then
      US_DIRECT=1
      break
    fi
  fi
  sleep 5
done
[ "$US_DIRECT" -eq 1 ] || fail "userspace A did not establish a direct path to B within 90s; srv_drop=[$(srv_drop_line)] eps=[$(eps_of /root/e2e/cacheA-us.json bob)]"
US_DIRECT_ELAPSED=$(( $(date +%s) - US_START ))
log "userspace_direct_up=ok elapsed=${US_DIRECT_ELAPSED}s"
C_US0=$(record_srv_counter before-userspace-direct-ping)
if PING_OUT=$(dc ping -c 3 -W 2 10.191.0.3 2>&1); then PING_RC=0; else PING_RC=$?; fi
printf '%s\n' "$PING_OUT" | tee -a "$LOG"
[ "$PING_RC" -eq 0 ] || fail "userspace A ping B failed on direct path"
printf '%s\n' "$PING_OUT" | grep -q ' 0% packet loss' || fail "userspace A ping B not 0% loss"
C_US1=$(record_srv_counter after-userspace-direct-ping)
[ "$C_US1" -eq "$C_US0" ] || fail "srv drop counter increased across userspace direct ping: $C_US0 -> $C_US1"

dcsh 'ip -n clientb addr add 192.168.98.4/24 dev veth-cb'
dcsh 'ip -n clientb addr show dev veth-cb' | tee -a "$LOG"
dcsh 'ip -n clientb addr del 192.168.98.3/24 dev veth-cb'
dcsh 'ip -n clientb addr show dev veth-cb' | tee -a "$LOG"
if dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98.3/24"'; then
  fail "B userspace old address 192.168.98.3/24 still present"
fi
if dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98.4/24"'; then :; else
  log "userspace_addr_del_flushed_same_subnet_alias=yes; re-adding 192.168.98.4/24"
  dcsh 'ip -n clientb addr add 192.168.98.4/24 dev veth-cb'
fi
dcsh 'ip -n clientb addr show dev veth-cb | grep -q "192.168.98.4/24"' \
  || fail "B userspace alias 192.168.98.4/24 missing after deleting old 192.168.98.3/24"
log "userspace_rebind_break applied: B outer addrs=[$(dcsh 'ip -n clientb -brief addr show dev veth-cb')]"

US_REBIND=0
US_REBIND_START=$(date +%s)
while [ $(( $(date +%s) - US_REBIND_START )) -lt 150 ]; do
  ping_b_srv
  C_PRE=$(srv_drop_packets)
  [[ "$C_PRE" =~ ^[0-9]+$ ]] || fail "srv drop counter not found during userspace rebind wait: [$(srv_drop_line)]"
  if OUT=$(dc ping -c 1 -W 2 10.191.0.3 2>&1); then PROBE_RC=0; else PROBE_RC=$?; fi
  EPS_B=$(eps_of /root/e2e/cacheA-us.json bob)
  log "=== wait_userspace_rebind t=$(( $(date +%s) - US_REBIND_START ))s ping_rc=$PROBE_RC cache_bob_eps=[$EPS_B] ==="
  if [ "$PROBE_RC" -eq 0 ] && printf ',%s,' "$EPS_B" | grep -qF ",192.168.98.4:$B_PORT,"; then
    sleep 0.3
    C_POST=$(record_srv_counter userspace-rebind-wait)
    if [ "$C_POST" -eq "$C_PRE" ]; then
      US_REBIND=1
      break
    fi
  fi
  sleep 5
done
US_REBIND_ELAPSED=$(( $(date +%s) - US_REBIND_START ))
if [ "$US_REBIND" -ne 1 ]; then
  log "=== cliA-us.log (userspace rebind failure) ==="
  dc cat /root/e2e/cliA-us.log | tee -a "$LOG" || true
  log "=== cliB-us.log (userspace rebind failure) ==="
  dc cat /root/e2e/cliB-us.log | tee -a "$LOG" || true
  log "=== srv drop rule (userspace rebind failure) ==="
  srv_drop_line | tee -a "$LOG" || true
  fail "userspace rebind self-heal did not recover within 150s (elapsed=${US_REBIND_ELAPSED}s)"
fi
log "userspace_rebind_converged elapsed=${US_REBIND_ELAPSED}s cache_bob_eps=[$(eps_of /root/e2e/cacheA-us.json bob)]"
C_USR0=$(record_srv_counter before-userspace-rebind-ping)
if PING_OUT=$(dc ping -c 3 -W 2 10.191.0.3 2>&1); then PING_RC=0; else PING_RC=$?; fi
printf '%s\n' "$PING_OUT" | tee -a "$LOG"
[ "$PING_RC" -eq 0 ] || fail "userspace A ping B failed after rebind recovery"
printf '%s\n' "$PING_OUT" | grep -q ' 0% packet loss' || fail "userspace A ping B after rebind not 0% loss"
C_USR1=$(record_srv_counter after-userspace-rebind-ping)
log "userspace_rebind_counter_before=$C_USR0 after=$C_USR1 delta=$((C_USR1 - C_USR0))"
[ "$C_USR1" -eq "$C_USR0" ] || fail "srv drop counter increased across userspace rebind ping: $C_USR0 -> $C_USR1"
log "assert_userspace=ok direct_elapsed=${US_DIRECT_ELAPSED}s rebind_elapsed=${US_REBIND_ELAPSED}s"

# --- Scenario e: teardown ---
stop_by_pidfile clientB /root/e2e/cliB.pid cliB-us-final
stop_by_pidfile clientA /root/e2e/cliA.pid cliA-us-final
stop_by_pidfile server /root/e2e/srv.pid srv-us-final

log "=== cliB-us.log (teardown) ==="
dc cat /root/e2e/cliB-us.log | tee -a "$LOG"
log "=== cliA-us.log (teardown) ==="
dc cat /root/e2e/cliA-us.log | tee -a "$LOG"
log "=== srv-us.log (teardown) ==="
dc cat /root/e2e/srv-us.log | tee -a "$LOG"

dcsh 'grep -q "wooctl: interface woobeat down" /root/e2e/cliB-us.log' || fail "userspace clientB missing down line"
dcsh 'grep -q "wooctl: interface woobeat down" /root/e2e/cliA-us.log' || fail "userspace clientA missing down line"
dcsh 'grep -q "wooctl: interface woobeat-srv down" /root/e2e/srv-us.log' || fail "server missing down line"

if dc ip link show woobeat >/dev/null 2>&1; then fail "woobeat link still exists in root netns"; fi
if dcsh 'ip -n clientb link show woobeat' >/dev/null 2>&1; then fail "woobeat link still exists in clientb netns"; fi
if dcsh 'ip -n wgsrv link show woobeat-srv' >/dev/null 2>&1; then fail "woobeat-srv link still exists in wgsrv netns"; fi
if dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' >/dev/null 2>&1; then fail "nft table inet woobeat_srv still exists in wgsrv"; fi
if dcsh 'ip netns exec clientb nft list table inet b2block' >/dev/null 2>&1; then fail "nft table inet b2block still exists in clientb"; fi
if dcsh 'test -e /tmp/woobeat-state.json || test -e /tmp/woobeat-server-state.json'; then
  dcsh 'ls -l /tmp/woobeat-state.json /tmp/woobeat-server-state.json 2>/dev/null || true' | tee -a "$LOG"
  fail "state file still exists after teardown"
fi
if dcsh 'pgrep -x wooctl >/dev/null'; then fail "wooctl process still running after teardown"; fi
log "teardown_checks=links_absent nft_absent state_absent procs_absent direct_peers_absent"

"$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
if "$DOCKER_BIN" ps -a --format '{{.Names}}' | grep -qx "$CT"; then
  fail "container exact name $CT still present after cleanup"
fi
log "container_exact_cleanup=$CT absent"

log "server-m2w4-nat-e2e: PASS rebind=ok probe=ok fallback=ok off=ok teardown=clean"
