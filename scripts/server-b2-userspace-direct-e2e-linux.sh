#!/usr/bin/env bash
# server-b2-userspace-direct-e2e-linux.sh - Wave5 E2 userspace-client direct LAN peer
# acceptance in one disposable Linux container with four netns (server stays kernel):
#   root netns : client A (alice, coordinator client, local split DNS)
#   wgsrv      : wooctl srv (coordinator + WireGuard egress node)
#   clientb    : client B (bob, coordinator client)
#   upstream   : HTTP echo target 198.18.77.10:8080 behind wgsrv's veth-srv egress
set -euo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=woobeat-server-b2-userspace-e2e
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-b2-userspace-e2e}
LOG=$WORK/server-b2-userspace-e2e-linux.log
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
RUN_ARGS=(run -d --name "$CT" --privileged --cap-add NET_ADMIN --cap-add SYS_ADMIN
  --device /dev/net/tun
  --sysctl net.ipv4.ip_forward=1
  --sysctl net.ipv4.conf.all.route_localnet=1
  "$IMG" sleep 1800)
if [ "$RT_NAME" = "docker" ]; then
  RUN_ARGS=(run -d --name "$CT" --privileged --cap-add NET_ADMIN --cap-add SYS_ADMIN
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

# Userspace clients need /dev/net/tun inside the container.
TUN_DEV=$(dcsh 'test -c /dev/net/tun && echo present || echo missing')
if [ "$TUN_DEV" != present ]; then
  TUN_RAW=$(dcsh 'ls -l /dev/net/tun 2>&1 || true')
  log "tun_probe device=$TUN_DEV raw=$TUN_RAW"
  log "server-b2-userspace-e2e: FAIL(blocked: tun unavailable)"
  exit 4
fi
if ! dcsh 'ip tuntap add dev tuntest mode tun && ip link del tuntest' >/dev/null 2>&1; then
  TUN_RAW=$(dcsh 'ip tuntap add dev tuntest mode tun 2>&1 || true')
  log "tun_probe device=present probe_failed raw=$TUN_RAW"
  log "server-b2-userspace-e2e: FAIL(blocked: tun unavailable)"
  exit 4
fi
log "tun_device=$(dcsh 'ls -l /dev/net/tun')"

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
dcsh 'rm -f /root/e2e/coord-state.json /root/e2e/coord-state.json.tls.crt /root/e2e/coord-state.json.tls.key /root/e2e/nodeA.token /root/e2e/nodeB.token /root/e2e/cacheA.json /root/e2e/cacheB.json /root/e2e/cacheB-off.json /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
APUB=$(dc cat /root/e2e/cliA.pub)
BPUB=$(dc cat /root/e2e/cliB.pub)
log "a_pub=$APUB b_pub=$BPUB"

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
ip -n clientb route replace default via 192.168.98.1 dev veth-cb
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
# Args: name key tok node cache extra fp adv listen_port direct_peers
write_client_cfg() {
  local name=$1 key=$2 tok=$3 node=$4 cache=$5 extra=$6 fp=$7 adv=$8 port=$9 dp=${10}
  dcsh "cat > /root/e2e/cfg-$name.yaml <<EOF
interface:
  private-key: !command \"cat /root/e2e/$key\"
  carrier: userspace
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
a_udp_socket() { dcsh "ss -ulnp | grep -F ':$A_PORT ' | head -1" 2>/dev/null || true; }
b_udp_socket() { dcsh "ip netns exec clientb ss -ulnp | grep -F ':$B_PORT ' | head -1" 2>/dev/null || true; }
a_link_brief() { dcsh 'ip -brief link show woobeat' 2>/dev/null || true; }
b_link_brief() { dcsh 'ip netns exec clientb ip -brief link show woobeat' 2>/dev/null || true; }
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
dcsh 'grep -q "wooctl: carrier userspace" /root/e2e/cliA.log' || fail "client A did not report carrier userspace"
for _ in $(seq 1 40); do
  if dcsh 'test -s /tmp/woobeat-state.json && grep -q "\"carrier\": \"userspace\"" /tmp/woobeat-state.json'; then
    break
  fi
  sleep 0.1
done
dcsh 'test -s /tmp/woobeat-state.json && grep -q "\"carrier\": \"userspace\"" /tmp/woobeat-state.json' \
  || fail "client A state file missing userspace carrier: [$(dcsh 'cat /tmp/woobeat-state.json 2>&1 || true')]"
STATUS_OUT=$(dc /root/e2e/wooctl status 2>&1 || true)
log "=== wooctl status (root netns, userspace client A) ==="
printf '%s\n' "$STATUS_OUT" | tee -a "$LOG"
printf '%s\n' "$STATUS_OUT" | grep -qF 'handshake: unavailable (userspace)' \
  || fail "wooctl status missing 'handshake: unavailable (userspace)' line: [$STATUS_OUT]"
printf '%s\n' "$STATUS_OUT" | grep -qF 'carrier: userspace' \
  || fail "wooctl status missing 'carrier: userspace' line: [$STATUS_OUT]"
log "assert_status_userspace=ok"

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
dcsh 'grep -q "wooctl: carrier userspace" /root/e2e/cliB.log' || fail "client B did not report carrier userspace"

A_UDP=$(a_udp_socket)
B_UDP=$(b_udp_socket)
log "userspace_udp_socket A=[$A_UDP] B=[$B_UDP] (want :$A_PORT :$B_PORT)"
[ -n "$A_UDP" ] || fail "A userspace UDP listen socket :$A_PORT not found in root netns"
[ -n "$B_UDP" ] || fail "B userspace UDP listen socket :$B_PORT not found in clientb netns"

# Wait up to 60s for A to learn B's endpoints via poll and establish the direct path.
# Userspace has no kernel wg device to inspect, so the observable signal is:
# ping A->B succeeds while the server woobeat_srv isolation drop counter is unchanged.
DIRECT_UP=0
WAIT_START=$(date +%s)
while [ $(( $(date +%s) - WAIT_START )) -lt 60 ]; do
  dc ping -c 1 -W 1 10.191.0.3 >/dev/null 2>&1 || true
  sleep 0.3
  log "=== wait_direct_up t=$(( $(date +%s) - WAIT_START ))s userspace direct probe ==="
  log "wait_direct_up_probe cacheA_bob_eps=[$(eps_of /root/e2e/cacheA.json bob)] cacheA_direct_peers=[$(direct_of /root/e2e/cacheA.json)]"
  C_PROBE_PRE=$(srv_drop_packets)
  [[ "$C_PROBE_PRE" =~ ^[0-9]+$ ]] || fail "srv drop counter not found during direct wait: [$(srv_drop_line)]"
  if OUT=$(dc ping -c 1 -W 2 10.191.0.3 2>&1); then
    PROBE_RC=0
  else
    PROBE_RC=$?
  fi
  if [ "$PROBE_RC" -eq 0 ]; then
    sleep 0.3
    C_PROBE_POST=$(record_srv_counter direct-wait-ping)
    log "direct_probe ping_rc=0 srv_counter_before=$C_PROBE_PRE after=$C_PROBE_POST"
    if [ "$C_PROBE_POST" -eq "$C_PROBE_PRE" ]; then
      DIRECT_UP=1
      break
    fi
  else
    log "direct_probe ping_rc=$PROBE_RC srv_counter_before=$C_PROBE_PRE (not direct yet)"
  fi
  sleep 2
done
if [ "$DIRECT_UP" -ne 1 ]; then
  log "=== cliA.log (direct wait failure) ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG" || true
  log "=== cliB.log (direct wait failure) ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG" || true
  fail "A did not establish a direct path to B within 60s; srv_drop=[$(srv_drop_line)] eps_b=[$(eps_of /root/e2e/cacheA.json bob)] direct=[$(direct_of /root/e2e/cacheA.json)]"
fi
log "=== A userspace link/udp (direct up raw) ==="
log "a_link=[$(a_link_brief)] a_udp=[$A_UDP]"
log "=== B userspace link/udp (direct up raw) ==="
log "b_link=[$(b_link_brief)] b_udp=[$B_UDP]"
EPS_B=$(eps_of /root/e2e/cacheA.json bob)
log "direct_cache_bob_eps=[$EPS_B] allowed_ip=$(allowed_of /root/e2e/cacheA.json bob) b_lan_ep=192.168.98.2:$B_PORT"
printf ',%s,' "$EPS_B" | grep -qF ",192.168.98.2:$B_PORT," \
  || fail "cacheA bob endpoints do not include B LAN endpoint 192.168.98.2:$B_PORT: $EPS_B"
log "direct_route_not_server=ok b_lan_ep=192.168.98.2:$B_PORT not_in=192.168.99.2:51820"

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

# Assertion 2 (fallback): block A->B direct handshake path inside B's netns.
dcsh 'ip netns exec clientb nft add table inet b2block
ip netns exec clientb nft "add chain inet b2block input { type filter hook input priority 0; policy accept; }"
ip netns exec clientb nft "add rule inet b2block input udp dport 51832 drop"
ip netns exec clientb nft list table inet b2block' | tee -a "$LOG"
log "=== A userspace link/udp (before fallback wait) ==="
log "a_link=[$(a_link_brief)] a_udp=[$A_UDP]"
log "=== B userspace link/udp (before fallback wait) ==="
log "b_link=[$(b_link_brief)] b_udp=[$B_UDP]"

FALLBACK_GONE=0
WAIT_START=$(date +%s)
while [ $(( $(date +%s) - WAIT_START )) -lt 60 ]; do
  sleep 2
  log "=== wait_fallback_remove t=$(( $(date +%s) - WAIT_START ))s userspace direct probe ==="
  C_PROBE_PRE=$(record_srv_counter fallback-wait-pre)
  if dc ping -c 1 -W 2 10.191.0.3 >/dev/null 2>&1; then FALLBACK_PING=0; else FALLBACK_PING=1; fi
  sleep 0.3
  C_PROBE_POST=$(record_srv_counter fallback-wait-post)
  PROBE_DELTA=$((C_PROBE_POST - C_PROBE_PRE))
  log "fallback_probe ping_failed=$FALLBACK_PING srv_counter_before=$C_PROBE_PRE after=$C_PROBE_POST delta=$PROBE_DELTA"
  if [ "$FALLBACK_PING" -eq 0 ]; then
    fail "A ping B still succeeded with B inbound UDP $B_PORT blocked (direct peer unexpectedly alive)"
  fi
  if [ "$PROBE_DELTA" -gt 0 ]; then
    FALLBACK_GONE=1
    break
  fi
done
[ "$FALLBACK_GONE" -eq 1 ] || fail "A direct path to B did not switch to server isolation drop (watchdog removal) after 60s with B inbound blocked; srv_drop=[$(srv_drop_line)]"
log "=== A userspace link/udp (after watchdog removal) ==="
log "a_link=[$(a_link_brief)] a_udp=[$A_UDP]"
log "=== B userspace link/udp (after watchdog removal) ==="
log "b_link=[$(b_link_brief)] b_udp=[$B_UDP]"
log "direct_path_after_fallback=removed srv_drop_before=$C_PROBE_PRE after=$C_PROBE_POST delta=$PROBE_DELTA"
C2=$(record_srv_counter before-fallback-ping)
if ping_a_b 2 "fallback, direct peer removed"; then fail "A ping B 10.191.0.3 unexpectedly succeeded after direct peer removal"; fi
C3=$(record_srv_counter after-fallback-ping)
log "fallback_counter_before=$C2 after=$C3 delta=$((C3 - C2))"
[ "$C3" -gt "$C2" ] || fail "srv drop counter did not increase on fallback ping: $C2 -> $C3"
log "=== nft woobeat_srv drop rule (fallback) ==="
srv_drop_line | tee -a "$LOG"
log "assert_fallback=ok"

# Remove the B inbound block; direct recovery is not required immediately (60s cooldown).
dcsh 'ip netns exec clientb nft delete table inet b2block'
if dcsh 'ip netns exec clientb nft list table inet b2block' >/dev/null 2>&1; then
  fail "nft table b2block still exists in clientb after delete"
fi
log "b_block_removed=ok"
log "post_unblock_note cooldown active; direct path recovers after cooldown"
log "=== A userspace link/udp (right after unblock, cooldown record) ==="
log "a_link=[$(a_link_brief)] a_udp=[$A_UDP]"

# Assertion 3 (switch-off): wait out cooldown and let the direct path rebuild.
REBUILD_OK=0
WAIT_START=$(date +%s)
while [ $(( $(date +%s) - WAIT_START )) -lt 90 ]; do
  log "=== wait_direct_rebuild t=$(( $(date +%s) - WAIT_START ))s userspace direct probe ==="
  C_PROBE_PRE=$(srv_drop_packets)
  [[ "$C_PROBE_PRE" =~ ^[0-9]+$ ]] || fail "srv drop counter not found during rebuild: [$(srv_drop_line)]"
  if dc ping -c 1 -W 2 10.191.0.3 >/dev/null 2>&1; then
    sleep 0.3
    C_PROBE_POST=$(record_srv_counter rebuild-ping)
    log "rebuild_probe ping_rc=0 srv_counter_before=$C_PROBE_PRE after=$C_PROBE_POST cacheA_bob_eps=[$(eps_of /root/e2e/cacheA.json bob)]"
    if [ "$C_PROBE_POST" -eq "$C_PROBE_PRE" ]; then
      REBUILD_OK=1
      break
    fi
  fi
  sleep 2
done
if [ "$REBUILD_OK" -eq 1 ]; then
  log "direct_rebuild_after_cooldown=ok elapsed=$(( $(date +%s) - WAIT_START ))s"
else
  fail "direct path did not rebuild after cooldown/unblock within 90s; cannot verify switch-off removal; srv_drop=[$(srv_drop_line)]"
fi

# Stop B and restart it with direct-peers: false and a fresh cache file.
stop_by_pidfile clientB /root/e2e/cliB.pid cliB-direct-off
write_client_cfg bob cliB.key tokB nodeB.token cacheB-off.json "" "$FP" true "$B_PORT" false
log "=== cfg-bob.yaml (direct-peers false, no key material) ==="
dcsh "grep -v private-key /root/e2e/cfg-bob.yaml" | tee -a "$LOG"
"$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/cliB.pid; exec ip netns exec clientb /root/e2e/wooctl up -c /root/e2e/cfg-bob.yaml > /root/e2e/cliB-off.log 2>&1'
wait_for_log /root/e2e/cliB-off.log 'wooctl: interface woobeat up' cliB-off \
  || fail "client B (direct-peers false) did not come up"
log "=== cliB-off.log ==="
dc cat /root/e2e/cliB-off.log | tee -a "$LOG"
B_PING_SRV2=0
for _ in $(seq 1 80); do
  if dcsh 'ip netns exec clientb ping -c 1 -W 1 10.191.0.1 >/dev/null 2>&1'; then B_PING_SRV2=1; break; fi
  sleep 0.25
done
[ "$B_PING_SRV2" -eq 1 ] || fail "client B (direct-peers false) ping to 10.191.0.1 failed"
dcsh 'grep -q "wooctl: carrier userspace" /root/e2e/cliB-off.log' || fail "client B (direct-peers false) did not report carrier userspace"
log "=== B userspace link/udp (direct-peers false) ==="
B_UDP_RESTART=$(b_udp_socket)
log "b_link=[$(b_link_brief)] b_udp=[$B_UDP_RESTART]"
[ -n "$B_UDP_RESTART" ] || fail "B userspace UDP listen socket :$B_PORT not found after restart"
log "=== A userspace link/udp (before switch-off wait) ==="
log "a_link=[$(a_link_brief)] a_udp=[$A_UDP]"

SWITCHOFF_GONE=0
WAIT_START=$(date +%s)
while [ $(( $(date +%s) - WAIT_START )) -lt 60 ]; do
  sleep 2
  log "=== wait_switchoff_remove t=$(( $(date +%s) - WAIT_START ))s userspace direct probe ==="
  C_PROBE_PRE=$(record_srv_counter switchoff-wait-pre)
  if dc ping -c 1 -W 2 10.191.0.3 >/dev/null 2>&1; then SWITCHOFF_PING=0; else SWITCHOFF_PING=1; fi
  sleep 0.3
  C_PROBE_POST=$(record_srv_counter switchoff-wait-post)
  PROBE_DELTA=$((C_PROBE_POST - C_PROBE_PRE))
  log "switchoff_probe ping_failed=$SWITCHOFF_PING srv_counter_before=$C_PROBE_PRE after=$C_PROBE_POST delta=$PROBE_DELTA"
  if [ "$SWITCHOFF_PING" -eq 0 ]; then
    log "switchoff_probe ping_succeeded direct path still active, waiting for stale removal"
  elif [ "$PROBE_DELTA" -gt 0 ]; then
    SWITCHOFF_GONE=1
    break
  fi
done
[ "$SWITCHOFF_GONE" -eq 1 ] || fail "A direct path to B did not switch to server isolation drop 60s after B restarted with direct-peers false; srv_drop=[$(srv_drop_line)]"
log "=== A userspace link/udp (after switch-off removal) ==="
log "a_link=[$(a_link_brief)] a_udp=[$A_UDP]"
log "direct_path_after_switchoff=removed srv_drop_before=$C_PROBE_PRE after=$C_PROBE_POST delta=$PROBE_DELTA"
C4=$(record_srv_counter before-switchoff-ping)
if ping_a_b 2 "switch-off, direct peer removed"; then fail "A ping B 10.191.0.3 unexpectedly succeeded after switch-off"; fi
C5=$(record_srv_counter after-switchoff-ping)
log "switchoff_counter_before=$C4 after=$C5 delta=$((C5 - C4))"
[ "$C5" -gt "$C4" ] || fail "srv drop counter did not increase after switch-off: $C4 -> $C5"
log "=== nft woobeat_srv drop rule (switch-off) ==="
srv_drop_line | tee -a "$LOG"
ping_a_srv || fail "A ping server tunnel IP failed after switch-off"
BOB_DIG2=$(dcsh 'dig +time=3 +tries=1 +short @10.191.0.1 bob.woobeat A' || true)
log "bob.woobeat after switch-off=$BOB_DIG2"
[ "$BOB_DIG2" = "10.191.0.3" ] || fail "bob.woobeat after switch-off = $BOB_DIG2"
log "assert_switch_off=ok"
log "assert_isolation=ok"

# Assertion 4 (teardown)
stop_by_pidfile clientB /root/e2e/cliB.pid cliB-off-final
stop_by_pidfile clientA /root/e2e/cliA.pid cliA-final
stop_by_pidfile server /root/e2e/srv.pid srv-final

log "=== cliB-off.log (teardown) ==="
dc cat /root/e2e/cliB-off.log | tee -a "$LOG"
log "=== cliA.log (teardown) ==="
dc cat /root/e2e/cliA.log | tee -a "$LOG"
log "=== srv.log (teardown) ==="
dc cat /root/e2e/srv.log | tee -a "$LOG"

dcsh 'grep -q "wooctl: interface woobeat down" /root/e2e/cliB-off.log' || fail "clientB (direct-peers false) missing down line"
dcsh 'grep -q "wooctl: interface woobeat down" /root/e2e/cliA.log' || fail "clientA missing down line"
dcsh 'grep -q "wooctl: interface woobeat-srv down" /root/e2e/srv.log' || fail "server missing down line"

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
log "teardown_checks=links_absent nft_absent state_absent procs_absent"

log "server-b2-userspace-e2e: PASS direct=ok fallback=ok switch-off=ok isolation=ok teardown=clean"
