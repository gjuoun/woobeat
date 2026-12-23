#!/usr/bin/env bash
# server-m2w5-ipv6-e2e-linux.sh - M2-W5 IPv6 acceptance in one disposable
# Linux container with four netns:
#   root netns : client A (alice) plus the path to upstream
#   wgsrv      : wooctl srv (coordinator + WireGuard egress node, IPv6 pool)
#   clientb    : client B (bob)
#   upstream   : external IPv6 target fd00:77::10/128 on lo (simulated internet)
#
# Scenarios:
#   pool6      : IPv6 coord pool allocates unique /128s; snapshots carry v6 allowed_ip.
#   ping6      : hub-spoke isolation (A<->B fails), client->srv tunnel ping6 works.
#   dns6       : client queries peer AAAA at server tunnel v6 address :53.
#   egress6    : client pings external ULA via server (ip6_forward + v6 masquerade).
#   linux-tests: cross-compiled GOOS=linux internal/wg test binary, run as root.
#   cleanup    : routes/rules/nft/links/state/forwarding restored after stop.
#   teardown   : exact-name container removal leaves no container.
set -uo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=woobeat-server-m2w5-e2e
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-m2w5-e2e}
LOG=$WORK/server-m2w5-e2e-linux.log
ARCH=$(go env GOARCH)
BIN=$WORK/wooctl-linux-$ARCH
TESTBIN=$WORK/wg-linux-$ARCH.test

POOL=fd00:191::/64
SRV6=fd00:191::1
A6=fd00:191::2
B6=fd00:191::3
EXT6=fd00:77::10

POOL6_STATUS=notrun
PING6_STATUS=notrun
DNS6_STATUS=notrun
EGRESS6_STATUS=notrun
LINUX_TESTS_STATUS=notrun
CLEANUP_STATUS=notrun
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
blank() { [ -z "$(printf '%s' "$1" | tr -d '[:space:]')" ]; }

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
log "runtime=$RT_NAME version=$RT_VERSION repo=$REPO arch=$ARCH"

# Exact-name cleanup only; never use a broad woobeat filter.
cleanup() { "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# 1. Build linux wooctl and the cross-compiled internal/wg test binary.
log "=== build wooctl ==="
(cd "$REPO" && GOOS=linux GOARCH="$ARCH" go build -o "$BIN" ./cmd/wooctl) \
  || blocked "go build wooctl failed"
log "wooctl_build=ok binary=$BIN"

log "=== build linux wg test binary ==="
if (cd "$REPO" && GOOS=linux GOARCH="$ARCH" go test -c -o "$TESTBIN" ./internal/wg) \
  > "$WORK/wg-test-build.log" 2>&1; then
  LINUX_TESTS_STATUS=notrun
  log "linux_test_build=ok binary=$TESTBIN"
else
  cat "$WORK/wg-test-build.log" | tee -a "$LOG"
  LINUX_TESTS_STATUS=FAIL
  log "FAIL: GOOS=linux go test -c ./internal/wg failed to build"
fi

# 2. Provision disposable container and tools.
"$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
RUN_ARGS=(run -d --name "$CT" --privileged
  --device /dev/net/tun
  --sysctl net.ipv4.ip_forward=1
  --sysctl net.ipv4.conf.all.route_localnet=1
  "$IMG" sleep 1800)
if [ "$RT_NAME" = "docker" ]; then
  RUN_ARGS=(run -d --name "$CT" --privileged
    --cgroupns=private --device /dev/net/tun
    --sysctl net.ipv4.ip_forward=1
    --sysctl net.ipv4.conf.all.route_localnet=1
    "$IMG" sleep 1800)
fi
"$DOCKER_BIN" ${RUN_ARGS[@]} >/dev/null || blocked "container start failed"

dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping nftables dnsutils python3 >/dev/null 2>&1' \
  || blocked "apt install failed"

dcsh 'sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true; grep -q . /proc/net/if_inet6 && ip -6 addr show lo | grep -q "::1"' \
  || blocked "IPv6 stack unavailable in container"
dcsh 'ip link add wgprobe type wireguard && ip link del wgprobe' >/dev/null 2>&1 \
  || blocked "kernel wireguard module unavailable"

log "container_kernel=$(dc uname -a)"
log "container_iproute=$(dcsh 'ip -V | head -1')"
log "container_wg=$(dcsh 'wg --version 2>&1 | head -1')"
log "container_dig=$(dcsh 'dig -v 2>&1 | head -1')"
log "container_ipv6_lo=$(dcsh 'ip -6 addr show lo | grep -c "::1"')"

dcsh 'mkdir -p /root/e2e'
"$DOCKER_BIN" cp "$BIN" "$CT:/root/e2e/wooctl" >/dev/null
if [ -f "$TESTBIN" ]; then
  "$DOCKER_BIN" cp "$TESTBIN" "$CT:/root/e2e/wg-linux.test" >/dev/null
fi
dcsh 'chmod +x /root/e2e/wooctl
[ -f /root/e2e/wg-linux.test ] && chmod +x /root/e2e/wg-linux.test || true
umask 077
wg genkey > /root/e2e/srv.key;  wg pubkey < /root/e2e/srv.key  > /root/e2e/srv.pub
wg genkey > /root/e2e/cliA.key; wg pubkey < /root/e2e/cliA.key > /root/e2e/cliA.pub
wg genkey > /root/e2e/cliB.key; wg pubkey < /root/e2e/cliB.key > /root/e2e/cliB.pub
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tokA; echo >> /root/e2e/tokA
head -c 24 /dev/urandom | base64 | tr -d "/+=\n" > /root/e2e/tokB; echo >> /root/e2e/tokB
cat /root/e2e/tokA /root/e2e/tokB > /root/e2e/bootstrap.tokens
chmod 600 /root/e2e/tokA /root/e2e/tokB /root/e2e/bootstrap.tokens'
dcsh 'rm -f /root/e2e/coord-state.json /root/e2e/coord-state.json.tls.crt /root/e2e/coord-state.json.tls.key /root/e2e/nodeA.token /root/e2e/nodeB.token /root/e2e/cacheA.json /root/e2e/cacheB.json /tmp/woobeat-state.json /tmp/woobeat-server-state.json'
CLIA_PUB=$(dc cat /root/e2e/cliA.pub)

# 3. Run the full Linux internal/wg test binary as root inside the container.
if [ "$LINUX_TESTS_STATUS" != FAIL ]; then
  log "=== linux-tests run ==="
  if dcsh '/root/e2e/wg-linux.test -test.v -test.count=1 > /root/e2e/wg-linux-tests.log 2>&1'; then
    LINUX_TESTS_STATUS=ok
    log "linux_tests_exit=0"
  else
    LINUX_TESTS_STATUS=FAIL
    log "linux_tests_exit=nonzero"
  fi
  dc cat /root/e2e/wg-linux-tests.log > "$WORK/wg-linux-tests.log" 2>/dev/null || true
  if [ -f "$WORK/wg-linux-tests.log" ]; then
    cat "$WORK/wg-linux-tests.log" | tee -a "$LOG"
  fi
fi

write_container_helpers() {
  dcsh "cat > /root/e2e/snap.py <<'PYEOF'
import json,sys
p=sys.argv[1]
field=sys.argv[2]
s=json.load(open(p))
if field=='pool':
    print(s['server']['pool'])
elif field=='allowed':
    name=sys.argv[3]
    for peer in s.get('peers',[]):
        if peer.get('name')==name:
            print(peer.get('allowed_ip',''))
            break
else:
    print(json.dumps(s.get('peers',[]),sort_keys=True))
PYEOF
cat > /root/e2e/udp6_echo.py <<'PYEOF'
import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.bind(('fd00:77::10',9090))
while True:
    data,addr=s.recvfrom(2048)
    s.sendto((addr[0]+'\\n').encode(),addr)
PYEOF
cat > /root/e2e/udp6_probe.py <<'PYEOF'
import socket,sys
s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b'woobeat-m2w5-snat-probe',(sys.argv[1],int(sys.argv[2])))
data,addr=s.recvfrom(512)
print(data.decode().strip())
PYEOF
chmod 600 /root/e2e/snap.py /root/e2e/udp6_echo.py /root/e2e/udp6_probe.py"
}
write_container_helpers || true

# 4. Topology.
setup_topology() {
  log "=== topology setup ==="
  dcsh 'set -e
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip netns add wgsrv
ip netns add clientb
ip netns add upstream
for ns in wgsrv clientb upstream; do
  ip -n "$ns" link set lo up
  ip netns exec "$ns" sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true
  ip netns exec "$ns" sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null 2>&1 || true
done

# root(A) -- veth0/veth-srv -- wgsrv
ip link add veth-srv type veth peer name veth0
ip link set veth-srv netns wgsrv
ip addr add 192.168.99.1/24 dev veth0
ip -6 addr add fd00:99::1/64 dev veth0 nodad
ip link set veth0 up
sysctl -w net.ipv4.conf.veth0.rp_filter=0 >/dev/null 2>&1 || true
ip -n wgsrv addr add 192.168.99.2/24 dev veth-srv
ip -n wgsrv -6 addr add fd00:99::2/64 dev veth-srv nodad
ip -n wgsrv link set veth-srv up
ip -n wgsrv route replace default via 192.168.99.1 dev veth-srv
ip -n wgsrv -6 route replace default via fd00:99::1 dev veth-srv
ip netns exec wgsrv sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec wgsrv sysctl -w net.ipv4.conf.veth-srv.rp_filter=0 >/dev/null 2>&1 || true

# root -- veth-up/veth-echo -- upstream (external v6 target fd00:77::10/128)
ip link add veth-up type veth peer name veth-echo
ip link set veth-echo netns upstream
ip addr add 192.168.100.1/24 dev veth-up
ip -6 addr add fd00:100::1/64 dev veth-up nodad
ip link set veth-up up
sysctl -w net.ipv4.conf.veth-up.rp_filter=0 >/dev/null 2>&1 || true
ip -n upstream addr add 192.168.100.2/24 dev veth-echo
ip -n upstream -6 addr add fd00:100::2/64 dev veth-echo nodad
ip -n upstream link set veth-echo up
ip -n upstream -6 addr add fd00:77::10/128 dev lo nodad
ip -n upstream route replace default via 192.168.100.1 dev veth-echo
ip -n upstream -6 route replace default via fd00:100::1 dev veth-echo
ip netns exec upstream sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec upstream sysctl -w net.ipv4.conf.veth-echo.rp_filter=0 >/dev/null 2>&1 || true
# Keep the external route off main so the client A tunnel route can own it.
ip -6 route replace fd00:77::10/128 via fd00:100::2 dev veth-up table 100
ip -6 rule add pref 100 iif veth0 lookup 100

# root -- veth-cbr/veth-cb -- clientb(B)
ip link add veth-cb type veth peer name veth-cbr
ip link set veth-cb netns clientb
ip addr add 192.168.98.1/24 dev veth-cbr
ip -6 addr add fd00:98::1/64 dev veth-cbr nodad
ip link set veth-cbr up
sysctl -w net.ipv4.conf.veth-cbr.rp_filter=0 >/dev/null 2>&1 || true
ip -n clientb addr add 192.168.98.2/24 dev veth-cb
ip -n clientb -6 addr add fd00:98::2/64 dev veth-cb nodad
ip -n clientb link set veth-cb up
ip -n clientb route replace default via 192.168.98.1 dev veth-cb
ip -n clientb -6 route replace default via fd00:98::1 dev veth-cb
ip netns exec clientb sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec clientb sysctl -w net.ipv4.conf.veth-cb.rp_filter=0 >/dev/null 2>&1 || true

# root forwards between veth0 and veth-up; wgsrv forwarding stays 0 until srv enables it.
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null
ip netns exec wgsrv sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null
' || { log "FAIL: topology setup failed"; return 1; }

  log "root_ipv6_forwarding=$(dc sysctl -n net.ipv6.conf.all.forwarding)"
  log "wgsrv_ipv6_forwarding_before=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv6/conf/all/forwarding')"
  log "upstream_ext6=$(dcsh 'ip netns exec upstream ip -6 addr show dev lo | tr "\n" " "')"
  log "clientb_reach_coord_host=$(dcsh 'ip netns exec clientb ping -c 1 -W 2 192.168.99.2 >/dev/null 2>&1 && echo ok || echo no')"
  return 0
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

write_client_cfg() {
  local name=$1 key=$2 tok=$3 node=$4 cache=$5 fp=$6
  dcsh "cat > /root/e2e/cfg-$name.yaml <<EOF
interface:
  private-key: !command \"cat /root/e2e/$key\"
  carrier: kernel
  mtu: 1420
coordinator:
  url: https://192.168.99.2:8443
  name: $name
  bootstrap-token-file: /root/e2e/$tok
  node-token-file: /root/e2e/$node
  cache-file: /root/e2e/$cache
  tls-fingerprint: $fp
rules:
  - match:
      destination-cidr: [$EXT6/128]
    action: tunnel
EOF
chmod 600 /root/e2e/cfg-$name.yaml"
}

start_wooctl() {
  local kind=$1 logfile=$2 pidfile=$3 cmd=${4:-}
  if [ "$kind" = server ]; then
    "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > $pidfile; exec ip netns exec wgsrv /root/e2e/wooctl srv -c /root/e2e/cfg-server.yaml > $logfile 2>&1"
  else
    "$DOCKER_BIN" exec -d "$CT" sh -c "echo \$\$ > $pidfile; exec $cmd > $logfile 2>&1"
  fi
}

stop_if_running() {
  local name=$1 pidfile=$2
  local pid
  pid=$(dc cat "$pidfile" 2>/dev/null | tr -d '[:space:]' || true)
  if [ -z "$pid" ] || ! dcsh "kill -0 $pid" >/dev/null 2>&1; then
    log "$name not running at teardown"
    return 0
  fi
  dcsh "kill -INT $pid"
  for _ in $(seq 1 100); do
    if ! dcsh "kill -0 $pid" >/dev/null 2>&1; then
      log "$name exited after SIGINT (pid $pid)"
      return 0
    fi
    sleep 0.2
  done
  log "FAIL: $name did not exit after SIGINT (pid $pid)"
  return 1
}

v6_drop_counter() {
  local src=$1 dst=$2
  dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' 2>/dev/null \
    | awk -v s="$src" -v d="$dst" '
      index($0, "ip6 saddr @wb_peers_v6") && index($0, "ip6 daddr @wb_peers_v6") && index($0, "drop") {
        for (i=1; i<=NF; i++) if ($i=="packets") { print $(i+1); found=1; exit }
      }
      END { if (!found) print 0 }'
}

stage_pool6() {
  log "===== pool6 start ====="
  dcsh "cat > /root/e2e/cfg-server.yaml <<EOF
mode: server
interface:
  addresses: [$SRV6/64]
  private-key: !command \"cat /root/e2e/srv.key\"
  listen-port: 51820
  carrier: kernel
  mtu: 1420
server:
  egress: veth-srv
  dns-suffix: woobeat
  public-endpoint: 192.168.99.2:51820
  pool: $POOL
  coord:
    listen: 192.168.99.2:8443
    bootstrap-tokens-file: /root/e2e/bootstrap.tokens
    state-file: /root/e2e/coord-state.json
EOF
chmod 600 /root/e2e/cfg-server.yaml"

  start_wooctl server /root/e2e/srv.log /root/e2e/srv.pid
  wait_for_log /root/e2e/srv.log 'wooctl: interface woobeat-srv up' srv \
    || { log "FAIL: server did not come up"; return 1; }
  log "=== srv.log (first start) ==="
  dc cat /root/e2e/srv.log | tee -a "$LOG"

  local fp
  fp=$(dcsh "grep -o 'cert-sha256 [0-9a-f]\{64\}' /root/e2e/srv.log | head -1 | awk '{print \$2}'")
  [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || { log "FAIL: could not extract cert-sha256 fingerprint"; return 1; }
  log "coordinator_fingerprint=$fp"

  write_client_cfg alice cliA.key tokA nodeA.token cacheA.json "$fp"
  write_client_cfg bob cliB.key tokB nodeB.token cacheB.json "$fp"

  start_wooctl clientA /root/e2e/cliA.log /root/e2e/cliA.pid '/root/e2e/wooctl up -c /root/e2e/cfg-alice.yaml'
  wait_for_log /root/e2e/cliA.log 'wooctl: interface woobeat up' cliA \
    || { log "FAIL: client A did not come up"; dc cat /root/e2e/cliA.log | tee -a "$LOG" || true; return 1; }
  log "=== cliA.log ==="
  dc cat /root/e2e/cliA.log | tee -a "$LOG"

  start_wooctl clientB /root/e2e/cliB.log /root/e2e/cliB.pid 'ip netns exec clientb /root/e2e/wooctl up -c /root/e2e/cfg-bob.yaml'
  wait_for_log /root/e2e/cliB.log 'wooctl: interface woobeat up' cliB \
    || { log "FAIL: client B did not come up"; dc cat /root/e2e/cliB.log | tee -a "$LOG" || true; return 1; }
  log "=== cliB.log ==="
  dc cat /root/e2e/cliB.log | tee -a "$LOG"

  local pool_a alice_a bob_b alice_b
  pool_a=$(dcsh 'python3 /root/e2e/snap.py /root/e2e/cacheA.json pool' || true)
  alice_a=$(dcsh 'python3 /root/e2e/snap.py /root/e2e/cacheA.json allowed alice' || true)
  bob_b=$(dcsh 'python3 /root/e2e/snap.py /root/e2e/cacheB.json allowed bob' || true)
  alice_b=$(dcsh 'python3 /root/e2e/snap.py /root/e2e/cacheB.json allowed alice' || true)
  log "=== snapshot pool/allowed_ip ==="
  log "cacheA_pool=$pool_a cacheA_alice=$alice_a cacheB_bob=$bob_b cacheB_alice=$alice_b"
  log "cacheA_peers=$(dcsh 'python3 /root/e2e/snap.py /root/e2e/cacheA.json all')"
  log "cacheB_peers=$(dcsh 'python3 /root/e2e/snap.py /root/e2e/cacheB.json all')"
  log "=== coord-state.json ==="
  log "coord_state=$(dc cat /root/e2e/coord-state.json | tr -d '\n')"

  [ "$pool_a" = "$POOL" ] || { log "FAIL: cacheA snapshot pool=$pool_a want $POOL"; return 1; }
  [ "$alice_a" = "$A6" ] || { log "FAIL: cacheA alice allowed_ip=$alice_a want $A6"; return 1; }
  [ "$bob_b" = "$B6" ] || { log "FAIL: cacheB bob allowed_ip=$bob_b want $B6"; return 1; }
  [ "$alice_b" = "$A6" ] || { log "FAIL: cacheB alice allowed_ip=$alice_b want $A6"; return 1; }
  [ "$A6" != "$B6" ] || { log "FAIL: allocated addresses are not unique"; return 1; }

  local ok=0
  for _ in $(seq 1 60); do
    if dcsh 'ip netns exec wgsrv wg show woobeat-srv allowed-ips' 2>/dev/null \
      | grep -q "fd00:191::2/128" \
      && dcsh 'ip netns exec wgsrv wg show woobeat-srv allowed-ips' 2>/dev/null \
      | grep -q "fd00:191::3/128"; then
      ok=1
      break
    fi
    sleep 0.25
  done
  log "=== wg show woobeat-srv allowed-ips (wgsrv) ==="
  dcsh 'ip netns exec wgsrv wg show woobeat-srv allowed-ips' | tee -a "$LOG"
  [ "$ok" -eq 1 ] || { log "FAIL: wgsrv allowed-ips missing v6 /128 host routes"; return 1; }

  log "clientA_ip6=$(dcsh 'ip -6 -o addr show dev woobeat | awk "{print \$4}"')"
  log "clientB_ip6=$(dcsh 'ip netns exec clientb ip -6 -o addr show dev woobeat | awk "{print \$4}"')"
  dcsh 'ip -6 -o addr show dev woobeat' | grep -q "$A6/64" \
    || { log "FAIL: client A tunnel lacks $A6/64"; return 1; }
  dcsh 'ip netns exec clientb ip -6 -o addr show dev woobeat' | grep -q "$B6/64" \
    || { log "FAIL: client B tunnel lacks $B6/64"; return 1; }

  log "pool6_allocations=$A6,$B6 snapshot_v6=ok wg_allowed_ips=/128"
  return 0
}

wait_ping6() {
  local ns=$1 target=$2 name=$3
  local ok=0
  for _ in $(seq 1 80); do
    if [ -n "$ns" ]; then
      dcsh "ip netns exec $ns ping -6 -c 1 -W 1 $target >/dev/null 2>&1" && { ok=1; break; }
    else
      dcsh "ping -6 -c 1 -W 1 $target >/dev/null 2>&1" && { ok=1; break; }
    fi
    sleep 0.25
  done
  if [ "$ok" -ne 1 ]; then
    log "FAIL: ping6 $name -> $target did not succeed"
    if [ -n "$ns" ]; then
      log "=== ping6 $name -> $target ==="
      dcsh "ip netns exec $ns ping -6 -c 2 -W 2 $target 2>&1" | tee -a "$LOG" || true
    else
      log "=== ping6 $name -> $target ==="
      dcsh "ping -6 -c 2 -W 2 $target 2>&1" | tee -a "$LOG" || true
    fi
    return 1
  fi
  return 0
}

stage_ping6() {
  log "===== ping6 start ====="
  wait_ping6 "" "$SRV6" "clientA" || return 1
  wait_ping6 clientb "$SRV6" "clientB" || return 1

  local out
  out=$(dcsh "ping -6 -c 2 -W 2 $SRV6 2>&1" || true)
  log "=== ping6 clientA -> srv tunnel $SRV6 ==="
  printf '%s\n' "$out" | tee -a "$LOG"
  printf '%s\n' "$out" | grep -q ' 0% packet loss' \
    || { log "FAIL: clientA ping6 to srv tunnel lost packets"; return 1; }

  local before_a_to_b after_a_to_b before_b_to_a after_b_to_a rc out_b
  before_a_to_b=$(v6_drop_counter "$A6" "$B6")
  out=$(dcsh "ping -6 -c 2 -W 1 $B6 2>&1")
  rc=$?
  after_a_to_b=$(v6_drop_counter "$A6" "$B6")
  log "=== ping6 clientA -> clientB $B6 (must fail, hub-spoke drop) ==="
  printf '%s\n' "$out" | tee -a "$LOG"
  log "isolation_a_to_b_rc=$rc drop_counter=$before_a_to_b->$after_a_to_b"
  [ "$rc" -ne 0 ] || { log "FAIL: clientA ping6 to clientB unexpectedly succeeded"; return 1; }
  [ "$after_a_to_b" -gt "$before_a_to_b" ] \
    || { log "FAIL: clientA->clientB v6 drop counter did not increase"; return 1; }

  before_b_to_a=$(v6_drop_counter "$B6" "$A6")
  out_b=$(dcsh "ip netns exec clientb ping -6 -c 2 -W 1 $A6 2>&1")
  rc=$?
  after_b_to_a=$(v6_drop_counter "$B6" "$A6")
  log "=== ping6 clientB -> clientA $A6 (must fail, hub-spoke drop) ==="
  printf '%s\n' "$out_b" | tee -a "$LOG"
  log "isolation_b_to_a_rc=$rc drop_counter=$before_b_to_a->$after_b_to_a"
  [ "$rc" -ne 0 ] || { log "FAIL: clientB ping6 to clientA unexpectedly succeeded"; return 1; }
  [ "$after_b_to_a" -gt "$before_b_to_a" ] \
    || { log "FAIL: clientB->clientA v6 drop counter did not increase"; return 1; }

  log "=== nft table inet woobeat_srv (wgsrv) ==="
  dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' | tee -a "$LOG"
  log "ping6_tunnel=ok isolation=drop"
  return 0
}

stage_dns6() {
  log "===== dns6 start ====="
  sleep 0.5
  local udp_listen tcp_listen
  udp_listen=$(dcsh 'ip netns exec wgsrv ss -lnup' || true)
  tcp_listen=$(dcsh 'ip netns exec wgsrv ss -lntp' || true)
  log "=== srv dns listeners (bracketed v6) ==="
  printf '%s\n' "$udp_listen" | grep -E ':53|State' | tee -a "$LOG" || true
  printf '%s\n' "$tcp_listen" | grep -E ':53|State' | tee -a "$LOG" || true
  printf '%s\n' "$udp_listen" | grep -q '\[fd00:191::1\]:53' \
    || { log "FAIL: authoritative DNS UDP listen missing [fd00:191::1]:53"; return 1; }
  printf '%s\n' "$tcp_listen" | grep -q '\[fd00:191::1\]:53' \
    || { log "FAIL: authoritative DNS TCP listen missing [fd00:191::1]:53"; return 1; }

  local a_answer b_answer b_tcp
  local ok=0
  for _ in $(seq 1 60); do
    a_answer=$(dcsh "dig +time=3 +tries=1 +short @$SRV6 alice.woobeat AAAA" 2>/dev/null || true)
    b_answer=$(dcsh "dig +time=3 +tries=1 +short @$SRV6 bob.woobeat AAAA" 2>/dev/null || true)
    if [ "$a_answer" = "$A6" ] && [ "$b_answer" = "$B6" ]; then
      ok=1
      break
    fi
    sleep 0.25
  done
  log "=== dig from clientA via tunnel DNS [$SRV6]:53 ==="
  dcsh "dig +time=3 +tries=1 @$SRV6 bob.woobeat AAAA" 2>&1 | tee -a "$LOG" || true
  b_tcp=$(dcsh "dig +time=3 +tries=1 +tcp +short @$SRV6 bob.woobeat AAAA" 2>/dev/null || true)
  log "dns6_answers alice_udp=$a_answer bob_udp=$b_answer bob_tcp=$b_tcp"
  [ "$ok" -eq 1 ] || { log "FAIL: AAAA answers wrong (alice=$a_answer want $A6, bob=$b_answer want $B6)"; return 1; }
  [ "$b_tcp" = "$B6" ] || { log "FAIL: TCP AAAA answer wrong ($b_tcp want $B6)"; return 1; }

  log "=== authoritative server listener evidence (ss) ==="
  printf '%s\n' "$udp_listen" | tee -a "$LOG"
  log "dns6=ok bound=[fd00:191::1]:53"
  return 0
}

start_udp6_echo() {
  "$DOCKER_BIN" exec -d "$CT" sh -c 'echo $$ > /root/e2e/udp6.pid; exec ip netns exec upstream python3 /root/e2e/udp6_echo.py > /root/e2e/udp6.log 2>&1'
  for _ in $(seq 1 40); do
    if dcsh 'ip netns exec upstream ss -lnup' 2>/dev/null | grep -q '9090'; then
      return 0
    fi
    sleep 0.25
  done
  log "=== udp6_echo.log ==="
  dc cat /root/e2e/udp6.log 2>/dev/null | tee -a "$LOG" || true
  return 1
}

stage_egress6() {
  log "===== egress6 start ====="
  local fwd6_after state_json nft_srv routes6 rules6 route_dev
  fwd6_after=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv6/conf/all/forwarding')
  log "wgsrv_ipv6_forwarding_after_srv_up=$fwd6_after"
  [ "$fwd6_after" = "1" ] || { log "FAIL: srv did not enable IPv6 forwarding"; return 1; }

  state_json=$(dc cat /tmp/woobeat-server-state.json 2>/dev/null || true)
  log "=== server state /tmp/woobeat-server-state.json ==="
  printf '%s\n' "$state_json" | tee -a "$LOG"
  printf '%s\n' "$state_json" | grep -q '"ipv6_forward_orig":0\|"ipv6_forward_orig": 0' \
    || { log "FAIL: server state missing ipv6_forward_orig 0"; return 1; }

  nft_srv=$(dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' 2>/dev/null || true)
  log "=== srv nft masquerade + ip6 isolation ==="
  printf '%s\n' "$nft_srv" | grep -E 'masquerade|ip6 saddr|oifname' | tee -a "$LOG" || true
  printf '%s\n' "$nft_srv" | grep -q 'oifname "veth-srv" masquerade' \
    || { log "FAIL: srv nft missing veth-srv masquerade"; return 1; }
  printf '%s\n' "$nft_srv" | grep -q 'ip6 saddr' \
    || { log "FAIL: srv nft missing ip6 isolation rules"; return 1; }

  routes6=$(dcsh 'ip -6 route show table 51820' || true)
  rules6=$(dcsh 'ip -6 rule show' || true)
  route_dev=$(dcsh 'ip -6 route show dev woobeat' || true)
  log "=== clientA v6 policy route/rule + extra tunnel route ==="
  log "clientA_ip6_route_table_51820=$routes6"
  printf '%s\n' "$rules6" | grep -E '^518[0-5]:' | tee -a "$LOG" || true
  printf '%s\n' "$route_dev" | tee -a "$LOG" || true
  printf '%s\n' "$routes6" | grep -q 'default dev woobeat' \
    || { log "FAIL: clientA v6 table 51820 missing default dev woobeat"; return 1; }
  printf '%s\n' "$rules6" | grep -q '^5180:' \
    || { log "FAIL: clientA v6 ip rules missing pref 5180"; return 1; }
  printf '%s\n' "$route_dev" | grep -qE "^$EXT6(/128)? " \
    || { log "FAIL: clientA tunnel route missing $EXT6/128"; return 1; }

  start_udp6_echo || { log "FAIL: upstream udp6 echo did not start"; return 1; }

  local ok=0
  for _ in $(seq 1 80); do
    if dcsh "ping -6 -c 1 -W 1 $EXT6 >/dev/null 2>&1"; then
      ok=1
      break
    fi
    sleep 0.25
  done
  local out
  out=$(dcsh "ping -6 -c 2 -W 2 $EXT6 2>&1" || true)
  log "=== ping6 clientA -> external ULA $EXT6 via srv ==="
  printf '%s\n' "$out" | tee -a "$LOG"
  [ "$ok" -eq 1 ] || { log "FAIL: clientA ping6 to external $EXT6 failed"; return 1; }
  printf '%s\n' "$out" | grep -q ' 0% packet loss' \
    || { log "FAIL: clientA ping6 to external $EXT6 lost packets"; return 1; }

  local observed_src
  observed_src=$(dc python3 /root/e2e/udp6_probe.py "$EXT6" 9090 2>&1 || true)
  log "=== upstream SNAT source observation ==="
  log "udp6_echo_observed_source=$observed_src"
  [ "$observed_src" = "fd00:99::2" ] \
    || { log "FAIL: external target observed source=$observed_src want server egress fd00:99::2"; return 1; }

  log "egress6=ok ip6_forward=1 masquerade=fd00:99::2"
  return 0
}

check_netns_cleanup() {
  local ns=$1 label=$2 rc=0
  local cmd_prefix=""
  if [ -n "$ns" ]; then cmd_prefix="ip netns exec $ns "; fi

  local r6 r4 rule6 rule4
  r6=$(dcsh "${cmd_prefix}ip -6 route show table 51820" 2>/dev/null || true)
  r4=$(dcsh "${cmd_prefix}ip route show table 51820" 2>/dev/null || true)
  rule6=$(dcsh "${cmd_prefix}ip -6 rule show" 2>/dev/null || true)
  rule4=$(dcsh "${cmd_prefix}ip rule show" 2>/dev/null || true)
  log "=== $label cleanup routes/rules table 51820 ==="
  log "$label ip -6 route table 51820: [$(printf '%s' "$r6" | tr '\n' ';')]"
  log "$label ip route table 51820: [$(printf '%s' "$r4" | tr '\n' ';')]"
  log "$label ip -6 rule 518x: [$(printf '%s\n' "$rule6" | grep -E '^518[0-5]:' | tr '\n' ';')]"
  log "$label ip rule 518x: [$(printf '%s\n' "$rule4" | grep -E '^518[0-5]:' | tr '\n' ';')]"

  blank "$r6" || { log "FAIL: $label residual v6 route in table 51820"; rc=1; }
  blank "$r4" || { log "FAIL: $label residual v4 route in table 51820"; rc=1; }
  if printf '%s\n' "$rule6" | grep -qE '^518[0-5]:'; then
    log "FAIL: $label residual v6 ip rule (pref 5180-5185)"; rc=1
  fi
  if printf '%s\n' "$rule4" | grep -qE '^518[0-5]:'; then
    log "FAIL: $label residual v4 ip rule (pref 5180-5185)"; rc=1
  fi
  return "$rc"
}

check_cleanup() {
  local rc=0

  local fwd6_after
  fwd6_after=$(dcsh 'ip netns exec wgsrv cat /proc/sys/net/ipv6/conf/all/forwarding' 2>/dev/null || true)
  log "wgsrv_ipv6_forwarding_after_stop=$fwd6_after"
  [ "$fwd6_after" = "0" ] || { log "FAIL: wgsrv IPv6 forwarding not restored to 0"; rc=1; }

  if dc ip link show woobeat >/dev/null 2>&1; then log "FAIL: root woobeat link remains"; rc=1; fi
  if dcsh 'ip netns exec clientb ip link show woobeat' >/dev/null 2>&1; then log "FAIL: clientb woobeat link remains"; rc=1; fi
  if dcsh 'ip netns exec wgsrv ip link show woobeat-srv' >/dev/null 2>&1; then log "FAIL: wgsrv woobeat-srv link remains"; rc=1; fi

  if dcsh 'nft list table inet woobeat' >/dev/null 2>&1; then log "FAIL: root nft table inet woobeat remains"; rc=1; fi
  if dcsh 'ip netns exec clientb nft list table inet woobeat' >/dev/null 2>&1; then log "FAIL: clientb nft table inet woobeat remains"; rc=1; fi
  if dcsh 'ip netns exec wgsrv nft list table inet woobeat_srv' >/dev/null 2>&1; then log "FAIL: wgsrv nft table inet woobeat_srv remains"; rc=1; fi

  check_netns_cleanup "" root || rc=1
  check_netns_cleanup clientb clientb || rc=1
  check_netns_cleanup wgsrv wgsrv || rc=1

  if dcsh 'test -e /tmp/woobeat-state.json || test -e /tmp/woobeat-server-state.json'; then
    log "FAIL: state file still exists after teardown"
    dcsh 'ls -l /tmp/woobeat-state.json /tmp/woobeat-server-state.json 2>/dev/null || true' | tee -a "$LOG"
    rc=1
  fi
  if dcsh 'pgrep -x wooctl >/dev/null'; then
    log "FAIL: wooctl process still running after teardown"
    dcsh 'pgrep -a -x wooctl' | tee -a "$LOG" || true
    rc=1
  fi
  if [ "$rc" -eq 0 ]; then
    log "cleanup_checks=links_absent nft_absent routes_absent rules_absent state_absent procs_absent forward6_restored"
  fi
  return "$rc"
}

log "=== workspace status ==="
if [ -f "$REPO/scripts/server-coord-e2e-linux.sh" ]; then
  log "coord_skeleton=scripts/server-coord-e2e-linux.sh"
else
  log "coord_skeleton=notebook-copy (mounted scripts/ has no coord script)"
fi

TOPOLOGY_OK=0
if setup_topology; then TOPOLOGY_OK=1; fi

if [ "$TOPOLOGY_OK" -eq 1 ]; then
  if stage_pool6; then POOL6_STATUS=ok; else POOL6_STATUS=FAIL; log "FAIL: pool6 stage failed"; fi
  if [ "$POOL6_STATUS" = ok ]; then
    if stage_ping6; then PING6_STATUS=ok; else PING6_STATUS=FAIL; log "FAIL: ping6 stage failed"; fi
    if stage_dns6; then DNS6_STATUS=ok; else DNS6_STATUS=FAIL; log "FAIL: dns6 stage failed"; fi
    if stage_egress6; then EGRESS6_STATUS=ok; else EGRESS6_STATUS=FAIL; log "FAIL: egress6 stage failed"; fi
  else
    PING6_STATUS=FAIL
    DNS6_STATUS=FAIL
    EGRESS6_STATUS=FAIL
    log "FAIL: ping6/dns6/egress6 skipped because pool6 failed"
  fi
else
  POOL6_STATUS=FAIL
  PING6_STATUS=FAIL
  DNS6_STATUS=FAIL
  EGRESS6_STATUS=FAIL
fi

# Teardown services in reverse order, then verify no leftovers.
SERVICES_OK=1
stop_if_running clientB /root/e2e/cliB.pid || SERVICES_OK=0
stop_if_running clientA /root/e2e/cliA.pid || SERVICES_OK=0
stop_if_running server /root/e2e/srv.pid || SERVICES_OK=0

if [ "$TOPOLOGY_OK" -eq 1 ]; then
  log "=== client/server logs (teardown) ==="
  for lf in /root/e2e/cliB.log /root/e2e/cliA.log /root/e2e/srv.log; do
    log "--- $lf ---"
    dc cat "$lf" 2>/dev/null | tee -a "$LOG" || true
  done
  if [ "$SERVICES_OK" -eq 1 ]; then
    dcsh 'grep -q "wooctl: interface woobeat down" /root/e2e/cliB.log' || { log "FAIL: clientB missing down line"; SERVICES_OK=0; }
    dcsh 'grep -q "wooctl: interface woobeat down" /root/e2e/cliA.log' || { log "FAIL: clientA missing down line"; SERVICES_OK=0; }
    dcsh 'grep -q "wooctl: interface woobeat-srv down" /root/e2e/srv.log' || { log "FAIL: server missing down line"; SERVICES_OK=0; }
  fi
  if [ "$SERVICES_OK" -eq 1 ] && check_cleanup; then
    CLEANUP_STATUS=ok
  else
    CLEANUP_STATUS=FAIL
    log "FAIL: cleanup checks failed"
  fi
else
  CLEANUP_STATUS=FAIL
  log "FAIL: cleanup not verified because topology setup failed"
fi

log "=== exact-name container teardown ==="
"$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
leftover=$("$DOCKER_BIN" ps -a --format '{{.Names}}' 2>/dev/null | grep -Fx "$CT" || true)
if [ -z "$leftover" ]; then
  TEARDOWN_STATUS=clean
  log "teardown_container_absent=yes container=$CT"
else
  TEARDOWN_STATUS=FAIL
  log "teardown_container_absent=no container=$CT"
fi

if [ "$POOL6_STATUS" = ok ] && [ "$PING6_STATUS" = ok ] && [ "$DNS6_STATUS" = ok ] \
  && [ "$EGRESS6_STATUS" = ok ] && [ "$LINUX_TESTS_STATUS" = ok ] \
  && [ "$CLEANUP_STATUS" = ok ] && [ "$TEARDOWN_STATUS" = clean ]; then
  log "server-m2w5-e2e: PASS pool6=ok ping6=ok dns6=ok egress6=ok linux-tests=ok cleanup=ok teardown=clean"
  exit 0
fi
log "server-m2w5-e2e: FAIL pool6=$POOL6_STATUS ping6=$PING6_STATUS dns6=$DNS6_STATUS egress6=$EGRESS6_STATUS linux-tests=$LINUX_TESTS_STATUS cleanup=$CLEANUP_STATUS teardown=$TEARDOWN_STATUS"
exit 1
