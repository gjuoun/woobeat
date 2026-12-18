#!/usr/bin/env bash
# server-m3w4-n100-isolation-e2e-linux.sh - M3-W4 acceptance: N=100 peer isolation
# with the named-set server nft rendering (W4 lane A).
#
# One disposable Linux container (ubuntu:24.04, kernel WireGuard):
#   root    : client alice (labctl up, kernel carrier) + probes
#   wgsrv   : labctl srv (kernel carrier, egress veth-srv), 100 peers
#             (alice, bob, 98 dummy peers)
#   clientb : client bob (labctl up in netns)
#
# Checks:
#   1. server comes up with 100 peers (named-set nft table loads)
#   2. alice and bob each ping the server tunnel IP 10.191.0.1
#   3. alice<->bob ping fails (hub-spoke isolation) and the isolation drop
#      counter rises
#   4. drop-rule count in the server table is O(1) (1 per non-empty family),
#      wb_peers_v4 holds all 100 peer prefixes
set -uo pipefail

DOCKER_BIN=${DOCKER_BIN:-docker}
REPO=${LAB_REPO:-$PWD}
CT=${CT:-woobeat-m3w4-e2e}
IMG=ubuntu:24.04
WORK=${WORK:-/tmp/jun/server-m3w4-e2e}
LOG=$WORK/server-m3w4-e2e-linux.log
BIN=$WORK/labctl-linux-arm64
NPEERS=100
SRV_TUN=10.191.0.1
AIP=10.191.0.2
BIP=10.191.0.3

mkdir -p "$WORK"
: > "$LOG"

log() { printf '%s\n' "$*" | tee -a "$LOG"; }
dc() { "$DOCKER_BIN" exec "$CT" "$@"; }
dcsh() { "$DOCKER_BIN" exec "$CT" sh -c "$1"; }
dcshi() { "$DOCKER_BIN" exec -i "$CT" sh -c "$1"; }
blocked() { log "blocked: $1"; exit 4; }
fail() { log "FAIL: $1"; exit 1; }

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
"$DOCKER_BIN" info >/dev/null 2>&1 || blocked "$DOCKER_BIN daemon unavailable"

RT_NAME=$(basename "$DOCKER_BIN")
RT_VERSION=$("$DOCKER_BIN" version 2>/dev/null | sed -n 's/^Server Version:[[:space:]]*//p' | head -1 || true)
[ -n "$RT_VERSION" ] || RT_VERSION=$("$DOCKER_BIN" --version 2>/dev/null || true)
log "runtime=$RT_NAME version=$RT_VERSION repo=$REPO"

cleanup() { "$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true; }
trap cleanup EXIT

(cd "$REPO" && GOOS=linux GOARCH=arm64 go build -o "$BIN" ./cmd/labctl) \
  || blocked "go build labctl failed"

"$DOCKER_BIN" rm -f "$CT" >/dev/null 2>&1 || true
"$DOCKER_BIN" run -d --name "$CT" --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
  "$IMG" sleep 1200 >/dev/null || blocked "container start failed"
dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 wireguard-tools iputils-ping nftables >/dev/null 2>&1' \
  || blocked "apt install failed"
dcsh 'ip link add wgprobe type wireguard && ip link del wgprobe' >/dev/null 2>&1 \
  || blocked "kernel wireguard module unavailable"
log "container_kernel=$(dc uname -a)"
dcsh 'mkdir -p /root/e2e'
"$DOCKER_BIN" cp "$BIN" "$CT:/root/e2e/labctl" >/dev/null
dcsh 'chmod +x /root/e2e/labctl'

dcshi 'sh -s' <<'EOS'
set -e
umask 077
cd /root/e2e
wg genkey > srv.key; wg pubkey < srv.key > srv.pub
wg genkey > cli.key; wg pubkey < cli.key > cli.pub
wg genkey > bob.key; wg pubkey < bob.key > bob.pub
for i in $(seq 1 98); do wg genkey | wg pubkey > "peer$i.pub"; done
echo keys_ok
EOS
[ "$?" -eq 0 ] || fail "key generation failed"

SPUB=$(dc cat /root/e2e/srv.pub | tr -d '\r\n ')
APUB=$(dc cat /root/e2e/cli.pub | tr -d '\r\n ')
BPUB=$(dc cat /root/e2e/bob.pub | tr -d '\r\n ')
[ -n "$SPUB" ] && [ -n "$APUB" ] && [ -n "$BPUB" ] || fail "empty pubkey"

{
  printf 'mode: server\n'
  printf 'interface:\n'
  printf '  addresses: [%s/24]\n' "$SRV_TUN"
  printf '  private-key: !command "cat /root/e2e/srv.key"\n'
  printf '  listen-port: 51820\n'
  printf '  carrier: kernel\n'
  printf '  mtu: 1420\n'
  printf 'server:\n'
  printf '  egress: veth-srv\n'
  printf '  upstream-dns: ["192.168.99.1:53"]\n'
  printf '  dns-suffix: woobeat\n'
  printf 'peers:\n'
  printf '  - name: alice\n'
  printf '    public-key: %s\n' "$APUB"
  printf '    allowed-ips: [%s/32]\n' "$AIP"
  printf '  - name: bob\n'
  printf '    public-key: %s\n' "$BPUB"
  printf '    allowed-ips: [%s/32]\n' "$BIP"
  i=1
  while [ "$i" -le 98 ]; do
    printf '  - name: peer%03d\n' "$i"
    printf '    public-key: %s\n' "$(dc cat /root/e2e/peer$i.pub | tr -d '\r\n ')"
    printf '    allowed-ips: [10.191.1.%d/32]\n' "$i"
    i=$((i + 1))
  done
} | dcshi 'cat > /root/e2e/srv.yaml && chmod 600 /root/e2e/srv.yaml'
[ "$?" -eq 0 ] || fail "srv.yaml generation failed"

gen_client() { # $1=name $2=ip $3=port
  local name=$1 ip=$2 port=$3
  {
    printf 'interface:\n'
    printf '  addresses: [%s/24]\n' "$ip"
    printf '  private-key: !command "cat /root/e2e/%s.key"\n' "$name"
    printf '  mtu: 1420\n'
    printf '  listen-port: %s\n' "$port"
    printf '  carrier: kernel\n'
    printf 'peers:\n'
    printf '  - public-key: %s\n' "$SPUB"
    printf '    endpoint: 192.168.99.2:51820\n'
    printf '    allowed-ips: [10.191.0.0/24]\n'
    printf '    keepalive: 2\n'
  } | dcshi "cat > /root/e2e/$name.yaml && chmod 600 /root/e2e/$name.yaml"
}
gen_client cli "$AIP" 51821
gen_client bob "$BIP" 51822

dcshi 'sh -s' <<'EOS'
set -e
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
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
echo topo_ok
EOS
[ "$?" -eq 0 ] || fail "topology setup failed"
dcsh 'ip netns exec clientb ping -c 1 -W 2 192.168.99.2 >/dev/null 2>&1' \
  || fail "clientb cannot reach server underlay 192.168.99.2"

"$DOCKER_BIN" exec -d "$CT" sh -c 'ip netns exec wgsrv /root/e2e/labctl srv -c /root/e2e/srv.yaml > /root/e2e/srv.log 2>&1'
for _ in $(seq 1 100); do
  dcsh 'ip -n wgsrv link show woobeat-srv >/dev/null 2>&1' && break
  sleep 0.2
done
dcsh 'ip -n wgsrv link show woobeat-srv >/dev/null 2>&1' || { dc cat /root/e2e/srv.log 2>/dev/null | tee -a "$LOG"; fail "server woobeat-srv interface did not come up"; }
log "server_up=ok iface=woobeat-srv"

"$DOCKER_BIN" exec -d "$CT" sh -c '/root/e2e/labctl up -c /root/e2e/cli.yaml > /root/e2e/cli.log 2>&1'
"$DOCKER_BIN" exec -d "$CT" sh -c 'ip netns exec clientb /root/e2e/labctl up -c /root/e2e/bob.yaml > /root/e2e/bob.log 2>&1'

wait_hs() { # $1=label -> waits for >=2 fresh handshakes on the server iface
  local label=$1 n
  for _ in $(seq 1 80); do
    n=$(dcsh "ip netns exec wgsrv wg show woobeat-srv latest-handshakes 2>/dev/null" | awk -v now="$(dc date +%s)" '{if ($NF > 0 && now - $NF < 20) c++} END {print c+0}')
    [ "$n" -ge 2 ] && return 0
    sleep 0.25
  done
  log "wait_hs $label: handshakes=$n"
  dc cat /root/e2e/srv.log 2>/dev/null | tail -20 | tee -a "$LOG"
  dc cat /root/e2e/cli.log 2>/dev/null | tail -10 | tee -a "$LOG"
  dc cat /root/e2e/bob.log 2>/dev/null | tail -10 | tee -a "$LOG"
  return 1
}
wait_hs both || fail "tunnel handshakes did not appear for alice+bob"

ping_ok() { # $1=root|clientb $2=target
  if [ "$1" = root ]; then dc ping -c 2 -W 2 "$2" >/dev/null 2>&1
  else dcsh "ip netns exec $1 ping -c 2 -W 2 $2 >/dev/null 2>&1"; fi
}
ping_fail() { # $1=root|clientb $2=target
  if [ "$1" = root ]; then ! dc ping -c 2 -W 1 "$2" >/dev/null 2>&1
  else ! dcsh "ip netns exec $1 ping -c 2 -W 1 $2 >/dev/null 2>&1"; fi
}

ping_ok root "$SRV_TUN" || fail "alice cannot ping server tunnel $SRV_TUN"
ping_ok clientb "$SRV_TUN" || fail "bob cannot ping server tunnel $SRV_TUN"
log "tunnel_ping=ok alice=ok bob=ok"

srv_drop_sum() {
  dcsh "ip netns exec wgsrv nft list ruleset 2>/dev/null" >/dev/null 2>&1 || true
  dcsh "ip netns exec wgsrv nft list ruleset 2>/dev/null" | awk '/drop/ && /counter/ {for(i=1;i<=NF;i++) if($i=="packets") {s+=$(i+1)}} END {print s+0}'
}
before=$(srv_drop_sum)
ping_fail root "$BIP" || fail "alice->bob ping succeeded (isolation broken)"
ping_fail clientb "$AIP" || fail "bob->alice ping succeeded (isolation broken)"
after=$(srv_drop_sum)
[ "$after" -gt "$before" ] || fail "isolation drop counter did not rise (before=$before after=$after)"
log "isolation=drop a_to_b=blocked b_to_a=blocked drop_counter=$before->$after"

drop_rules=$(dcsh "ip netns exec wgsrv nft list ruleset 2>/dev/null" | grep -c 'drop' || true)
[ "$drop_rules" -ge 1 ] && [ "$drop_rules" -le 2 ] || fail "drop-rule count $drop_rules not O(1) (want 1..2)"
setout=$(dcsh "ip netns exec wgsrv nft list set inet woobeat_srv wb_peers_v4 2>/dev/null")
log "wb_peers_v4 set: $(printf '%s' "$setout" | tr '\n' ' ' | cut -c1-600)"
setelems=$(printf '%s\n' "$setout" | python3 -c '
import sys, re, ipaddress
t = sys.stdin.read()
m = re.search(r"elements\s*=\s*\{(.*?)\}", t, re.S)
if not m:
    print(0); sys.exit(0)
cnt = 0
for tok in m.group(1).replace("\n", " ").split(","):
    tok = tok.strip()
    if not tok:
        continue
    if "-" in tok:
        a, b = [x.strip() for x in tok.split("-", 1)]
        cnt += int(ipaddress.ip_address(b)) - int(ipaddress.ip_address(a)) + 1
    elif "/" in tok:
        cnt += ipaddress.ip_network(tok, strict=False).num_addresses
    else:
        cnt += 1
print(cnt)
')
[ "$setelems" -eq "$NPEERS" ] || fail "wb_peers_v4 covered addresses $setelems != $NPEERS"
log "nft drop_rules=$drop_rules wb_peers_v4_covered=$setelems peers=$NPEERS"

dcsh 'ip netns exec wgsrv nft list ruleset' | tee -a "$LOG" | head -40
log "server-m3w4-e2e: PASS n=$NPEERS isolation=drop drop_rules=$drop_rules set_elements=$setelems counter=$before->$after"
