#!/usr/bin/env bash
# Inner precheck (inside privileged linux container). nsA 10.77.0.1/24 -- nsB 10.77.0.2/24 + alias 10.77.0.22/24.
# Both: labctl up kernel static. Phase1: delete B primary addr, hot-update A endpoint to alias
# via wgctrl ConfigureDevice UpdateOnly (kernelPeerConfigs shape), ping. Phase2: restart B
# (fresh device) - fresh handshake to hot-updated endpoint must advance latest-handshake + ping.
set -u
LAB=/root/labctl
HOT=/root/hotupdate
W=/root/pre
mkdir -p "$W"
RESULT="$W/result.txt"
: > "$RESULT"
say(){ echo "$@" | tee -a "$RESULT"; }
say "== env =="
uname -a || true
ip -V 2>&1 | head -1 || true
wg --version 2>&1 | head -1 || true
if ip link add wgprobe type wireguard 2>"$W/probe.err"; then say "kernel_wireguard=available"; ip link del wgprobe; else say "kernel_wireguard=UNAVAILABLE"; cat "$W/probe.err"; echo "VERDICT BLOCKED"; exit 4; fi
say "== keys =="
wg genkey > "$W/a.key"; wg pubkey < "$W/a.key" > "$W/a.pub"
wg genkey > "$W/b.key"; wg pubkey < "$W/b.key" > "$W/b.pub"
APUB=$(cat "$W/a.pub"); BPUB=$(cat "$W/b.pub")
say "a_pub=$APUB"; say "b_pub=$BPUB"
say "== topology =="
ip netns add nsA 2>/dev/null || true
ip netns add nsB 2>/dev/null || true
ip -n nsA link set lo up; ip -n nsB link set lo up
ip link add veth-a type veth peer name veth-b 2>/dev/null || true
ip link set veth-a netns nsA; ip link set veth-b netns nsB
ip -n nsA addr add 10.77.0.1/24 dev veth-a; ip -n nsA link set veth-a up
ip -n nsB addr add 10.77.0.2/24 dev veth-b; ip -n nsB addr add 10.77.0.22/32 dev veth-b; ip -n nsB link set veth-b up
for ns in nsA nsB; do ip netns exec $ns sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true; done
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
ip netns exec nsA ping -c1 -W2 10.77.0.2 >/dev/null 2>&1 && say "outer_ping_pre=ok" || say "outer_ping_pre=fail"
ip netns exec nsA ping -c1 -W2 10.77.0.22 >/dev/null 2>&1 && say "outer_ping_alias_pre=ok" || say "outer_ping_alias_pre=FAIL"
say "== configs (static) =="
cat > "$W/cfgA.yaml" <<EOF
interface:
  addresses: [10.88.0.2/32]
  private-key: $(cat $W/a.key)
  listen-port: 51831
  carrier: kernel
  mtu: 1420
peers:
  - public-key: $BPUB
    endpoint: 10.77.0.2:51832
    allowed-ips: [10.88.0.3/32]
    keepalive: 25
EOF
cat > "$W/cfgB.yaml" <<EOF
interface:
  addresses: [10.88.0.3/32]
  private-key: $(cat $W/b.key)
  listen-port: 51832
  carrier: kernel
  mtu: 1420
peers:
  - public-key: $APUB
    endpoint: 10.77.0.1:51831
    allowed-ips: [10.88.0.2/32]
    keepalive: 25
EOF
chmod 600 "$W/cfgA.yaml" "$W/cfgB.yaml"
PIDA=""; PIDB=""
start_side() { ip netns exec "$1" "$LAB" up -c "$2" > "$3" 2>&1 & LASTPID=$!; }
start_side nsA "$W/cfgA.yaml" "$W/upA.log"; PIDA=$LASTPID
start_side nsB "$W/cfgB.yaml" "$W/upB.log"; PIDB=$LASTPID
say "pids a=$PIDA b=$PIDB"
cleanup(){
  [ -n "$PIDA" ] && kill "$PIDA" 2>/dev/null
  [ -n "$PIDB" ] && kill "$PIDB" 2>/dev/null
  sleep 2
  [ -n "$PIDB" ] && kill -9 "$PIDB" 2>/dev/null
  [ -n "$PIDA" ] && kill -9 "$PIDA" 2>/dev/null
  wait 2>/dev/null || true
}
trap cleanup EXIT
for i in $(seq 1 50); do grep -q "interface woobeat up" "$W/upA.log" 2>/dev/null && grep -q "interface woobeat up" "$W/upB.log" 2>/dev/null && break; sleep 0.2; done
say "--- upA.log ---"; cat "$W/upA.log" || true
say "--- upB.log ---"; cat "$W/upB.log" || true
grep -q "carrier kernel" "$W/upA.log" && say "carrierA=kernel" || say "carrierA=NOT-kernel"
grep -q "carrier kernel" "$W/upB.log" && say "carrierB=kernel" || say "carrierB=NOT-kernel"
say "== initial handshake + ping =="
HSOK=0
for i in $(seq 1 40); do if ip netns exec nsA ping -c1 -W2 10.88.0.3 >/dev/null 2>&1; then HSOK=1; break; fi; sleep 0.5; done
say "ping_initial=$HSOK"
say "--- wg show A (initial) ---"; ip netns exec nsA wg show woobeat 2>&1 || true
say "--- wg show B (initial) ---"; ip netns exec nsB wg show woobeat 2>&1 || true
HS_A_PRE=$(ip netns exec nsA wg show woobeat latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
say "hs_a_pre=$HS_A_PRE"
if [ "$HSOK" != 1 ] || [ -z "$HS_A_PRE" ] || [ "$HS_A_PRE" = 0 ]; then say "VERDICT FAIL (initial tunnel never came up)"; exit 1; fi
say "== break old endpoint (delete B primary outer addr) =="
ip -n nsB addr del 10.77.0.2/24 dev veth-b
ip -n nsB route add 10.77.0.0/24 dev veth-b
ip netns exec nsA ping -c1 -W2 10.77.0.22 >/dev/null 2>&1 && say "outer_ping_alias_after_break=ok" || say "outer_ping_alias_after_break=FAIL"
sleep 3
ip netns exec nsA ping -c2 -W1 10.88.0.3 2>&1 | tail -2 || true
say "--- wg show A (broken) ---"; ip netns exec nsA wg show woobeat 2>&1 || true
say "== phase1: hot update in A -> 10.77.0.22:51832 =="
say "path=wgctrl ConfigureDevice UpdateOnly+ReplaceAllowedIPs (kernelPeerConfigs shape via carrier.UpdatePeers)"
ip netns exec nsA "$HOT" woobeat "$BPUB" 10.77.0.22:51832 10.88.0.3/32 2>&1 | tee -a "$RESULT" || say "hotupdate_exit=FAIL"
say "--- wg show A (after hotupdate) ---"; ip netns exec nsA wg show woobeat 2>&1 || true
EP_LINE=$(ip netns exec nsA wg show woobeat endpoints 2>/dev/null | awk '{print $2}')
say "endpoint_a_after=$EP_LINE"
sleep 1
PING1=0
for i in $(seq 1 40); do if ip netns exec nsA ping -c1 -W2 10.88.0.3 >/dev/null 2>&1; then PING1=1; break; fi; sleep 0.5; done
say "ping_phase1=$PING1"
HS_A_P1=$(ip netns exec nsA wg show woobeat latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
say "hs_a_phase1=$HS_A_P1"
say "== phase2: restart B (fresh device); fresh handshake to hot-updated endpoint =="
kill "$PIDB" 2>/dev/null; sleep 3; kill -9 "$PIDB" 2>/dev/null; wait "$PIDB" 2>/dev/null || true
sleep 1
start_side nsB "$W/cfgB.yaml" "$W/upB2.log"; PIDB=$LASTPID
for i in $(seq 1 50); do grep -q "interface woobeat up" "$W/upB2.log" 2>/dev/null && break; sleep 0.2; done
cat "$W/upB2.log" || true
PING2=0; HS_A_P2=0
for i in $(seq 1 60); do
  ip netns exec nsA ping -c1 -W2 10.88.0.3 >/dev/null 2>&1 && PING2=1 || true
  HS_A_P2=$(ip netns exec nsA wg show woobeat latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
  if [ "$PING2" = 1 ] && [ -n "$HS_A_P2" ] && [ "$HS_A_P2" -gt "$HS_A_PRE" ] 2>/dev/null; then break; fi
  sleep 0.5
done
say "ping_phase2=$PING2"; say "hs_a_phase2=$HS_A_P2 hs_a_pre=$HS_A_PRE"
say "--- wg show A (final) ---"; ip netns exec nsA wg show woobeat 2>&1 || true
say "--- wg show B (final) ---"; ip netns exec nsB wg show woobeat 2>&1 || true
EP_LINE2=$(ip netns exec nsA wg show woobeat endpoints 2>/dev/null | awk '{print $2}')
say "endpoint_a_final=$EP_LINE2"
PASS=1
[ "$EP_LINE" = "10.77.0.22:51832" ] || PASS=0
[ "$PING1" = 1 ] || PASS=0
[ "$PING2" = 1 ] || PASS=0
[ -n "$HS_A_P2" ] && [ "$HS_A_P2" -gt "$HS_A_PRE" ] 2>/dev/null || PASS=0
HS_A_FINAL=$(ip netns exec nsA wg show woebeat latest-handshakes 2>/dev/null | awk '{print $2}' | head -1)
say "hs_a_final=$HS_A_FINAL"
if [ "$PASS" = 1 ]; then say "VERDICT PASS"; exit 0; else say "VERDICT FAIL endpoint=$EP_LINE ping1=$PING1 ping2=$PING2 hs_pre=$HS_A_PRE hs_final=$HS_A_FINAL"; exit 1; fi
