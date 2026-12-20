# legs.sh - container provisioning, netns topology, leg lifecycle.
# Requires: CT IMG NETNS SRV_LINK CLI_LINK SRV_IP CLI_IP WG_PORT NATIVE_FWMARK
#           RUN_DIR_RAW RAWC

# ---- provisioning -------------------------------------------------------------
provision_container() {
  docker rm -f "$CT" >/dev/null 2>&1 || true
  docker run -d --name "$CT" \
    --cap-add NET_ADMIN --cap-add SYS_ADMIN --cgroupns=private --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv4.conf.all.route_localnet=1 \
    "$IMG" sleep 3600 >/dev/null || blocked "docker run failed"
}

install_tools() {
  dcsh 'apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    iproute2 wireguard-tools iputils-ping iperf3 nftables conntrack python3 >/dev/null 2>&1' \
    || blocked "apt install failed (offline?)"
  dcsh 'ip link add wgprobe type wireguard && ip link del wgprobe' >/dev/null 2>&1 \
    || blocked "no kernel wireguard in container"
}

setup_topology() { # $1=veth_mtu $2=wg_mtu (server side)
  local veth_mtu=$1 wg_mtu=$2
  dcsh "set -e
ip netns del $NETNS 2>/dev/null || true
ip link del veth0 2>/dev/null || true
ip netns add $NETNS
ip link add veth-srv type veth peer name veth0
ip link set veth-srv netns $NETNS
ip addr add $CLI_LINK/24 dev veth0
ip link set veth0 mtu $veth_mtu
ip link set veth0 up
ip route replace default via $SRV_LINK dev veth0
ip -n $NETNS link set lo up
ip -n $NETNS addr add $SRV_LINK/24 dev veth-srv
ip -n $NETNS link set veth-srv mtu $veth_mtu
ip -n $NETNS link set veth-srv up
ip -n $NETNS link add wg0 type wireguard
ip -n $NETNS link set wg0 mtu $wg_mtu
ip -n $NETNS addr add $SRV_IP/24 dev wg0
ip -n $NETNS link set wg0 up
ip netns exec $NETNS wg set wg0 listen-port $WG_PORT private-key /root/m/srv.key peer $CLI_PUB allowed-ips 10.191.0.0/24" \
    || die 1 "topology setup failed"
}

gen_keys() {
  dcsh 'umask 077
wg genkey > /root/m/srv.key; wg pubkey < /root/m/srv.key > /root/m/srv.pub
wg genkey > /root/m/cli.key; wg pubkey < /root/m/cli.key > /root/m/cli.pub'
  SRV_PUB=$(dc cat /root/m/srv.pub | tr -d '[:space:]')
  CLI_PUB=$(dc cat /root/m/cli.pub | tr -d '[:space:]')
}

wait_ping() { # waits until $SRV_IP pingable through whatever client leg is up
  for _ in $(seq 40); do
    dc ping -c 1 -W 2 "$SRV_IP" >/dev/null 2>&1 && return 0
    sleep 0.3
  done
  return 1
}

# wait_tunnel: a leg is only up when traffic to $SRV_IP routes via a wg
# device (never the underlay veth) AND the server side shows a fresh
# handshake. A plain ping is not enough: SRV_IP is assigned in the server
# netns, so the default route via the underlay reaches it locally even
# with wg down. Handshake is read server-side from whichever kernel wg
# interface exists in $NETNS (native legs: wg0; server-coord legs: woobeat-srv)
# because userspace legs have no kernel device to query client-side.
wait_tunnel() {
  local dev hs now age
  for _ in $(seq 40); do
    dev=$(dcsh "ip route get $SRV_IP" 2>/dev/null | awk '/dev/{print $3; exit}')
    if [ -n "$dev" ] && [ "$dev" != "veth0" ]; then
      dc ping -c 1 -W 1 "$SRV_IP" >/dev/null 2>&1 || true
      hs=$(dcsh "ip netns exec $NETNS wg show all latest-handshakes 2>/dev/null" | awk '{print $NF}' | sort -n | tail -1)
      now=$(dcsh 'date +%s' 2>/dev/null)
      if [ -n "$hs" ] && [ -n "$now" ]; then
        age=$((now - hs))
        [ -n "${PERF_WAIT_DEBUG:-}" ] && log "wait_tunnel: dev=$dev hs=$hs now=$now age=$age"
        if [ "$age" -ge 0 ] && [ "$age" -lt 15 ]; then
          return 0
        fi
      fi
    fi
    sleep 0.3
  done
  return 1
}

# ---- woobeat client config ----------------------------------------------------
# gen_lab_yaml <carrier> <mtu> <rules_n>
gen_lab_yaml() {
  local carrier=$1 mtu=$2 rules_n=${3:-0}
  {
    printf 'interface:\n'
    printf '  addresses: [%s/24]\n' "$CLI_IP"
    printf '  private-key: !command "cat /root/m/cli.key"\n'
    printf '  mtu: %s\n' "$mtu"
    printf '  listen-port: 51821\n'
    printf '  carrier: %s\n' "$carrier"
    if [ "$rules_n" -gt 0 ]; then
      printf 'dns:\n'
      printf '  listen: 127.0.0.53:53\n'
      printf '  tunnel-upstream: [%s:53]\n' "$SRV_IP"
      printf '  direct-upstream: [%s:53]\n' "$SRV_LINK"
      printf '  redirect: true\n'
    fi
    printf 'peers:\n'
    printf '  - public-key: %s\n' "$SRV_PUB"
    printf '    endpoint: %s:%s\n' "$SRV_LINK" "$WG_PORT"
    if [ "$rules_n" -gt 0 ]; then
      printf '    allowed-ips: [0.0.0.0/0]\n'
    else
      printf '    allowed-ips: [10.191.0.0/24]\n'
    fi
    printf '    keepalive: 2\n'
    if [ "$rules_n" -gt 0 ]; then
      printf 'rules:\n'
      local i=1
      while [ "$i" -le "$rules_n" ]; do
        printf '  - match:\n'
        printf '      domain: ["*.bench-%03d.example.com"]\n' "$i"
        printf '    action: tunnel\n'
        i=$((i + 1))
      done
    fi
  } | dcshi 'cat > /root/m/lab.yaml && chmod 600 /root/m/lab.yaml'
}

# ---- leg lifecycle --------------------------------------------------------------
# Leg ids:
#   koff      = woobeat carrier:kernel rules-off (candidate binary)
#   kon<N>    = woobeat carrier:kernel rules-on with N domain rules + DNS bundle
#   wu        = woobeat carrier:userspace (candidate binary)
#   wu-base   = woobeat carrier:userspace (baseline binary)
#   knat      = native kernel wireguard.ko client (fwmark $NATIVE_FWMARK)
#   aa-<leg>  = A/A control: repeats the named leg with the same binary
#   srvN      = L5 only: woobeat server with N peers (handled by suites.sh)

resolve_leg() { # echoes "type|binary|rules_n" for a leg id
  local leg=$1
  case "$leg" in
    aa-*) resolve_leg "${leg#aa-}"; return ;;
    koff)      echo "koff|cand|0" ;;
    kon*)      echo "kon|cand|${leg#kon}" ;;
    wu)        echo "wu|cand|0" ;;
    wu-base)   echo "wu|base|0" ;;
    knat)      echo "knat|none|0" ;;
    *) echo "unknown|none|0" ;;
  esac
}

# Env flags for docker exec -d (values are controlled numbers / host:port).
# pprof is injected for every labctl leg; knobs apply to woobeat userspace only.
leg_pprof_env_flags() { # $1=leg
  local spec type
  spec=$(resolve_leg "$1"); type=${spec%%|*}
  if [ "${PPROF_ENABLED:-0}" = "1" ] && [ "$type" != "knat" ] && [ "$type" != "unknown" ]; then
    printf ' -e WOOBEAT_PPROF_ADDR=%s' "$PPROF_ADDR"
  fi
  return 0
}
leg_knob_env_flags() {
  if [ -n "${LEG_KNOB_DRAIN:-}" ]; then printf ' -e WOOBEAT_TUN_DRAIN=%s' "$LEG_KNOB_DRAIN"; fi
  if [ -n "${LEG_KNOB_GRO:-}" ]; then printf ' -e WOOBEAT_UDP_GRO=%s' "$LEG_KNOB_GRO"; fi
  if [ -n "${LEG_KNOB_GSO:-}" ]; then printf ' -e WOOBEAT_UDP_GSO=%s' "$LEG_KNOB_GSO"; fi
  return 0
}

leg_pipeline_env_flags() {
  if [ -n "${WOOBEAT_WG_SEND_PIPELINE:-}" ]; then printf ' -e WOOBEAT_WG_SEND_PIPELINE=%s' "$WOOBEAT_WG_SEND_PIPELINE"; fi
  return 0
}

leg_dns_cache_flags() {
  printf ' -e WOOBEAT_DNS_CACHE=%s' "${CACHE_ENV:-1}"
  return 0
}

leg_start() { # $1=leg_id $2=wg_mtu ; sets LEG_PROC
  local leg=$1 mtu=$2 spec type bin rules_n rest env_flags
  spec=$(resolve_leg "$leg"); type=${spec%%|*}; rest=${spec#*|}; bin=${rest%%|*}; rules_n=${rest##*|}
  LEG_PROC=""
  case "$type" in
    koff|kon)
      gen_lab_yaml kernel "$mtu" "$rules_n"
      env_flags=$(leg_pprof_env_flags "$leg")
      docker exec -d $env_flags "$CT" sh -c "/root/m/labctl-cand up -c /root/m/lab.yaml > /root/m/up-$leg.log 2>&1"
      LEG_PROC="labctl-cand"
      ;;
    wu)
      gen_lab_yaml userspace "$mtu" 0
      env_flags="$(leg_pprof_env_flags "$leg")$(leg_knob_env_flags)$(leg_pipeline_env_flags)"
      docker exec -d $env_flags "$CT" sh -c "/root/m/labctl-$bin up -c /root/m/lab.yaml > /root/m/up-$leg.log 2>&1"
      LEG_PROC="labctl-$bin"
      ;;
    knat)
      dcsh "ip link del wgcli 2>/dev/null || true
ip link add wgcli type wireguard
ip link set wgcli mtu $mtu
ip addr add $CLI_IP/24 dev wgcli
ip link set wgcli up
wg set wgcli listen-port 51821 fwmark $NATIVE_FWMARK private-key /root/m/cli.key \
  peer $SRV_PUB endpoint $SRV_LINK:$WG_PORT allowed-ips 10.191.0.0/24 persistent-keepalive 2"
      ;;
    *) die 2 "unknown leg type: $leg" ;;
  esac
  wait_tunnel || {
    log "FAIL: leg $leg tunnel to $SRV_IP not established (route/handshake)"
    dcsh "cat /root/m/up-$leg.log 2>/dev/null || true"
    die 1 "leg $leg failed to come up"
  }
}

leg_stop() { # $1=leg_id
  local spec type bin rest
  spec=$(resolve_leg "$1"); type=${spec%%|*}; rest=${spec#*|}; bin=${rest%%|*}
  case "$type" in
    koff|kon|wu)
      dcsh "pkill -INT -x labctl-$bin 2>/dev/null || true"
      for _ in $(seq 30); do
        dcsh "pgrep -x labctl-$bin >/dev/null" || break
        sleep 0.2
      done
      dcsh "pkill -TERM -x labctl-$bin 2>/dev/null || true"
      sleep 0.3 ;;
    knat)
      dcsh 'ip link del wgcli 2>/dev/null || true' ;;
  esac
}

# ---- txqueuelen arm plumbing (LEG_TXQ_{VETH,TUN,SRV}; 0 = leave default) --------
leg_txq_read() { dcsh "ip -o link show dev $1 2>/dev/null | grep -o 'qlen [0-9]*' | head -1 | awk '{print \$2}'" 2>/dev/null || true; }
leg_txq_read_ns() { dcsh "ip -n $NETNS -o link show dev $1 2>/dev/null | grep -o 'qlen [0-9]*' | head -1 | awk '{print \$2}'" 2>/dev/null || true; }
leg_txq_apply() { # $1=leg_id $2=tag
  local leg=$1 tag=$2 type
  type=$(resolve_leg "$leg"); type=${type%%|*}
  if [ "${LEG_TXQ_VETH:-0}" != "0" ]; then
    dcsh "ip link set dev veth0 txqueuelen ${LEG_TXQ_VETH}" || true
  fi
  if [ "${LEG_TXQ_TUN:-0}" != "0" ]; then
    case "$type" in
      wu|koff|kon*)
        dcsh "if ip link show dev woobeat >/dev/null 2>&1; then ip link set dev woobeat txqueuelen ${LEG_TXQ_TUN}; fi" || true ;;
    esac
  fi
  if [ "${LEG_TXQ_SRV:-0}" != "0" ]; then
    dcsh "ip -n $NETNS link set dev veth-srv txqueuelen ${LEG_TXQ_SRV}" || true
  fi
  echo "txq_apply tag=$tag leg=$leg requested_veth0=${LEG_TXQ_VETH:-0} requested_woobeat=${LEG_TXQ_TUN:-0} requested_vethsrv=${LEG_TXQ_SRV:-0} actual_veth0=$(leg_txq_read veth0) actual_woobeat=$(leg_txq_read woobeat) actual_vethsrv=$(leg_txq_read_ns veth-srv)" >> "$RUN_DIR/env.txt"
}
leg_txq_restore() {
  if [ "${LEG_TXQ_VETH:-0}" != "0" ]; then
    dcsh "ip link set dev veth0 txqueuelen 1000" || true
    echo "txq_restore dev=veth0 txqueuelen=1000 actual=$(leg_txq_read veth0)" >> "$RUN_DIR/env.txt"
  fi
  if [ "${LEG_TXQ_SRV:-0}" != "0" ]; then
    dcsh "ip -n $NETNS link set dev veth-srv txqueuelen 1000" || true
    echo "txq_restore dev=veth-srv txqueuelen=1000 actual=$(leg_txq_read_ns veth-srv)" >> "$RUN_DIR/env.txt"
  fi
}

# ---- netem impairment plumbing (veth0 client egress; diagnostic only) ----------
# NETEM_ACTIVE is set by netem_apply and consumed by netem_clear (per leg turn
# and by the EXIT cleanup trap).
NETEM_ACTIVE=${NETEM_ACTIVE:-0}
NETEM_SPEC=""
netem_apply() { # $1=delay_ms $2=loss_pct
  local d=${1:-0} l=${2:-0} args=""
  NETEM_ACTIVE=0
  NETEM_SPEC=""
  if [ "$d" = "0" ] && [ "$l" = "0" ]; then return 0; fi
  if [ "$d" != "0" ]; then args="delay ${d}ms"; fi
  if [ "$l" != "0" ]; then
    if [ -n "$args" ]; then args="$args loss ${l}%"; else args="loss ${l}%"; fi
  fi
  if ! dcsh "tc qdisc replace dev veth0 root netem $args"; then
    return 1
  fi
  NETEM_ACTIVE=1
  NETEM_SPEC=$args
  return 0
}
netem_clear() {
  if [ "${NETEM_ACTIVE:-0}" != "1" ]; then return 0; fi
  dcsh 'tc qdisc del dev veth0 root 2>/dev/null || true'
  NETEM_ACTIVE=0
  NETEM_SPEC=""
  return 0
}

# fwmark parity evidence: record actual marks; never edits woobeat config.
leg_fwmark_snapshot() { # $1=leg_id $2=out file
  local leg=$1 out=$2
  {
    echo "# leg=$leg native_fwmark_required=$NATIVE_FWMARK"
    echo "# wg show all dump:"
    dcsh 'wg show all dump 2>/dev/null || true'
    echo "# per-interface listen-port/fwmark:"
    dcsh 'for i in $(wg show interfaces 2>/dev/null); do echo "== $i"; wg show $i listen-port 2>/dev/null; echo "fwmark: $(wg show $i fwmark 2>/dev/null)"; done'
  } > "$out" 2>/dev/null || true
}
