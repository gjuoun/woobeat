# suites.sh - per-suite cell/leg definitions and the Latin-square driver.
#
# A "cell" is one measurement configuration. A "round" runs every leg of the
# cell once, in a cyclic Latin-square rotation. Only same-round ratios are
# meaningful (P6 2.1.3).
#
# Cell spec fields (pipe separated): id|veth_mtu|wg_mtu|streams|extra
#   extra for TCP cells is empty; for UDP cells "udp:<size>:<rate_m>".

CELLS=()
LEGS=()

add_cell() { CELLS+=("$1"); }

latin_order() { # $1 = 1-based round -> echoes rotated leg list
  local r=$1 n=${#LEGS[@]} i
  for i in $(seq 0 $((n - 1))); do printf '%s ' "${LEGS[$(( (i + r - 1) % n ))]}"; done
}

round_count() {
  local n=${#LEGS[@]}
  if [ -n "${PERF_ROUNDS:-}" ]; then echo "$PERF_ROUNDS";
  elif [ "$n" -ge 3 ]; then echo "$n"; else echo 4; fi
}

set_mtu() {
  dcsh "ip link set veth0 mtu $1
    ip -n $NETNS link set veth-srv mtu $1
    ip -n $NETNS link set wg0 mtu $2 2>/dev/null || true"
}

# ---- throughput leg body --------------------------------------------------------
# One leg turn inside a round: start, idle ping (round 1), warmup, reps,
# loaded ping on the last rep, snapshots, stop, cooldown.
run_leg_turn() { # $1=cell_id $2=leg $3=round $4=wg_mtu $5=streams $6=extra
  local cell=$1 leg=$2 r=$3 mtu=$4 par=$5 extra=$6
  # extra tokens (separated by +): reverse | udp:<size>:<rate_m> |
  # knobs:<drain>:<gro>:<gso>
  local reverse=0 udp_spec="" tok kspec
  LEG_KNOB_DRAIN=""; LEG_KNOB_GRO=""; LEG_KNOB_GSO=""
  if [ -n "$extra" ]; then
    local oldifs=$IFS
    IFS='+'
    for tok in $extra; do
      case "$tok" in
        reverse) reverse=1 ;;
        udp:*) udp_spec=$tok ;;
        knobs:*)
          kspec=${tok#knobs:}
          LEG_KNOB_DRAIN=${kspec%%:*}; kspec=${kspec#*:}
          LEG_KNOB_GRO=${kspec%%:*}; LEG_KNOB_GSO=${kspec##*:}
          ;;
      esac
    done
    IFS=$oldifs
  fi
  leg_start "$leg" "$mtu"
  pprof_leg_pre "$leg" "$cell-$leg-r$r"
  [ "$r" -eq 1 ] && run_ping "$cell-$leg-idle" 0

  # warmup: disposable iperf3 run whose output is dropped (P6 2.1.4)
  if [ "$WARMUP_SECS" -gt 0 ]; then
    dcsh "ip netns exec $NETNS pkill -x iperf3 2>/dev/null || true"
    dcsh "ip netns exec $NETNS sh -c 'nohup iperf3 -s -1 -p 5201 >/dev/null 2>&1 &'"
    sleep 0.6
    dcsh "iperf3 -c $SRV_IP -p 5201 -P $par -t $WARMUP_SECS >/dev/null 2>&1 || true"
  fi

  local rep
  for rep in $(seq 1 "$IPERF_RUNS"); do
    local tag="$cell-$leg-r$r-i$rep"
    if [ "$rep" -eq "$IPERF_RUNS" ]; then run_ping "$tag-load" 1; fi
    # CPU profile covers the final rep's steady-state window (attribution only)
    if [ "$rep" -eq "$IPERF_RUNS" ]; then pprof_start_cpu "$leg" "$tag"; fi
    if [ -n "$udp_spec" ]; then
      local size=${udp_spec#udp:}; size=${size%%:*}
      local rate=${udp_spec##*:}
      if [ "$reverse" = "1" ]; then
        IPERF_REVERSE=1 run_iperf "$tag" 1 -u -b "${rate}M" -l "$size"
      else
        run_iperf "$tag" 1 -u -b "${rate}M" -l "$size"
      fi
    elif [ "$reverse" = "1" ]; then
      IPERF_REVERSE=1 run_iperf "$tag" "$par"
    else
      run_iperf "$tag" "$par"
    fi
    if [ "$rep" -eq "$IPERF_RUNS" ]; then pprof_wait_cpu "$leg" "$tag"; fi
  done
  fetch_loaded_ping "$cell-$leg-r$r-i$IPERF_RUNS-load"
  pprof_leg_post "$leg" "$cell-$leg-r$r"
  leg_snapshots "$cell-$leg-r$r"
  dcsh "cat /root/m/up-$leg.log 2>/dev/null || true" > "$RUN_DIR_RAW/up-$cell-$leg-r$r.log"
  leg_stop "$leg"
  sleep "$COOLDOWN_SECS"
}

run_cells() {
  local rounds=$(round_count) cell r
  log "legs: ${LEGS[*]} | rounds=$rounds"
  for cell in "${CELLS[@]}"; do
    local id veth mtu par extra
    IFS='|' read -r id veth mtu par extra <<< "$cell"
    log "=== cell $id (veth=$veth mtu=$mtu streams=$par extra=${extra:-none}) ==="
    set_mtu "$veth" "$mtu"
    for r in $(seq 1 "$rounds"); do
      local order
      order=$(latin_order "$r")
      log "cell $id round $r order: $order"
      local leg
      for leg in $order; do
        run_leg_turn "$id" "$leg" "$r" "$mtu" "$par" "$extra"
      done
    done
  done
}

# ---- suite definitions -----------------------------------------------------------

expand_streams() { # p1,p4 -> "1 4"
  echo "$1" | tr ',' ' ' | sed 's/p//g'
}

suite_kernel_policy() {
  LEGS=(koff)
  local n
  for n in $(echo "$RULES" | tr ',' ' '); do
    [ "$n" = "0" ] || LEGS+=("kon$n")
  done
  LEGS+=(knat)
  local m s
  for m in $(echo "$MTUS" | tr ',' ' '); do
    local veth=1500; [ "$m" = "8920" ] && veth=9000
    for s in $(expand_streams "$STREAMS"); do
      # jumbo is -P1 only per protocol; skip p4 on 8920 unless forced
      if [ "$m" = "8920" ] && [ "$s" != "1" ] && [ -z "${PERF_JUMBO_P4:-}" ]; then continue; fi
      add_cell "m${m}-p${s}|${veth}|${m}|${s}|"
      if [ "${PERF_REVERSE:-0}" = "1" ]; then
        add_cell "m${m}-p${s}-rev|${veth}|${m}|${s}|reverse"
      fi
    done
  done
}

suite_userspace_common() { # shared by userspace-bind / userspace-tun
  LEGS=(wu-base wu knat aa-wu-base)
  local m s size
  for m in $(echo "$MTUS" | tr ',' ' '); do
    local veth=1500; [ "$m" = "8920" ] && veth=9000
    for s in $(expand_streams "$STREAMS"); do
      if [ "$m" = "8920" ] && [ "$s" != "1" ] && [ -z "${PERF_JUMBO_P4:-}" ]; then continue; fi
      add_cell "m${m}-p${s}|${veth}|${m}|${s}|"
      if [ "${PERF_REVERSE:-0}" = "1" ]; then
        add_cell "m${m}-p${s}-rev|${veth}|${m}|${s}|reverse"
      fi
    done
  done
  for size in $(echo "${UDP_SIZES:-}" | tr ',' ' '); do
    [ -z "$size" ] && continue
    add_cell "udp${size}|1500|1420|1|udp:${size}:${UDP_RATE_M:-500}"
    if [ "${PERF_UDP_JUMBO:-0}" = "1" ]; then
      add_cell "udp${size}-j8920|9000|8920|1|udp:${size}:${UDP_RATE_M:-500}"
    fi
  done
}

# ---- M3 env knob matrix (DIAGNOSTIC / attribution only) --------------------------
# WOOBEAT_TUN_DRAIN (16/64/128) x WOOBEAT_UDP_GRO (0/1) x WOOBEAT_UDP_GSO (0/1).
# Defaults MTU/streams produce m8920-p1, m1420-p1, m1420-p4 (8920-p4 skipped
# unless PERF_JUMBO_P4=1). No product gate: summarize.py marks this suite
# DIAGNOSTIC and emits attribution rows only.
suite_m3_knobs() {
  LEGS=(wu-base wu knat aa-wu-base)
  local drains="${PERF_KNOB_DRAINS:-16,64,128}"
  local gros="${PERF_KNOB_GROS:-0,1}"
  local gsos="${PERF_KNOB_GSOS:-0,1}"
  local m s drain_v gro_v gso_v veth
  for m in $(echo "$MTUS" | tr ',' ' '); do
    veth=1500; [ "$m" = "8920" ] && veth=9000
    for s in $(expand_streams "$STREAMS"); do
      if [ "$m" = "8920" ] && [ "$s" != "1" ] && [ -z "${PERF_JUMBO_P4:-}" ]; then continue; fi
      for drain_v in $(echo "$drains" | tr ',' ' '); do
        for gro_v in $(echo "$gros" | tr ',' ' '); do
          for gso_v in $(echo "$gsos" | tr ',' ' '); do
            add_cell "m${m}-p${s}-kd${drain_v}-gro${gro_v}-gso${gso_v}|${veth}|${m}|${s}|knobs:${drain_v}:${gro_v}:${gso_v}"
          done
        done
      done
    done
  done
}

# ---- dns suite (L4) ---------------------------------------------------------------
# Legs: dns-base / dns-cand (woobeat client with split-DNS forwarder).
# Cells: <proto>-<hit|miss>-r<rules>. Upstream = local python authoritative
# responder in NETNS (DNS-COUNTERPART=undefined: relative gates only).

leg_start_dns() { # $1=leg $2=rules_n $3=tag
  local leg=$1 rules_n=$2 tag=${3:-} bin
  case "$leg" in dns-base|aa-dns-base) bin=base ;; *) bin=cand ;; esac
  gen_lab_yaml kernel 1420 "$rules_n"
  # dns block is generated by gen_lab_yaml only when rules>0; the forwarder is
  # needed in every cell, so append it when absent.
  dcsh 'grep -q "^dns:" /root/m/lab.yaml || cat >> /root/m/lab.yaml <<YML
dns:
  listen: 127.0.0.53:53
  tunnel-upstream: ['"$SRV_IP"':53]
  direct-upstream: ['"$SRV_LINK"':53]
  redirect: true
YML'
  dcsh "rm -f /tmp/dns-fwd-$tag.json" || true
  docker exec -d "$CT" sh -c "WOOBEAT_DNS_STATS_FILE=/tmp/dns-fwd-$tag.json /root/m/labctl-$bin up -c /root/m/lab.yaml > /root/m/up-$leg.log 2>&1"
  LEG_PROC="labctl-$bin"
  wait_tunnel || die 1 "leg $leg failed to come up"
  for _ in $(seq 30); do
    dcsh 'python3 /root/h/dnsload.py --probe --server 127.0.0.53 --port 53 >/dev/null 2>&1' && return 0
    sleep 0.3
  done
  die 1 "leg $leg: dns listener 127.0.0.53:53 never answered"
}

leg_stop_dns() {
  local bin
  case "$1" in dns-base|aa-dns-base) bin=base ;; *) bin=cand ;; esac
  dcsh "pkill -INT -x labctl-$bin 2>/dev/null || true"; sleep 0.5
  dcsh "pkill -TERM -x labctl-$bin 2>/dev/null || true"
}

start_dns_upstream() {
  local single_arg=""
  [ "${DNS_STUB_SINGLE:-0}" = "1" ] && single_arg="--tcp-single"
  dcsh "rm -f /tmp/dns-up-stats.json /tmp/dns-up.pid; ip netns exec $NETNS sh -c 'nohup python3 /root/h/dnsload.py --serve --addr 0.0.0.0 --port 53 --stats-file /tmp/dns-up-stats.json $single_arg > /tmp/dns-up.log 2>&1 & echo \$! > /tmp/dns-up.pid'"
  sleep 0.5
}
stop_dns_upstream() { dcsh "ip netns exec $NETNS pkill -f '[d]nsload.py' 2>/dev/null || true" || true; }

dns_stats_clear() {
  dcsh 'rm -f /tmp/dns-up-stats.json' || true
  for _ in $(seq 30); do
    dcsh 'test -s /tmp/dns-up-stats.json' >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 0
}

dns_stats_snapshot() { # $1=tag
  local tag=$1 prev="" cur="" i
  sleep 0.3
  for i in $(seq 1 10); do
    cur=$(dc cat /tmp/dns-up-stats.json 2>/dev/null || echo '{}')
    [ "$cur" = "$prev" ] && break
    prev=$cur
    sleep 0.15
  done
  printf '%s\n' "$cur" > "$RUN_DIR_RAW/dnssrc-$tag.json"
  dcsh 'rm -f /tmp/dns-up-stats.json' || true
}

dns_stub_snapshot() { # $1=tag $2=phase
  local tag=$1 phase=$2 pid cpu threads fds tw sssum src ext
  pid=$(dcsh 'cat /tmp/dns-up.pid 2>/dev/null' | tr -cd '0-9')
  if [ -z "$pid" ]; then
    pid=$(dcsh "ip netns exec $NETNS pgrep -f dnsload.py 2>/dev/null | head -1" | tr -cd '0-9')
  fi
  cpu=0; threads=0; fds=0
  if [ -n "$pid" ]; then
    cpu=$(dcsh "awk '{print \$14+\$15}' /proc/$pid/stat 2>/dev/null" | tr -cd '0-9')
    threads=$(dcsh "ls /proc/$pid/task 2>/dev/null | wc -l" | tr -cd '0-9')
    fds=$(dcsh "ls /proc/$pid/fd 2>/dev/null | wc -l" | tr -cd '0-9')
  fi
  [ -z "$cpu" ] && cpu=0
  [ -z "$threads" ] && threads=0
  [ -z "$fds" ] && fds=0
  tw=$(dcsh "ip netns exec $NETNS ss -tan state time-wait 2>/dev/null | tail -n +2 | wc -l" | tr -cd '0-9')
  [ -z "$tw" ] && tw=0
  sssum=$(dcsh "ip netns exec $NETNS ss -s 2>/dev/null" | tr '\n' ' ' | tr -s ' ' | sed 's/^ *//;s/ *$//')
  if dcsh "ip netns exec $NETNS sh -c 'command -v nstat >/dev/null 2>&1'" >/dev/null 2>&1; then
    src=nstat
    ext=$(dcsh "ip netns exec $NETNS nstat -az 2>/dev/null" | awk '$1 ~ /^(TcpExt)?(ListenOverflows|ListenDrops|TCPTimeWaitOverflow|TCPTwRecycled)$/ {name=$1; sub(/^TcpExt/, "", name); print "tcp_ext_" name "=" $2}')
  else
    src=proc
    ext=$(dcsh "ip netns exec $NETNS cat /proc/net/netstat 2>/dev/null" | awk '$1=="TcpExt:" { if (!seen) { for (i=2;i<=NF;i++) h[i]=$i; seen=1; next } else { for (i=2;i<=NF;i++) if (h[i] ~ /^(ListenOverflows|ListenDrops|TCPTimeWaitOverflow|TCPTwRecycled)$/) print "tcp_ext_" h[i] "=" $i } }')
  fi
  {
    echo "pid=$pid"
    echo "cpu_ticks=$cpu"
    echo "threads=$threads"
    echo "fds=$fds"
    echo "time_wait=$tw"
    echo "ss_summary=$sssum"
    echo "source=$src"
    [ -n "$ext" ] && printf '%s\n' "$ext"
  } > "$RUN_DIR_RAW/stubstat-$tag-$phase.txt"
}

suite_dns() {
  LEGS=(dns-base dns-cand aa-dns-base)
  local rounds=$(round_count)
  # record the config-toggle dimension once: woobeat has no cache on/off
  # config, so requested 'off' cells are blocked, not silently aliased.
  local cache_flag
  for cache_flag in $(echo "$CACHE_MODES" | tr ',' ' '); do
    [ "$cache_flag" = "off" ] && echo "CACHE-OFF=blocked (no config toggle)" >> "$RUN_DIR_RAW/skipped.txt"
  done
  local DNSCELLS=()
  local proto wmode rls
  for proto in $(echo "$PROTOS" | tr ',' ' '); do
    for wmode in hit miss; do
      for rls in $(echo "$RULES" | tr ',' ' '); do
        DNSCELLS+=("${proto}-${wmode}-r${rls}|${proto}|${wmode}|${rls}|0")
        if [ "${DNS_SATURATE:-0}" = "1" ] && [ "$wmode" = "miss" ]; then
          DNSCELLS+=("${proto}-miss-r${rls}-sat|${proto}|${wmode}|${rls}|1")
        fi
      done
    done
  done
  setup_topology 1500 1420
  start_dns_upstream
  local cell r
  for cell in "${DNSCELLS[@]}"; do
    local id proto2 wmode2 rules_n sat
    IFS='|' read -r id proto2 wmode2 rules_n sat <<< "$cell"
    # dnsload --mode: on=repeated name (cache-hit), off=unique names (cache-miss)
    local dlmode=on; [ "$wmode2" = "miss" ] && dlmode=off
    for r in $(seq 1 "$rounds"); do
      local order; order=$(latin_order "$r")
      log "cell $id round $r order: $order"
      local leg
      for leg in $order; do
        local tag="${id}-${leg}-r$r"
        if [ "${DNS_STUB_RESTART:-0}" = "1" ]; then
          stop_dns_upstream
          sleep 0.3
          start_dns_upstream
        fi
        dns_stub_snapshot "$tag" pre
        leg_start_dns "$leg" "$rules_n" "$tag"
        local mode_arg="--qps ${DNS_QPS:-1500}"
        [ "$sat" = "1" ] && mode_arg="--saturate"
        local extra_args="--workers ${DNS_WORKERS:-1}"
        [ "${DNS_TCP_KEEPALIVE:-0}" = "1" ] && extra_args="$extra_args --tcp-keepalive"
        dns_stats_clear
        dcsh "python3 /root/h/dnsload.py --server 127.0.0.53 --port 53 --proto $proto2 \\
          --mode $dlmode --duration $IPERF_SECS $mode_arg $extra_args \\
          --rules-domain bench- > /tmp/dns-$tag.json 2>/tmp/dns-$tag.err || true"
        dc cat "/tmp/dns-$tag.json" > "$RUN_DIR_RAW/dns-$tag.json" 2>/dev/null || echo '{}' > "$RUN_DIR_RAW/dns-$tag.json"
        dns_stub_snapshot "$tag" post
        dns_stats_snapshot "$tag"
        leg_snapshots "$tag"
        leg_stop_dns "$leg"
        local fwd_try=0
        while ! dcsh "test -s /tmp/dns-fwd-$tag.json" >/dev/null 2>&1; do
          fwd_try=$((fwd_try + 1))
          [ "$fwd_try" -ge 30 ] && break
          sleep 0.1
        done
        if dcsh "test -f /tmp/dns-fwd-$tag.json" >/dev/null 2>&1; then
          dc cat "/tmp/dns-fwd-$tag.json" > "$RUN_DIR_RAW/dnsfwd-$tag.json" 2>/dev/null || echo '{}' > "$RUN_DIR_RAW/dnsfwd-$tag.json"
        else
          echo '{}' > "$RUN_DIR_RAW/dnsfwd-$tag.json"
        fi
        dcsh "rm -f /tmp/dns-fwd-$tag.json" >/dev/null 2>&1 || true
        sleep "$COOLDOWN_SECS"
      done
    done
  done
  stop_dns_upstream
}

# ---- server-coord suite (L5) --------------------------------------------------------
# Legs: srv-base / srv-cand = labctl srv inside NETNS with N peers.
# Client side: woobeat kernel client (candidate binary) reaches the server
# tunnel IP; iperf measures the server datapath. coord snapshot scale cells are
# blocked-manual (TLS bootstrap out of harness scope; covered by internal/coord
# tests). See PROTOCOL.md.

gen_server_yaml() { # $1=peer count
  local n=$1 i
  {
    printf 'mode: server\n'
    printf 'interface:\n'
    printf '  addresses: [%s/24]\n' "$SRV_IP"
    printf '  private-key: !command "cat /root/m/srv.key"\n'
    printf '  listen-port: %s\n' "$WG_PORT"
    printf '  carrier: kernel\n'
    printf '  mtu: 1420\n'
    printf 'server:\n'
    printf '  egress: veth-srv\n'
    printf '  upstream-dns: ["%s:53"]\n' "$SRV_LINK"
    printf '  dns-suffix: woobeat\n'
    printf 'peers:\n'
    printf '  - name: bench-client\n'
    printf '    public-key: %s\n' "$CLI_PUB"
    printf '    allowed-ips: [%s/32]\n' "$CLI_IP"
    i=1
    while [ "$i" -lt "$n" ]; do
      printf '  - name: peer%03d\n' "$i"
      printf '    public-key: %s\n' "$(cat "$RUN_DIR_KEYS/peer-$i.pub" 2>/dev/null || echo INVALID)"
      printf '    allowed-ips: [10.191.1.%d/32]\n' "$((i % 250 + 1))"
      i=$((i + 1))
    done
  } | dcshi 'cat > /root/m/srv.yaml && chmod 600 /root/m/srv.yaml'
}

gen_peer_keys() { # $1=max N ; writes pubs to host key dir (no docker round-trip per peer)
  local n=$1 i=1
  mkdir -p "$RUN_DIR_KEYS"
  while [ "$i" -lt "$n" ]; do
    dcsh "wg genkey | tee /root/m/peer-$i.key | wg pubkey" | tr -d '[:space:]' > "$RUN_DIR_KEYS/peer-$i.pub"
    i=$((i + 1))
  done
}

leg_start_srv() { # $1=leg $2=peers N
  local leg=$1 n=$2 bin
  case "$leg" in srv-base|aa-srv-base) bin=base ;; *) bin=cand ;; esac
  dcsh "ip -n $NETNS link del wg0 2>/dev/null || true"   # free :51820 for labctl srv
  gen_server_yaml "$n"
  dcsh "ip netns exec $NETNS sh -c 'nohup /root/m/labctl-$bin srv -c /root/m/srv.yaml > /root/m/up-srv-$leg.log 2>&1 &'"
  LEG_PROC="labctl-$bin"
}

leg_stop_srv() {
  local bin
  case "$1" in srv-base|aa-srv-base) bin=base ;; *) bin=cand ;; esac
  dcsh "ip netns exec $NETNS pkill -INT -x labctl-$bin 2>/dev/null || true"; sleep 0.5
  dcsh "ip netns exec $NETNS pkill -TERM -x labctl-$bin 2>/dev/null || true"
}

suite_server_coord() {
  LEGS=(srv-base srv-cand aa-srv-base)
  local rounds=$(round_count) n r lo
  local maxn=$(echo "$PEERS" | tr ',' '\n' | sort -n | tail -1)
  gen_peer_keys "$maxn"
  for n in $(echo "$PEERS" | tr ',' ' '); do
    local id="peers${n}"
    for r in $(seq 1 "$rounds"); do
      local order; order=$(latin_order "$r")
      log "cell $id round $r order: $order"
      local leg
      for leg in $order; do
        leg_start_srv "$leg" "$n"
        # client connect (woobeat kernel client, candidate bin, rules-off)
        gen_lab_yaml kernel 1420 0
        docker exec -d "$CT" sh -c "/root/m/labctl-cand up -c /root/m/lab.yaml > /root/m/up-cli-$leg.log 2>&1"
        wait_tunnel || die 1 "server-coord: client ping via srv leg $leg failed"
        dcsh "ip netns exec $NETNS nft list ruleset 2>/dev/null" > "$RUN_DIR_RAW/nft-${id}-${leg}-r$r.txt"
        dcsh "ip netns exec $NETNS sh -c 'nft list ruleset 2>/dev/null | grep -c drop'" > "$RUN_DIR_RAW/nftcount-${id}-${leg}-r$r.txt" 2>/dev/null || true
        local rep
        for rep in $(seq 1 "$IPERF_RUNS"); do
          run_iperf "${id}-${leg}-r$r-i$rep" 1
        done
        dcsh 'pkill -INT -x labctl-cand 2>/dev/null || true'; sleep 0.5
        dcsh 'pkill -TERM -x labctl-cand 2>/dev/null || true'
        leg_stop_srv "$leg"
        lo=$(container_leftovers | tr '\n' ';')
        echo "leftovers_after_${leg}_r${r}=${lo:-clean}" >> "$RUN_DIR/cleanup.log"
        sleep "$COOLDOWN_SECS"
      done
    done
  done
}

# ---- final integration ------------------------------------------------------------
suite_final() {
  LEGS=(koff kon10 knat wu)
  add_cell "m1420-p1|1500|1420|1|"
  add_cell "m1420-p4|1500|1420|4|"
  add_cell "j8920-p1|9000|8920|1|"
  if [ "${PERF_REVERSE:-0}" = "1" ]; then
    add_cell "m1420-p1-rev|1500|1420|1|reverse"
    add_cell "m1420-p4-rev|1500|1420|4|reverse"
    add_cell "j8920-p1-rev|9000|8920|1|reverse"
  fi
  run_cells
}
