# measure.sh - counters + iperf3/ping/snapshot helpers (P6 2.1/2.2).
# Container-side helpers are copied to /root/h/ during provisioning:
#   cgroup_cpu.sh proc_jiffies.sh procstat.sh cpu_scope.sh

# ---- cgroup v2 cpu.stat (primary CPU metric) -----------------------------------
cgroup_cpu() { dcsh '/root/h/cgroup_cpu.sh'; }

# CPU scope evidence: is the container on unified cgroup v2?
cpu_scope_probe() { dcsh '/root/h/cpu_scope.sh'; }

# ---- /proc/stat diagnostic only, fields split (never a "sys" aggregate) ---------
proc_stat_diag() { dcsh '/root/h/procstat.sh'; }

# ---- per-process cpu (userspace legs only; all matching pids summed) ------------
proc_jiffies() { # $1=comm pattern (empty -> n/a)
  local pat=$1
  [ -z "$pat" ] && { echo "n/a 0 0 -"; return; }
  dcsh "/root/h/proc_jiffies.sh '$pat'"
}

wall_ns() { python3 -c 'import time;print(int(time.time()*1e9))' 2>/dev/null || date +%s000000000; }

# ---- iperf3 --------------------------------------------------------------------
# run_iperf <tag> <streams> [extra iperf3 args]   -> saves raw JSON under RUN_DIR_RAW
# Reverse direction is diagnostic: IPERF_REVERSE=1 adds -R, records reverse=1 in
# cpu-$tag.txt and labels the log line "reverse=1". Forward behavior is unchanged.
run_iperf() {
  local tag=$1 par=$2; shift 2
  local raw=$RUN_DIR_RAW
  local reverse=${IPERF_REVERSE:-0} rev_flag=""
  if [ "$reverse" = "1" ]; then rev_flag="-R"; fi
  dcsh "ip netns exec $NETNS pkill -x iperf3 2>/dev/null || true"
  dcsh "ip netns exec $NETNS sh -c 'nohup iperf3 -s -1 -p 5201 > /tmp/srv-$tag.log 2>&1 &'"
  sleep 0.6
  local cb pb ps1 ca pa ps2 w1 w2
  cb=$(cgroup_cpu); pb=$(proc_jiffies "$LEG_PROC"); ps1=$(proc_stat_diag); w1=$(wall_ns)
  dcsh "iperf3 -c $SRV_IP -p 5201 -P $par $rev_flag -t $IPERF_SECS -J $* > /tmp/iperf-$tag.json 2>/tmp/iperf-$tag.err || true"
  w2=$(wall_ns); ca=$(cgroup_cpu); pa=$(proc_jiffies "$LEG_PROC"); ps2=$(proc_stat_diag)
  {
    echo "wall_ns_before=$w1"
    echo "wall_ns_after=$w2"
    echo "cgroup_before=$cb"
    echo "cgroup_after=$ca"
    echo "proc_before=$pb"
    echo "proc_after=$pa"
    echo "procstat_before: $ps1"
    echo "procstat_after: $ps2"
    echo "nproc=$NPROC_CT clk_tck=$CLK_TCK"
    echo "reverse=$reverse"
  } > "$raw/cpu-$tag.txt"
  dc cat "/tmp/iperf-$tag.json" > "$raw/iperf-$tag.json" 2>/dev/null || echo '{}' > "$raw/iperf-$tag.json"
  dcsh "cat /tmp/iperf-$tag.err 2>/dev/null || true" > "$raw/iperf-$tag.err"
  if [ "$reverse" = "1" ]; then
    log "iperf $tag done (reverse=1)"
  else
    log "iperf $tag done"
  fi
}

# ---- ping ------------------------------------------------------------------------
# run_ping <tag> <loaded:0|1>  (loaded=1 runs concurrently, caller manages timing)
run_ping() {
  local tag=$1 loaded=${2:-0}
  if [ "$loaded" = "1" ]; then
    docker exec -d "$CT" sh -c "ping -c $PING_COUNT -i 0.02 -W 2 $SRV_IP > /tmp/ping-$tag.txt 2>&1"
  else
    dcsh "ping -c $PING_COUNT -i 0.02 -W 2 $SRV_IP > /tmp/ping-$tag.txt 2>&1 || true"
    dc cat "/tmp/ping-$tag.txt" > "$RUN_DIR_RAW/ping-$tag.txt" 2>/dev/null || true
  fi
}
fetch_loaded_ping() { # call after the load window ends
  local tag=$1
  for _ in $(seq 60); do
    dcsh 'pgrep -x ping >/dev/null 2>&1' || break
    sleep 0.5
  done
  dc cat "/tmp/ping-$tag.txt" > "$RUN_DIR_RAW/ping-$tag.txt" 2>/dev/null || true
}

# ---- offload / socket snapshot (diagnostic) -------------------------------------
# Records ss -u -i and netstat -s verbatim, plus any UDP_GRO/UDP_SEGMENT lines.
# Missing tools are recorded as unavailable; never fails the script.
leg_offload_snapshot() { # $1=tag
  local tag=$1 out="$RUN_DIR_RAW/offload-$1.txt"
  {
    echo "# tag=$tag offload/socket snapshot (diagnostic)"
    echo "## ss -u -i"
    dcsh 'if command -v ss >/dev/null 2>&1; then ss -u -i -a -n 2>&1 || true; else echo "ss: unavailable"; fi'
    echo "## netstat -s"
    dcsh 'if command -v netstat >/dev/null 2>&1; then netstat -s 2>&1 || true; else echo "netstat: unavailable"; fi'
    echo "## /proc/net/snmp Udp lines"
    dcsh 'if [ -r /proc/net/snmp ]; then grep -E "^(Udp|Udp6|IpExt):" /proc/net/snmp 2>/dev/null || true; else echo "/proc/net/snmp: unavailable"; fi'
    echo "## /proc/net/snmp6 UDP lines"
    dcsh 'if [ -r /proc/net/snmp6 ]; then grep -E "^Udp" /proc/net/snmp6 2>/dev/null || true; else echo "/proc/net/snmp6: unavailable"; fi'
  } > "$out" 2>/dev/null || true
  {
    echo "# tag=$tag UDP_GRO/UDP_SEGMENT related lines (verbatim if present)"
    local hits
    hits=$(grep -iE 'UDP_GRO|UDP_SEGMENT|UDPGRO|UDPGSO|udp_gro|udp_segment|udp-gro|udp-seg|gro_segments|gso_segments' "$out" 2>/dev/null || true)
    if [ -n "$hits" ]; then printf '%s\n' "$hits"; else echo "UDP_GRO/UDP_SEGMENT: none"; fi
  } > "$RUN_DIR_RAW/offload-gro-$tag.txt" 2>/dev/null || true
}

# ---- overflow readout probe (diagnostic) ------------------------------------------
# Attempts to read overflow/rxqueue fields from labctl status; records verbatim
# matching lines when a getter is exposed, otherwise records n/a. Never fails.
leg_overflow_snapshot() { # $1=tag
  local tag=$1 raw=$RUN_DIR_RAW
  {
    echo "# tag=$tag labctl status raw"
    for b in labctl-cand labctl-base; do
      echo "## $b status"
      dcsh "if [ -x /root/m/$b ]; then /root/m/$b status 2>&1 || true; else echo 'labctl: unavailable'; fi"
    done
  } > "$raw/status-$tag.txt" 2>/dev/null || true
  {
    echo "# tag=$tag overflow/rxqueue lines from labctl status (diagnostic)"
    local hits
    hits=$(grep -v '^#' "$raw/status-$tag.txt" 2>/dev/null | grep -iE 'overflow|rxqueue|rx_queue' || true)
    if [ -n "$hits" ]; then printf '%s\n' "$hits"; else echo "overflow/rxqueue: n/a"; fi
  } > "$raw/overflow-$tag.txt" 2>/dev/null || true
}

# ---- drain counters (from labctl status and/or stats JSON) ----------------------
# M3: if /debug/woobeat/stats is reachable (--pprof), extract drain-related keys
# from the JSON; always also grep labctl status verbatim. Never fails.
leg_drain_snapshot() { # $1=tag
  local tag=$1 raw=$RUN_DIR_RAW
  {
    echo "# tag=$tag drain counters (diagnostic)"
    if [ "${PPROF_ENABLED:-0}" = "1" ] && command -v pprof_fetch >/dev/null 2>&1; then
      local sj
      sj=$(pprof_fetch /debug/woobeat/stats 5 2>/dev/null || true)
      if [ -n "$sj" ]; then
        printf '%s\n' "$sj" | grep -iE 'drain' || echo "stats: no drain field"
      else
        echo "stats: unavailable (pprof endpoint did not answer)"
      fi
    else
      echo "stats: disabled (run with --pprof to read /debug/woobeat/stats)"
    fi
    echo "## labctl status grep drain"
    grep -i 'drain' "$raw/status-$tag.txt" 2>/dev/null || echo "status: no drain field"
  } > "$raw/drain-$tag.txt" 2>/dev/null || true
}

# ---- queue / softnet / TcpExt / ss snapshot (diagnostic) ---------------------------
# Captures tx/rx drop counters and qlen per device before/after a leg turn.
# Missing devices or tools are recorded as unavailable; never fails the script.
leg_queue_snapshot() { # $1=tag $2=phase(pre|post)
  local tag=$1 phase=$2 out="$RUN_DIR_RAW/queue-$1-$2.txt"
  {
    echo "# tag=$tag phase=$phase queue snapshot (diagnostic)"
    echo "## device veth0"
    dcsh 'if command -v ip >/dev/null 2>&1; then ip -s link show dev veth0 2>&1 || echo "veth0: unavailable"; else echo "ip: unavailable"; fi'
    echo "## device woobeat"
    dcsh 'if ip link show dev woobeat >/dev/null 2>&1; then ip -s link show dev woobeat 2>&1; else echo "woobeat: unavailable"; fi'
    echo "## device veth-srv"
    dcsh "ip -n $NETNS -s link show dev veth-srv 2>&1 || echo 'veth-srv: unavailable'"
    echo "## device wg0"
    dcsh "ip -n $NETNS -s link show dev wg0 2>&1 || echo 'wg0: unavailable'"
    echo "## device wgcli"
    dcsh 'ip -s link show dev wgcli 2>&1 || echo "wgcli: unavailable"'
    echo "## softnet_stat"
    dcsh 'if [ -r /proc/net/softnet_stat ]; then cat /proc/net/softnet_stat; else echo "/proc/net/softnet_stat: unavailable"; fi'
    echo "## tcpext"
    dcsh 'if [ -r /proc/net/netstat ]; then grep -E "^TcpExt:" /proc/net/netstat || echo "TcpExt: unavailable"; else echo "/proc/net/netstat: unavailable"; fi'
    echo "## ss_estab"
    dcsh 'if command -v ss >/dev/null 2>&1; then ss -tin state established 2>&1; else echo "ss: unavailable"; fi'
  } > "$out" 2>/dev/null || true
}

# ---- per-leg policy/fwmark snapshots ----------------------------------------------
leg_snapshots() { # $1=tag prefix
  local tag=$1 raw=$RUN_DIR_RAW
  dcsh 'nft list ruleset 2>/dev/null || echo "nft:unavailable"' > "$raw/nft-$tag.txt"
  { dcsh 'ip rule show 2>/dev/null'; echo ---; dcsh 'ip route show table all 2>/dev/null | head -50'; } > "$raw/iprule-$tag.txt"
  { dcsh 'conntrack -L 2>/dev/null | head -100'; echo ---; dcsh 'conntrack -S 2>/dev/null || echo "conntrack:unavailable"'; } > "$raw/conntrack-$tag.txt"
  leg_fwmark_snapshot "$tag" "$raw/fwmark-$tag.txt"
  leg_offload_snapshot "$tag"
  leg_overflow_snapshot "$tag"
  leg_drain_snapshot "$tag"
}
