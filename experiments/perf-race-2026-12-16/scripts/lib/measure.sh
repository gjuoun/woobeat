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
run_iperf() {
  local tag=$1 par=$2; shift 2
  local raw=$RUN_DIR_RAW
  dcsh "ip netns exec $NETNS pkill -x iperf3 2>/dev/null || true"
  dcsh "ip netns exec $NETNS sh -c 'nohup iperf3 -s -1 -p 5201 > /tmp/srv-$tag.log 2>&1 &'"
  sleep 0.6
  local cb pb ps1 ca pa ps2 w1 w2
  cb=$(cgroup_cpu); pb=$(proc_jiffies "$LEG_PROC"); ps1=$(proc_stat_diag); w1=$(wall_ns)
  dcsh "iperf3 -c $SRV_IP -p 5201 -P $par -t $IPERF_SECS -J $* > /tmp/iperf-$tag.json 2>/tmp/iperf-$tag.err || true"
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
  } > "$raw/cpu-$tag.txt"
  dc cat "/tmp/iperf-$tag.json" > "$raw/iperf-$tag.json" 2>/dev/null || echo '{}' > "$raw/iperf-$tag.json"
  dcsh "cat /tmp/iperf-$tag.err 2>/dev/null || true" > "$raw/iperf-$tag.err"
  log "iperf $tag done"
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

# ---- per-leg policy/fwmark snapshots ----------------------------------------------
leg_snapshots() { # $1=tag prefix
  local tag=$1 raw=$RUN_DIR_RAW
  dcsh 'nft list ruleset 2>/dev/null || echo "nft:unavailable"' > "$raw/nft-$tag.txt"
  { dcsh 'ip rule show 2>/dev/null'; echo ---; dcsh 'ip route show table all 2>/dev/null | head -50'; } > "$raw/iprule-$tag.txt"
  { dcsh 'conntrack -L 2>/dev/null | head -100'; echo ---; dcsh 'conntrack -S 2>/dev/null || echo "conntrack:unavailable"'; } > "$raw/conntrack-$tag.txt"
  leg_fwmark_snapshot "$tag" "$raw/fwmark-$tag.txt"
}
