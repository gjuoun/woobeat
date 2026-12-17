#!/bin/sh
echo "self_cgroup=$(cat /proc/self/cgroup 2>/dev/null)"
echo "cpu_stat_exists=$([ -f /sys/fs/cgroup/cpu.stat ] && echo yes || echo no)"
echo "cgroup_mode=$(stat -fc %T /sys/fs/cgroup 2>/dev/null)"
