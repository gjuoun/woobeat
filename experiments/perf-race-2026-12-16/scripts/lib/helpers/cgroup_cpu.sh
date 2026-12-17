#!/bin/sh
# prints "usage_usec user_usec system_usec" (microseconds) or "blocked"
if [ -f /sys/fs/cgroup/cpu.stat ]; then
  awk '$1=="usage_usec"{u=$2} $1=="user_usec"{r=$2} $1=="system_usec"{s=$2} END{print u, r, s}' /sys/fs/cgroup/cpu.stat
else
  echo blocked
fi
