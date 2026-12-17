#!/bin/sh
# usage: proc_jiffies.sh <comm-pattern>
# prints "utime_jiffies stime_jiffies npids pidlist" summed over ALL matching pids,
# or "n/a 0 0 -" when no match. pgrep -x only (never head -1 of a wider pattern).
pat=$1
pids=$(pgrep -x "$pat" 2>/dev/null)
if [ -z "$pids" ]; then echo "n/a 0 0 -"; exit 0; fi
u=0; s=0
for p in $pids; do
  v=$(awk '{print $14, $15}' /proc/$p/stat 2>/dev/null) || continue
  u=$((u + ${v%% *})); s=$((s + ${v##* }))
done
echo "$u $s $(echo $pids | wc -w) $pids"
