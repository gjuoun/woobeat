#!/bin/sh
# /proc/stat aggregate line, fields split: diagnostic only, never a sys aggregate.
awk '/^cpu /{printf "user=%s nice=%s system=%s idle=%s iowait=%s irq=%s softirq=%s steal=%s\n",$2,$3,$4,$5,$6,$7,$8,$9}' /proc/stat
