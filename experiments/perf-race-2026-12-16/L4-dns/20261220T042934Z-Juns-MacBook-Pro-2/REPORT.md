# perf-race report

- run_id: 20261220T042934Z-Juns-MacBook-Pro-2  lane=L4 suite=dns
- command: perf-race.sh --lane L4 --suite dns --repo /Users/junguo/.layerfs/home/sandbox/host/workspaces/m5-t4-l4gate
- cand=unrecorded base=/tmp/jun/m5-t1-grid/base-pre-m4
- kernel=7.2.12-orbstack-00394-gbecdd6130068 clk_tck=100 nproc=10
- native fwmark required: 0x51820 (evidence: 162 fwmark-*.txt files)
- pprof capture: disabled (addr=127.0.0.1:6060; files=0)

## Gates

| gate | verdict | detail |
|---|---|---|
| G-AA[tcp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r0] | CAPPED | {"median_delta_pct": -0.05, "floor_pct": 1.0, "p95_regress_pct": -25.38, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "of |
| L4-LATENCY[tcp-hit-r0] | CAPPED | {"p50_regress_pct": -18.64, "p95_regress_pct": -25.38, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note |
| G-AA[tcp-hit-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r10] | CAPPED | {"median_delta_pct": -0.04, "floor_pct": 1.0, "p95_regress_pct": -1.64, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-hit-r10] | CAPPED | {"p50_regress_pct": -6.92, "p95_regress_pct": -1.64, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": |
| G-AA[tcp-hit-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-hit-r100] | CAPPED | {"median_delta_pct": -0.05, "floor_pct": 1.0, "p95_regress_pct": 2.3, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-hit-r100] | CAPPED | {"p50_regress_pct": -3.31, "p95_regress_pct": 2.3, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": " |
| G-AA[tcp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r0] | CAPPED | {"median_delta_pct": -0.01, "floor_pct": 1.0, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-miss-r0] | PASS | {"p50_regress_pct": 0.55, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r0-sat] | INFO | {"floor_pct": 1.0, "aa_mode": "saturation"} |
| L4-QPS[tcp-miss-r0-sat] | INCONCLUSIVE | {"completed_qps": {"dns-base": {"r1": 6424.5, "r2": 6265.0, "r3": 6444.6}, "dns-cand": {"r1": 6377.3, "r2": 6427.8, "r3": 6430.4}, "aa-dns-base": {"r1": 6434.7, |
| G-AA[tcp-miss-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r10] | CAPPED | {"median_delta_pct": 0.0, "floor_pct": 1.0, "p95_regress_pct": -8.25, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[tcp-miss-r10] | PASS | {"p50_regress_pct": -4.17, "p95_regress_pct": -8.25, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r10-sat] | INFO | {"floor_pct": 1.02, "aa_mode": "saturation"} |
| L4-QPS[tcp-miss-r10-sat] | INCONCLUSIVE | {"completed_qps": {"dns-base": {"r1": 4745.6, "r2": 4804.3, "r3": 4847.9}, "dns-cand": {"r1": 4767.3, "r2": 4793.6, "r3": 4796.1}, "aa-dns-base": {"r1": 4775.7, |
| G-AA[tcp-miss-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[tcp-miss-r100] | CAPPED | {"median_delta_pct": -0.01, "floor_pct": 1.0, "p95_regress_pct": -1.15, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "off |
| L4-LATENCY[tcp-miss-r100] | PASS | {"p50_regress_pct": 4.19, "p95_regress_pct": -1.15, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[tcp-miss-r100-sat] | INFO | {"floor_pct": 1.0, "aa_mode": "saturation"} |
| L4-QPS[tcp-miss-r100-sat] | INCONCLUSIVE | {"completed_qps": {"dns-base": {"r1": 3695.7, "r2": 3678.5, "r3": 3620.9}, "dns-cand": {"r1": 3680.8, "r2": 3624.3, "r3": 3616.5}, "aa-dns-base": {"r1": 3684.3, |
| G-AA[udp-hit-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-hit-r0] | CAPPED | {"median_delta_pct": 0.01, "floor_pct": 1.0, "p95_regress_pct": 6.23, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[udp-hit-r0] | CAPPED | {"p50_regress_pct": 5.13, "p95_regress_pct": 6.23, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": " |
| G-AA[udp-hit-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-hit-r10] | CAPPED | {"median_delta_pct": 0.04, "floor_pct": 1.0, "p95_regress_pct": 0.27, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[udp-hit-r10] | CAPPED | {"p50_regress_pct": -4.82, "p95_regress_pct": 0.27, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note":  |
| G-AA[udp-hit-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-hit-r100] | CAPPED | {"median_delta_pct": 0.0, "floor_pct": 1.0, "p95_regress_pct": 0.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offere |
| L4-LATENCY[udp-hit-r100] | CAPPED | {"p50_regress_pct": 1.12, "p95_regress_pct": 0.99, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load", "note": " |
| G-AA[udp-miss-r0] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-miss-r0] | CAPPED | {"median_delta_pct": -0.03, "floor_pct": 1.0, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[udp-miss-r0] | PASS | {"p50_regress_pct": 2.66, "p95_regress_pct": 0.0, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[udp-miss-r0-sat] | INFO | {"floor_pct": 3.31, "aa_mode": "saturation"} |
| L4-QPS[udp-miss-r0-sat] | INCONCLUSIVE | {"completed_qps": {"dns-base": {"r1": 8690.0, "r2": 8892.8, "r3": 8809.2}, "dns-cand": {"r1": 8723.5, "r2": 8990.1, "r3": 8858.9}, "aa-dns-base": {"r1": 9003.1, |
| G-AA[udp-miss-r10] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-miss-r10] | CAPPED | {"median_delta_pct": 0.0, "floor_pct": 1.0, "p95_regress_pct": -2.78, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[udp-miss-r10] | PASS | {"p50_regress_pct": -3.21, "p95_regress_pct": -2.78, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[udp-miss-r10-sat] | INFO | {"floor_pct": 1.0, "aa_mode": "saturation"} |
| L4-QPS[udp-miss-r10-sat] | INCONCLUSIVE | {"completed_qps": {"dns-base": {"r1": 7258.9, "r2": 6129.2, "r3": 7092.8}, "dns-cand": {"r1": 7336.7, "r2": 7149.7, "r3": 7141.0}, "aa-dns-base": {"r1": 7267.4, |
| G-AA[udp-miss-r100] | INFO | {"floor_pct": 1.0, "aa_mode": "offered-load"} |
| L4-QPS[udp-miss-r100] | CAPPED | {"median_delta_pct": 0.0, "floor_pct": 1.0, "p95_regress_pct": -6.64, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offer |
| L4-LATENCY[udp-miss-r100] | PASS | {"p50_regress_pct": -5.82, "p95_regress_pct": -6.64, "offered_qps": {"dns-base": 1500.0, "dns-cand": 1500.0}, "capped": true, "aa_mode": "offered-load"} |
| G-AA[udp-miss-r100-sat] | INFO | {"floor_pct": 2.57, "aa_mode": "saturation"} |
| L4-QPS[udp-miss-r100-sat] | INCONCLUSIVE | {"completed_qps": {"dns-base": {"r1": 4942.8, "r2": 4544.4, "r3": 4892.0}, "dns-cand": {"r1": 4638.3, "r2": 4899.1, "r3": 4974.9}, "aa-dns-base": {"r1": 5069.7, |

**overall: INCONCLUSIVE**


## Same-round cells (median MiB/s; per-round in summary.json)

| cell | leg | rounds | med | min | max | cpu_s/GiB |
|---|---|---|---|---|---|---|

## DNS cells

| cell | leg | round | qps | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| tcp-hit-r0 | aa-dns-base | r1 | 1499.7 | 0.071 | 0.331 | 0.655 |
| tcp-hit-r0 | aa-dns-base | r2 | 1499.8 | 0.063 | 0.28 | 0.551 |
| tcp-hit-r0 | aa-dns-base | r3 | 1499.5 | 0.117 | 0.513 | 0.977 |
| tcp-hit-r0 | dns-base | r1 | 1498.4 | 0.059 | 0.264 | 0.556 |
| tcp-hit-r0 | dns-base | r2 | 1499.9 | 0.097 | 0.462 | 1.013 |
| tcp-hit-r0 | dns-base | r3 | 1500.0 | 0.116 | 0.522 | 1.048 |
| tcp-hit-r0 | dns-cand | r1 | 1499.6 | 0.048 | 0.197 | 0.355 |
| tcp-hit-r0 | dns-cand | r2 | 1499.2 | 0.06 | 0.258 | 0.496 |
| tcp-hit-r0 | dns-cand | r3 | 1499.1 | 0.13 | 0.548 | 0.966 |
| tcp-hit-r10 | aa-dns-base | r1 | 1499.9 | 0.125 | 0.514 | 0.952 |
| tcp-hit-r10 | aa-dns-base | r2 | 1499.5 | 0.12 | 0.484 | 0.934 |
| tcp-hit-r10 | aa-dns-base | r3 | 1499.3 | 0.126 | 0.52 | 0.964 |
| tcp-hit-r10 | dns-base | r1 | 1499.7 | 0.124 | 0.526 | 1.016 |
| tcp-hit-r10 | dns-base | r2 | 1500.0 | 0.119 | 0.528 | 1.026 |
| tcp-hit-r10 | dns-base | r3 | 1499.9 | 0.13 | 0.549 | 1.01 |
| tcp-hit-r10 | dns-cand | r1 | 1499.1 | 0.119 | 0.523 | 0.996 |
| tcp-hit-r10 | dns-cand | r2 | 1500.0 | 0.101 | 0.438 | 0.827 |
| tcp-hit-r10 | dns-cand | r3 | 1498.6 | 0.121 | 0.54 | 0.978 |
| tcp-hit-r100 | aa-dns-base | r1 | 1499.6 | 0.123 | 0.52 | 1.008 |
| tcp-hit-r100 | aa-dns-base | r2 | 1499.1 | 0.126 | 0.52 | 0.934 |
| tcp-hit-r100 | aa-dns-base | r3 | 1499.4 | 0.122 | 0.524 | 0.952 |
| tcp-hit-r100 | dns-base | r1 | 1500.0 | 0.125 | 0.511 | 0.916 |
| tcp-hit-r100 | dns-base | r2 | 1499.7 | 0.121 | 0.51 | 1.035 |
| tcp-hit-r100 | dns-base | r3 | 1499.8 | 0.126 | 0.522 | 0.909 |
| tcp-hit-r100 | dns-cand | r1 | 1499.0 | 0.12 | 0.534 | 1.024 |
| tcp-hit-r100 | dns-cand | r2 | 1499.0 | 0.117 | 0.505 | 0.948 |
| tcp-hit-r100 | dns-cand | r3 | 1499.6 | 0.125 | 0.534 | 0.927 |
| tcp-miss-r0 | aa-dns-base | r1 | 1499.6 | 0.704 | 1.595 | 2.274 |
| tcp-miss-r0 | aa-dns-base | r2 | 1500.0 | 0.775 | 1.706 | 2.523 |
| tcp-miss-r0 | aa-dns-base | r3 | 1499.8 | 0.727 | 1.678 | 2.65 |
| tcp-miss-r0 | dns-base | r1 | 1500.0 | 0.78 | 1.707 | 2.548 |
| tcp-miss-r0 | dns-base | r2 | 1500.0 | 0.735 | 1.688 | 2.499 |
| tcp-miss-r0 | dns-base | r3 | 1500.0 | 0.726 | 1.667 | 2.469 |
| tcp-miss-r0 | dns-cand | r1 | 1500.0 | 0.744 | 1.695 | 2.397 |
| tcp-miss-r0 | dns-cand | r2 | 1499.8 | 0.742 | 1.688 | 2.422 |
| tcp-miss-r0 | dns-cand | r3 | 1499.8 | 0.73 | 1.669 | 2.45 |
| tcp-miss-r0-sat | aa-dns-base | r1 | 6434.7 | 0.531 | 0.982 | 1.329 |
| tcp-miss-r0-sat | aa-dns-base | r2 | 6349.2 | 0.534 | 0.99 | 1.379 |
| tcp-miss-r0-sat | aa-dns-base | r3 | 6441.8 | 0.531 | 0.977 | 1.333 |
| tcp-miss-r0-sat | dns-base | r1 | 6424.5 | 0.531 | 0.989 | 1.363 |
| tcp-miss-r0-sat | dns-base | r2 | 6265.0 | 0.537 | 1.018 | 1.496 |
| tcp-miss-r0-sat | dns-base | r3 | 6444.6 | 0.529 | 0.977 | 1.346 |
| tcp-miss-r0-sat | dns-cand | r1 | 6377.3 | 0.531 | 0.989 | 1.388 |
| tcp-miss-r0-sat | dns-cand | r2 | 6427.8 | 0.532 | 0.978 | 1.353 |
| tcp-miss-r0-sat | dns-cand | r3 | 6430.4 | 0.534 | 0.982 | 1.348 |
| tcp-miss-r10 | aa-dns-base | r1 | 1500.0 | 1.004 | 1.813 | 3.024 |
| tcp-miss-r10 | aa-dns-base | r2 | 1499.5 | 0.946 | 1.757 | 2.783 |
| tcp-miss-r10 | aa-dns-base | r3 | 1499.6 | 0.974 | 1.815 | 2.938 |
| tcp-miss-r10 | dns-base | r1 | 1498.0 | 1.032 | 1.771 | 2.786 |
| tcp-miss-r10 | dns-base | r2 | 1499.6 | 0.908 | 2.223 | 3.512 |
| tcp-miss-r10 | dns-base | r3 | 1500.0 | 1.072 | 1.891 | 2.81 |
| tcp-miss-r10 | dns-cand | r1 | 1500.0 | 0.989 | 1.836 | 2.894 |
| tcp-miss-r10 | dns-cand | r2 | 1499.6 | 1.061 | 1.854 | 2.704 |
| tcp-miss-r10 | dns-cand | r3 | 1500.0 | 0.966 | 1.735 | 2.591 |
| tcp-miss-r10-sat | aa-dns-base | r1 | 4775.7 | 0.724 | 1.263 | 1.798 |
| tcp-miss-r10-sat | aa-dns-base | r2 | 4872.4 | 0.71 | 1.219 | 1.741 |
| tcp-miss-r10-sat | aa-dns-base | r3 | 4798.4 | 0.717 | 1.269 | 1.835 |
| tcp-miss-r10-sat | dns-base | r1 | 4745.6 | 0.724 | 1.303 | 1.874 |
| tcp-miss-r10-sat | dns-base | r2 | 4804.3 | 0.719 | 1.243 | 1.821 |
| tcp-miss-r10-sat | dns-base | r3 | 4847.9 | 0.712 | 1.238 | 1.767 |
| tcp-miss-r10-sat | dns-cand | r1 | 4767.3 | 0.721 | 1.283 | 1.83 |
| tcp-miss-r10-sat | dns-cand | r2 | 4793.6 | 0.721 | 1.254 | 1.808 |
| tcp-miss-r10-sat | dns-cand | r3 | 4796.1 | 0.719 | 1.26 | 1.787 |
| tcp-miss-r100 | aa-dns-base | r1 | 1500.0 | 0.963 | 2.349 | 3.222 |
| tcp-miss-r100 | aa-dns-base | r2 | 1500.0 | 0.89 | 2.26 | 3.087 |
| tcp-miss-r100 | aa-dns-base | r3 | 1500.0 | 0.908 | 2.284 | 3.163 |
| tcp-miss-r100 | dns-base | r1 | 1500.0 | 0.966 | 2.429 | 3.513 |
| tcp-miss-r100 | dns-base | r2 | 1500.0 | 0.931 | 2.334 | 3.152 |
| tcp-miss-r100 | dns-base | r3 | 1499.2 | 0.912 | 2.401 | 3.353 |
| tcp-miss-r100 | dns-cand | r1 | 1499.8 | 0.961 | 2.401 | 3.312 |
| tcp-miss-r100 | dns-cand | r2 | 1496.8 | 0.97 | 2.312 | 3.331 |
| tcp-miss-r100 | dns-cand | r3 | 1499.2 | 0.981 | 2.309 | 3.158 |
| tcp-miss-r100-sat | aa-dns-base | r1 | 3684.3 | 0.799 | 2.064 | 2.576 |
| tcp-miss-r100-sat | aa-dns-base | r2 | 3713.5 | 0.797 | 2.052 | 2.514 |
| tcp-miss-r100-sat | aa-dns-base | r3 | 3480.9 | 0.843 | 2.233 | 3.043 |
| tcp-miss-r100-sat | dns-base | r1 | 3695.7 | 0.803 | 2.054 | 2.515 |
| tcp-miss-r100-sat | dns-base | r2 | 3678.5 | 0.8 | 2.082 | 2.597 |
| tcp-miss-r100-sat | dns-base | r3 | 3620.9 | 0.81 | 2.129 | 2.689 |
| tcp-miss-r100-sat | dns-cand | r1 | 3680.8 | 0.81 | 2.077 | 2.554 |
| tcp-miss-r100-sat | dns-cand | r2 | 3624.3 | 0.812 | 2.123 | 2.661 |
| tcp-miss-r100-sat | dns-cand | r3 | 3616.5 | 0.815 | 2.139 | 2.673 |
| udp-hit-r0 | aa-dns-base | r1 | 1499.4 | 0.082 | 0.374 | 0.684 |
| udp-hit-r0 | aa-dns-base | r2 | 1499.9 | 0.086 | 0.37 | 0.728 |
| udp-hit-r0 | aa-dns-base | r3 | 1498.0 | 0.082 | 0.375 | 0.755 |
| udp-hit-r0 | dns-base | r1 | 1499.1 | 0.078 | 0.344 | 0.642 |
| udp-hit-r0 | dns-base | r2 | 1498.8 | 0.077 | 0.391 | 1.007 |
| udp-hit-r0 | dns-base | r3 | 1499.7 | 0.081 | 0.353 | 0.638 |
| udp-hit-r0 | dns-cand | r1 | 1499.8 | 0.082 | 0.37 | 0.761 |
| udp-hit-r0 | dns-cand | r2 | 1498.9 | 0.082 | 0.369 | 0.75 |
| udp-hit-r0 | dns-cand | r3 | 1499.8 | 0.085 | 0.375 | 0.711 |
| udp-hit-r10 | aa-dns-base | r1 | 1499.2 | 0.082 | 0.342 | 0.644 |
| udp-hit-r10 | aa-dns-base | r2 | 1499.2 | 0.083 | 0.357 | 0.697 |
| udp-hit-r10 | aa-dns-base | r3 | 1499.7 | 0.084 | 0.391 | 0.724 |
| udp-hit-r10 | dns-base | r1 | 1499.7 | 0.082 | 0.352 | 0.635 |
| udp-hit-r10 | dns-base | r2 | 1499.2 | 0.083 | 0.374 | 0.744 |
| udp-hit-r10 | dns-base | r3 | 1498.7 | 0.086 | 0.375 | 0.713 |
| udp-hit-r10 | dns-cand | r1 | 1498.8 | 0.087 | 0.374 | 0.704 |
| udp-hit-r10 | dns-cand | r2 | 1499.8 | 0.079 | 0.356 | 0.657 |
| udp-hit-r10 | dns-cand | r3 | 1499.9 | 0.079 | 0.376 | 0.774 |
| udp-hit-r100 | aa-dns-base | r1 | 1500.0 | 0.084 | 0.404 | 0.782 |
| udp-hit-r100 | aa-dns-base | r2 | 1499.1 | 0.092 | 0.403 | 0.748 |
| udp-hit-r100 | aa-dns-base | r3 | 1498.5 | 0.082 | 0.378 | 0.727 |
| udp-hit-r100 | dns-base | r1 | 1499.4 | 0.084 | 0.368 | 0.669 |
| udp-hit-r100 | dns-base | r2 | 1499.1 | 0.084 | 0.381 | 0.738 |
| udp-hit-r100 | dns-base | r3 | 1499.2 | 0.089 | 0.404 | 0.805 |
| udp-hit-r100 | dns-cand | r1 | 1497.0 | 0.083 | 0.37 | 0.702 |
| udp-hit-r100 | dns-cand | r2 | 1499.9 | 0.092 | 0.412 | 0.805 |
| udp-hit-r100 | dns-cand | r3 | 1499.2 | 0.09 | 0.408 | 0.756 |
| udp-miss-r0 | aa-dns-base | r1 | 1497.7 | 0.611 | 1.707 | 2.446 |
| udp-miss-r0 | aa-dns-base | r2 | 1499.8 | 0.577 | 1.687 | 2.591 |
| udp-miss-r0 | aa-dns-base | r3 | 1499.5 | 0.615 | 1.705 | 2.503 |
| udp-miss-r0 | dns-base | r1 | 1500.0 | 0.59 | 1.628 | 2.276 |
| udp-miss-r0 | dns-base | r2 | 1500.0 | 0.602 | 1.69 | 2.4 |
| udp-miss-r0 | dns-base | r3 | 1499.4 | 0.61 | 1.692 | 2.358 |
| udp-miss-r0 | dns-cand | r1 | 1499.5 | 0.632 | 1.692 | 2.378 |
| udp-miss-r0 | dns-cand | r2 | 1499.6 | 0.618 | 1.69 | 2.615 |
| udp-miss-r0 | dns-cand | r3 | 1499.3 | 0.616 | 1.675 | 2.324 |
| udp-miss-r0-sat | aa-dns-base | r1 | 9003.1 | 0.447 | 0.804 | 1.051 |
| udp-miss-r0-sat | aa-dns-base | r2 | 8598.5 | 0.456 | 0.846 | 1.214 |
| udp-miss-r0-sat | aa-dns-base | r3 | 8908.5 | 0.45 | 0.82 | 1.075 |
| udp-miss-r0-sat | dns-base | r1 | 8690.0 | 0.453 | 0.841 | 1.138 |
| udp-miss-r0-sat | dns-base | r2 | 8892.8 | 0.451 | 0.816 | 1.079 |
| udp-miss-r0-sat | dns-base | r3 | 8809.2 | 0.451 | 0.829 | 1.157 |
| udp-miss-r0-sat | dns-cand | r1 | 8723.5 | 0.457 | 0.827 | 1.092 |
| udp-miss-r0-sat | dns-cand | r2 | 8990.1 | 0.444 | 0.808 | 1.075 |
| udp-miss-r0-sat | dns-cand | r3 | 8858.9 | 0.451 | 0.819 | 1.106 |
| udp-miss-r10 | aa-dns-base | r1 | 1500.0 | 0.66 | 1.342 | 2.799 |
| udp-miss-r10 | aa-dns-base | r2 | 1500.0 | 0.643 | 1.345 | 2.698 |
| udp-miss-r10 | aa-dns-base | r3 | 1500.0 | 0.668 | 1.369 | 2.619 |
| udp-miss-r10 | dns-base | r1 | 1500.0 | 0.658 | 1.369 | 2.717 |
| udp-miss-r10 | dns-base | r2 | 1500.0 | 0.655 | 1.361 | 2.771 |
| udp-miss-r10 | dns-base | r3 | 1500.0 | 0.65 | 1.346 | 2.724 |
| udp-miss-r10 | dns-cand | r1 | 1500.0 | 0.647 | 1.331 | 2.538 |
| udp-miss-r10 | dns-cand | r2 | 1500.0 | 0.634 | 1.347 | 2.701 |
| udp-miss-r10 | dns-cand | r3 | 1499.2 | 0.595 | 1.234 | 2.445 |
| udp-miss-r10-sat | aa-dns-base | r1 | 7267.4 | 0.516 | 0.917 | 1.349 |
| udp-miss-r10-sat | aa-dns-base | r2 | 6830.8 | 0.526 | 1.061 | 1.748 |
| udp-miss-r10-sat | aa-dns-base | r3 | 7079.2 | 0.525 | 0.956 | 1.469 |
| udp-miss-r10-sat | dns-base | r1 | 7258.9 | 0.518 | 0.92 | 1.341 |
| udp-miss-r10-sat | dns-base | r2 | 6129.2 | 0.533 | 1.357 | 2.622 |
| udp-miss-r10-sat | dns-base | r3 | 7092.8 | 0.528 | 0.947 | 1.426 |
| udp-miss-r10-sat | dns-cand | r1 | 7336.7 | 0.515 | 0.9 | 1.322 |
| udp-miss-r10-sat | dns-cand | r2 | 7149.7 | 0.519 | 0.93 | 1.391 |
| udp-miss-r10-sat | dns-cand | r3 | 7141.0 | 0.526 | 0.937 | 1.395 |
| udp-miss-r100 | aa-dns-base | r1 | 1470.7 | 0.597 | 4.554 | 11.668 |
| udp-miss-r100 | aa-dns-base | r2 | 1498.0 | 0.558 | 2.373 | 4.802 |
| udp-miss-r100 | aa-dns-base | r3 | 1499.9 | 0.489 | 1.943 | 4.533 |
| udp-miss-r100 | dns-base | r1 | 1500.0 | 0.636 | 2.455 | 4.85 |
| udp-miss-r100 | dns-base | r2 | 1499.9 | 0.534 | 3.136 | 8.649 |
| udp-miss-r100 | dns-base | r3 | 1500.0 | 0.579 | 2.274 | 5.2 |
| udp-miss-r100 | dns-cand | r1 | 1500.0 | 0.599 | 2.386 | 5.266 |
| udp-miss-r100 | dns-cand | r2 | 1500.0 | 0.569 | 2.343 | 6.136 |
| udp-miss-r100 | dns-cand | r3 | 1500.0 | 0.481 | 2.123 | 5.159 |
| udp-miss-r100-sat | aa-dns-base | r1 | 5069.7 | 0.552 | 1.677 | 2.166 |
| udp-miss-r100-sat | aa-dns-base | r2 | 4797.4 | 0.554 | 1.733 | 3.279 |
| udp-miss-r100-sat | aa-dns-base | r3 | 4821.7 | 0.582 | 1.8 | 2.41 |
| udp-miss-r100-sat | dns-base | r1 | 4942.8 | 0.555 | 1.774 | 2.67 |
| udp-miss-r100-sat | dns-base | r2 | 4544.4 | 0.598 | 1.917 | 3.367 |
| udp-miss-r100-sat | dns-base | r3 | 4892.0 | 0.568 | 1.768 | 2.564 |
| udp-miss-r100-sat | dns-cand | r1 | 4638.3 | 0.591 | 1.919 | 2.961 |
| udp-miss-r100-sat | dns-cand | r2 | 4899.1 | 0.582 | 1.786 | 2.314 |
| udp-miss-r100-sat | dns-cand | r3 | 4974.9 | 0.568 | 1.723 | 2.314 |

## CPU accounting

- primary: container cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas
  -> cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus
- cpu_scope.cpu_stat_exists=yes; missing => CPU_SCOPE=blocked
- process cpu: /proc/<pid>/stat utime+stime summed over all matching pids (userspace legs; kernel legs = n/a)
- /proc/stat recorded per-field (user nice system idle iowait irq softirq steal), diagnostic only; old 'CPU s/MiB sys' convention is dead

## pprof / stats diagnostics

- pprof enabled=False addr=127.0.0.1:6060 (attribution only; pprof runs are never gate evidence)
- captured files: 0 under pprof/<leg>/ (full list in summary.json / manifest.json)

## Blocked / reference-only

- REF-473: 473.27 MiB/s - REFERENCE_ONLY, never a gate
