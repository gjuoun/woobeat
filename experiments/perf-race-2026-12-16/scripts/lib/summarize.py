#!/usr/bin/env python3
"""summarize.py - turn raw/ artifacts into summary.json + REPORT.md.

Gate contract (P6 2.2):
  G-KERNEL-95       same-round koff/knat TCP sum_sent MiB/s >= 95.0
  G-RULES-5         same-round (koff - konN)/koff <= 5.0 for each konN
  G-USERS-95        same-round wu/knat >= 95.0 at MTU 1420 (same-round
                    latin-square only)
  G-USERS-JUMBO-95  same-round wu/knat >= 95.0 at MTU 8920, judged alone
  G-AA              |aa - base|/base per round; candidate deltas must exceed
                    max(|AA|, 1%) to escape INCONCLUSIVE
  REF-473           473.27 MiB/s is REFERENCE_ONLY, never a gate

CPU metric: cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas,
reported as cpu_s_per_GiB_{total,user,system} plus cpu_pct_one_core /
cpu_pct_all_cpus. /proc/stat is diagnostic only, fields split. proc utime/
stime (jiffies) is recorded per-pid-summed; kernel legs record n/a.
"""
import json, os, re, statistics, sys

L4_QPS_RATIO = 1.05
L4_QPS_MIN_DELTA_PCT = 5.0
L4_LATENCY_REGRESS_PCT = 5.0
L4_AA_FLOOR_PCT = 1.0

RUN_DIR, LANE, SUITE = sys.argv[1], sys.argv[2], sys.argv[3]
RAW = os.path.join(RUN_DIR, "raw")

def med(xs): return statistics.median(xs) if xs else None

def read(p):
    try:
        with open(p) as f: return f.read()
    except OSError: return None

TAG_RE = re.compile(r'^iperf-(.+)-(r\d+)-(i\d+)\.json$')
LEG_SUFFIXES = ("aa-wu-base","aa-wu","aa-srv-base","aa-dns-base","wu-base","srv-base",
                "srv-cand","dns-base","dns-cand","koff","knat","wu")
KON_RE = re.compile(r'-(kon\d+)$')

def split_cellleg(cellleg):
    for s in LEG_SUFFIXES:
        if cellleg.endswith("-" + s):
            return cellleg[: -len("-" + s)], s
    m = KON_RE.search(cellleg)
    if m: return cellleg[: -len("-" + m.group(1))], m.group(1)
    return None, None

def parse_iperf(path):
    try: d = json.load(open(path))
    except Exception: return None
    try:
        ss = d["end"]["sum_sent"]
        mib_s = ss["bytes"] / 1048576.0 / ss["seconds"]
        out = {"mib_s": round(mib_s, 2), "bytes": ss["bytes"],
               "seconds": ss["seconds"], "retransmits": ss.get("retransmits", 0)}
        s = d.get("end", {}).get("sum", {})
        if s.get("lost_percent") is not None:
            out["udp"] = {"lost_percent": s.get("lost_percent"),
                          "jitter_ms": s.get("jitter_ms"),
                          "packets": s.get("packets")}
        return out
    except Exception: return None

def parse_cpu(path):
    txt = read(path) or ""
    kv = {"procstat": []}
    for line in txt.splitlines():
        if line.startswith("procstat_"):
            kv["procstat"].append(line.strip()); continue
        if "=" in line:
            k, v = line.split("=", 1); kv[k.strip()] = v.strip()
    def t3(key):
        v = kv.get(key, "")
        if v.startswith("blocked") or not v: return "blocked"
        parts = v.split()
        return [int(x) for x in parts[:3]] if len(parts) >= 3 and parts[0].isdigit() else "blocked"
    def t4(key):
        v = kv.get(key, "")
        parts = v.split()
        return parts
    return {"cgroup_before": t3("cgroup_before"), "cgroup_after": t3("cgroup_after"),
            "proc_before": t4("proc_before"), "proc_after": t4("proc_after"),
            "wall_ns_before": kv.get("wall_ns_before"), "wall_ns_after": kv.get("wall_ns_after"),
            "procstat": kv["procstat"], "nproc": kv.get("nproc"), "clk_tck": kv.get("clk_tck")}

def cpu_metrics(cpu, bytes_sent):
    out = {"cpu_scope": "ok"}
    cb, ca = cpu["cgroup_before"], cpu["cgroup_after"]
    if cb == "blocked" or ca == "blocked":
        out["cpu_scope"] = "blocked"
        return out
    gib = bytes_sent / 1073741824.0
    if gib <= 0: return out
    d = [ca[i] - cb[i] for i in range(3)]
    out["cpu_s_per_GiB_total"] = round(d[0] / 1e6 / gib, 4)
    out["cpu_s_per_GiB_user"] = round(d[1] / 1e6 / gib, 4)
    out["cpu_s_per_GiB_system"] = round(d[2] / 1e6 / gib, 4)
    try:
        wall = int(cpu["wall_ns_after"]) - int(cpu["wall_ns_before"])
        if wall > 0:
            pct = d[0] / 1e6 / (wall / 1e9) * 100
            out["cpu_pct_one_core"] = round(pct, 1)
            nproc = int(cpu["nproc"] or 1)
            out["cpu_pct_all_cpus"] = round(pct / nproc, 1)
    except Exception: pass
    pb, pa = cpu["proc_before"], cpu["proc_after"]
    if isinstance(pb, list) and isinstance(pa, list) and \
       len(pb) >= 2 and len(pa) >= 2 and pb[0] != "n/a" and pa[0] != "n/a" \
       and pb[0].isdigit() and pa[0].isdigit():
        try:
            tck = int(cpu["clk_tck"] or 100)
            out["proc_user_s_per_GiB"] = round((int(pa[0]) - int(pb[0])) / tck / gib, 4)
            out["proc_sys_s_per_GiB"] = round((int(pa[1]) - int(pb[1])) / tck / gib, 4)
            out["proc_npids"] = pa[2] if len(pa) > 2 else None
        except Exception: pass
    else:
        out["proc_user_s_per_GiB"] = "n/a"
        out["proc_sys_s_per_GiB"] = "n/a"
    return out

def parse_ping(path):
    txt = read(path)
    if not txt: return None
    rtts = sorted(float(x) for x in re.findall(r'time=([0-9.]+)\s*ms', txt))
    m = re.search(r'([0-9.]+)%\s*packet loss', txt)
    if not rtts: return {"loss_pct": float(m.group(1)) if m else None, "samples": 0}
    def q(p): return round(rtts[int(p * (len(rtts) - 1))], 3)
    return {"samples": len(rtts), "p50_ms": q(0.5), "p95_ms": q(0.95), "p99_ms": q(0.99),
            "loss_pct": float(m.group(1)) if m else None}

# ---------- collect iperf runs ---------------------------------------------------
runs = {}
for fn in sorted(os.listdir(RAW)):
    m = TAG_RE.match(fn)
    if not m: continue
    cellleg, rnd, rep = m.group(1), m.group(2), m.group(3)
    cell, leg = split_cellleg(cellleg)
    if cell is None: continue
    ip = parse_iperf(os.path.join(RAW, fn))
    if ip is None: continue
    cpu = parse_cpu(os.path.join(RAW, "cpu-%s-%s-%s.txt" % (cellleg, rnd, rep)))
    rec = runs.setdefault(cell, {}).setdefault(leg, {}).setdefault(rnd, {"reps": []})
    ip["cpu"] = cpu_metrics(cpu, ip["bytes"])
    rec["reps"].append(ip)

# attach pings
for fn in sorted(os.listdir(RAW)):
    if not fn.startswith("ping-"): continue
    tag = fn[5:-4]
    p = parse_ping(os.path.join(RAW, fn))
    if p is None: continue
    for cell, legs in runs.items():
        for leg, rr in legs.items():
            if tag == "%s-%s-idle" % (cell, leg):
                for r in rr.values(): r["ping_idle"] = p
            m3 = re.match(r'(.+)-(r\d+)-i\d+-load$', tag)
            if m3 and m3.group(1) == "%s-%s" % (cell, leg):
                rr.setdefault(m3.group(2), {})["ping_load"] = p

# dns artifacts
dns_runs = {}
DNS_RE = re.compile(r'^dns-(.+)-(r\d+)\.json$')
for fn in sorted(os.listdir(RAW)):
    m = DNS_RE.match(fn)
    if not m: continue
    cellleg, rnd = m.group(1), m.group(2)
    cell, leg = split_cellleg(cellleg)
    if cell is None: continue
    try: d = json.load(open(os.path.join(RAW, fn)))
    except Exception: continue
    dns_runs.setdefault(cell, {}).setdefault(leg, {})[rnd] = d

dns_sources = {}
DNSSRC_RE = re.compile(r'^dnssrc-(.+)-(r\d+)\.json$')
for fn in sorted(os.listdir(RAW)):
    m = DNSSRC_RE.match(fn)
    if not m: continue
    cellleg, rnd = m.group(1), m.group(2)
    cell, leg = split_cellleg(cellleg)
    if cell is None: continue
    try: sd = json.load(open(os.path.join(RAW, fn)))
    except Exception: continue
    dns_sources.setdefault(cell, {}).setdefault(leg, {})[rnd] = sd

# nft count artifacts (server-coord)
nft_counts = {}
NFT_RE = re.compile(r'^nftcount-(peers\d+)-(srv-base|srv-cand|aa-srv-base)-(r\d+)\.txt$')
for fn in sorted(os.listdir(RAW)):
    m = NFT_RE.match(fn)
    if not m: continue
    try: n = int((read(os.path.join(RAW, fn)) or "0").strip() or 0)
    except Exception: continue
    nft_counts.setdefault(m.group(1), {}).setdefault(m.group(2), {})[m.group(3)] = n

# ---------- per-round medians ---------------------------------------------------
def rounds_of(cell, leg): return runs.get(cell, {}).get(leg, {})
def round_median(cell, leg, rnd, key="mib_s"):
    rr = rounds_of(cell, leg).get(rnd)
    if not rr: return None
    return med([x[key] for x in rr["reps"] if key in x])
def all_rounds(cell, leg): return sorted(rounds_of(cell, leg).keys())

def leg_summary(cell, leg):
    rr = rounds_of(cell, leg)
    out = {"rounds": {}, "cpu_s_per_GiB_total_runs": []}
    for rnd, rec in sorted(rr.items()):
        reps = rec["reps"]
        rnd_rec = {
            "mib_s_runs": [x["mib_s"] for x in reps],
            "mib_s_median": med([x["mib_s"] for x in reps]),
            "retrans_runs": [x.get("retransmits") for x in reps],
            "cpu": [x["cpu"] for x in reps],
        }
        for k in ("ping_idle", "ping_load"):
            if k in rec: rnd_rec[k] = rec[k]
        out["rounds"][rnd] = rnd_rec
        for x in reps:
            c = x["cpu"].get("cpu_s_per_GiB_total")
            if isinstance(c, (int, float)): out["cpu_s_per_GiB_total_runs"].append(c)
    vals = [r["mib_s_median"] for r in out["rounds"].values() if r["mib_s_median"] is not None]
    out["mib_s_median_of_rounds"] = med(vals)
    out["mib_s_min"] = min(vals) if vals else None
    out["mib_s_max"] = max(vals) if vals else None
    out["cpu_s_per_GiB_total_median"] = med(out["cpu_s_per_GiB_total_runs"])
    return out

cells = {}
for cell, legs in runs.items():
    cells[cell] = {leg: leg_summary(cell, leg) for leg in legs}

def aa_noise(cell, base_leg, aa_leg):
    diffs, per = [], {}
    for rnd in all_rounds(cell, base_leg):
        a = round_median(cell, aa_leg, rnd); b = round_median(cell, base_leg, rnd)
        if a is not None and b:
            d = (a - b) / b
            per[rnd] = round(d * 100, 2)
            diffs.append(abs(d))
    return {"per_round_pct": per, "abs_median_pct": round(med(diffs) * 100, 2) if diffs else None}

def noise_floor(cell, base_leg, aa_leg):
    aa = aa_noise(cell, base_leg, aa_leg)
    aav = aa["abs_median_pct"]
    return aa, max(aav if aav is not None else 0.0, 1.0)

gates = []
def gate(name, verdict, detail):
    gates.append({"gate": name, "verdict": verdict, "detail": detail})

M5_ARM_RE = re.compile(r'^(m\d+-p\d+)-(ctrl|txqv4096|txqt4096|txqs4096|txqall4096|gro0|gso0|gro0gso0|d64|d128|w4m|w16m)$')

def is_diag_cell(cell):
    # Diagnostic cells (reverse -R legs, 8920 UDP jumbo variants, M3 knob
    # matrix cells, M5 retrans arm cells) stay out of every 95%/lane gate;
    # they are recorded for attribution only.
    return (cell.endswith("-rev") or "-rev-" in cell or "-j8920" in cell
            or cell.endswith("-diag")
            or "-netem-" in cell
            or re.search(r'-kd\d+-gro\d+-gso\d+$', cell) is not None
            or M5_ARM_RE.search(cell) is not None)

TCP_CELLS = {c: l for c, l in cells.items() if not c.startswith("udp") and not is_diag_cell(c)}
DIAG_CELLS = sorted(c for c in cells if is_diag_cell(c))
REF_473 = {"value_mib_s": 473.27, "status": "REFERENCE_ONLY",
           "note": "1.5x round-2 1420 baseline; never a gate. Same-round native "
                   "below it marks CEILING_LIMITED."}

if SUITE in ("kernel-policy", "final"):
    for cell, legs in TCP_CELLS.items():
        if "koff" in legs and "knat" in legs:
            ratios = []
            for rnd in all_rounds(cell, "koff"):
                k = round_median(cell, "koff", rnd); n = round_median(cell, "knat", rnd)
                if k is not None and n: ratios.append(100.0 * k / n)
            v = med(ratios)
            gate("G-KERNEL-95[%s]" % cell,
                 "PASS" if v is not None and v >= 95.0 else "FAIL",
                 {"per_round_pct": [round(x, 2) for x in ratios],
                  "median_pct": round(v, 2) if v is not None else None})
        for leg in legs:
            m = re.match(r'kon(\d+)$', leg)
            if m and "koff" in legs:
                ovs = []
                for rnd in all_rounds(cell, leg):
                    off = round_median(cell, "koff", rnd); on = round_median(cell, leg, rnd)
                    if off and on is not None: ovs.append(100.0 * (off - on) / off)
                v = med(ovs)
                gate("G-RULES-5[%s/rules%s]" % (cell, m.group(1)),
                     "PASS" if v is not None and v <= 5.0 else "FAIL",
                     {"per_round_pct": [round(x, 2) for x in ovs],
                      "median_pct": round(v, 2) if v is not None else None})
    if SUITE == "final":
        for cell, legs in TCP_CELLS.items():
            if "wu" in legs and "knat" in legs:
                ratios = []
                for rnd in all_rounds(cell, "wu"):
                    w = round_median(cell, "wu", rnd); n = round_median(cell, "knat", rnd)
                    if w is not None and n: ratios.append(100.0 * w / n)
                v = med(ratios)
                name = "G-USERS-JUMBO-95" if "8920" in cell or "j8920" in cell else "G-USERS-95"
                gate("%s[%s]" % (name, cell),
                     "PASS" if v is not None and v >= 95.0 else "FAIL",
                     {"per_round_pct": [round(x, 2) for x in ratios],
                      "median_pct": round(v, 2) if v is not None else None})

if SUITE in ("userspace-bind", "userspace-tun"):
    for cell, legs in cells.items():
        if is_diag_cell(cell): continue
        if "wu" not in legs or "wu-base" not in legs: continue
        aa, floor = noise_floor(cell, "wu-base", "aa-wu-base")
        gate("G-AA[%s]" % cell, "INFO", aa)
        regr, impr = [], []
        for rnd in all_rounds(cell, "wu"):
            c = round_median(cell, "wu", rnd); b = round_median(cell, "wu-base", rnd)
            if c is not None and b:
                regr.append(100.0 * (b - c) / b)
                impr.append(100.0 * (c - b) / b)
        v = med(regr); iv = med(impr)
        gate("LANE-REGRESSION[%s]" % cell,
             "PASS" if v is not None and v <= floor else "FAIL",
             {"floor_pct": floor, "per_round_regression_pct": [round(x, 2) for x in regr]})
        if iv is not None and iv >= 3.0 and iv > floor:
            gate("LANE-IMPROVEMENT[%s]" % cell, "PASS", {"median_improve_pct": round(iv, 2)})
        elif iv is not None:
            gate("LANE-IMPROVEMENT[%s]" % cell, "INCONCLUSIVE",
                 {"median_improve_pct": round(iv, 2), "floor_pct": floor})
        if "knat" in legs:
            ratios = []
            for rnd in all_rounds(cell, "wu"):
                w = round_median(cell, "wu", rnd); n = round_median(cell, "knat", rnd)
                if w is not None and n: ratios.append(100.0 * w / n)
            v2 = med(ratios)
            name = "G-USERS-JUMBO-95" if ("8920" in cell or "j8920" in cell) else "G-USERS-95"
            gate("%s[%s]" % (name, cell),
                 "PASS" if v2 is not None and v2 >= 95.0 else "FAIL",
                 {"per_round_pct": [round(x, 2) for x in ratios],
                  "median_pct": round(v2, 2) if v2 is not None else None})

if SUITE == "dns":
    def l4_env_qps():
        et = read(os.path.join(RUN_DIR, "env.txt")) or ""
        val = None
        for line in et.splitlines():
            if line.startswith("dns_qps="):
                val = line.split("=", 1)[1].strip()
        try:
            return float(val) if val else 1500.0
        except Exception:
            return 1500.0
    def l4_is_sat(cell):
        if cell.endswith("-sat"):
            return True
        for legdata in dns_runs.get(cell, {}).values():
            for d in legdata.values():
                if d.get("saturate") is True:
                    return True
        return False
    def l4_side_offered(legdata):
        for d in legdata.values():
            v = d.get("offered_qps")
            if isinstance(v, (int, float)) and v > 0:
                return float(v)
        return l4_env_qps()
    def l4_completed(legdata, offered):
        vals = [d.get("qps") for d in legdata.values() if isinstance(d.get("qps"), (int, float))]
        return bool(vals) and offered > 0 and med(vals) >= 0.99 * offered
    for cell, legs in dns_runs.items():
        b, c, aa = legs.get("dns-base", {}), legs.get("dns-cand", {}), legs.get("aa-dns-base", {})
        aad = []
        for rnd in b:
            bq, aq = b[rnd].get("qps"), aa[rnd].get("qps") if rnd in aa else None
            if bq and aq:
                aad.append(abs(aq - bq) / bq)
        floor = max((med(aad) or 0) * 100, L4_AA_FLOOR_PCT)
        deltas, p50r, p95r = [], [], []
        for rnd in b:
            if rnd in c and b[rnd].get("qps") and c[rnd].get("qps"):
                deltas.append(100.0 * (c[rnd]["qps"] - b[rnd]["qps"]) / b[rnd]["qps"])
                if b[rnd].get("p50_ms") is not None and c[rnd].get("p50_ms") is not None:
                    p50r.append(100.0 * (c[rnd]["p50_ms"] - b[rnd]["p50_ms"]) / b[rnd]["p50_ms"])
                if b[rnd].get("p95_ms") is not None and c[rnd].get("p95_ms") is not None:
                    p95r.append(100.0 * (c[rnd]["p95_ms"] - b[rnd]["p95_ms"]) / b[rnd]["p95_ms"])
        v = med(deltas); p50 = med(p50r); p95 = med(p95r)
        is_sat = l4_is_sat(cell)
        if is_sat:
            gate("G-AA[%s]" % cell, "INFO",
                 {"floor_pct": round(floor, 2), "aa_mode": "saturation"})
            completed = {}
            for lname, ldata in (("dns-base", b), ("dns-cand", c), ("aa-dns-base", aa)):
                completed[lname] = {rnd: d.get("qps") for rnd, d in sorted(ldata.items())}
            has_offered = any(d.get("offered_qps") is not None
                              for ldata in (b, c, aa) for d in ldata.values())
            if has_offered:
                saturated = any(
                    isinstance(d.get("offered_qps"), (int, float)) and isinstance(d.get("qps"), (int, float))
                    and d["qps"] < d["offered_qps"]
                    for ldata in (b, c, aa) for d in ldata.values())
            else:
                saturated = True
            if not saturated:
                verdict = "CAPPED"
            elif v is not None and v >= L4_QPS_MIN_DELTA_PCT and v > floor \
                    and (p95 is None or p95 <= L4_LATENCY_REGRESS_PCT):
                verdict = "PASS"
            elif v is not None and v < -floor:
                verdict = "FAIL"
            elif v is not None and p95 is not None and p95 > L4_LATENCY_REGRESS_PCT:
                verdict = "FAIL"
            else:
                verdict = "INCONCLUSIVE"
            det = {"completed_qps": completed,
                   "median_delta_pct": round(v, 2) if v is not None else None,
                   "floor_pct": round(floor, 2),
                   "p95_regress_pct": round(p95, 2) if p95 is not None else None,
                   "saturate": True, "saturated": saturated,
                   "aa_mode": "saturation"}
            if not saturated:
                det["note"] = "INCONCLUSIVE (not saturated)"
            gate("L4-QPS[%s]" % cell, verdict, det)
        else:
            gate("G-AA[%s]" % cell, "INFO",
                 {"floor_pct": round(floor, 2), "aa_mode": "offered-load"})
            off_b, off_c = l4_side_offered(b), l4_side_offered(c)
            capped = l4_completed(b, off_b) and l4_completed(c, off_c)
            if capped:
                qps_verdict = "CAPPED"
            elif v is not None and v >= L4_QPS_MIN_DELTA_PCT and v > floor \
                    and (p95 is None or p95 <= L4_LATENCY_REGRESS_PCT):
                qps_verdict = "PASS"
            elif v is not None and v < -floor:
                qps_verdict = "FAIL"
            elif v is not None and p95 is not None and p95 > L4_LATENCY_REGRESS_PCT:
                qps_verdict = "FAIL"
            else:
                qps_verdict = "INCONCLUSIVE"
            qdet = {"median_delta_pct": round(v, 2) if v is not None else None,
                    "floor_pct": round(floor, 2),
                    "p95_regress_pct": round(p95, 2) if p95 is not None else None,
                    "offered_qps": {"dns-base": off_b, "dns-cand": off_c},
                    "capped": capped, "aa_mode": "offered-load"}
            if capped:
                qdet["note"] = "INCONCLUSIVE (not saturated)"
            gate("L4-QPS[%s]" % cell, qps_verdict, qdet)
            is_hit = "-hit-" in ("-" + cell + "-")
            if is_hit and capped:
                lat_verdict = "CAPPED"
            elif (p50 is not None and p50 > L4_LATENCY_REGRESS_PCT) or \
                 (p95 is not None and p95 > L4_LATENCY_REGRESS_PCT):
                lat_verdict = "FAIL"
            else:
                lat_verdict = "PASS"
            ldet = {"p50_regress_pct": round(p50, 2) if p50 is not None else None,
                    "p95_regress_pct": round(p95, 2) if p95 is not None else None,
                    "offered_qps": {"dns-base": off_b, "dns-cand": off_c},
                    "capped": capped, "aa_mode": "offered-load"}
            if lat_verdict == "CAPPED":
                ldet["note"] = "INCONCLUSIVE (not saturated)"
            gate("L4-LATENCY[%s]" % cell, lat_verdict, ldet)

if SUITE == "server-coord":
    def sc_env(k):
        et2 = read(os.path.join(RUN_DIR, "env.txt")) or ""
        for line in et2.splitlines():
            if line.startswith(k + "="):
                return line.split("=", 1)[1].strip()
        return None
    base_role = sc_env("base_role")
    base_sha = sc_env("base_sha") or "unrecorded"
    if base_role not in ("pinned", "previous-wave"):
        base_role = None
    for cell, m in nft_counts.items():
        b, c = m.get("srv-base", {}), m.get("srv-cand", {})
        aa = m.get("aa-srv-base", {})
        ratios = []
        for rnd in b:
            if rnd in c and b[rnd]: ratios.append(c[rnd] / b[rnd])
        v = med(ratios)
        per_round = {r: {"base": b[r], "cand": c.get(r)} for r in b}
        ratio = round(v, 3) if v is not None else None
        if base_role is None:
            verdict = "PASS" if v is not None and v <= 0.1 else "FAIL"
            if cell != "peers100":
                verdict = "INFO"
            gate("L5-NFT-RULES[%s]" % cell, verdict,
                 {"ratio_cand_over_base": ratio,
                  "goal": "<=0.1 (10x reduction at N=100 peers; other cells INFO)",
                  "per_round": per_round})
        elif base_role == "pinned":
            base_ok = bool(b) and all(x == 100 for x in b.values())
            if cell != "peers100":
                verdict = "INFO"
            elif not base_ok or v is None:
                verdict = "FAIL"
            else:
                verdict = "PASS" if v <= 0.1 else "FAIL"
            det = {"base_role": base_role, "base_sha": base_sha,
                   "ratio_cand_over_base": ratio,
                   "goal": "<=0.1 vs pinned pre-opt base; base count == N (100) every round",
                   "per_round": per_round}
            if cell == "peers100" and not base_ok:
                det["reason"] = "base-not-pre-opt"
            gate("L5-NFT-RULES-ACHIEVED[%s]" % cell, verdict, det)
        else:
            noise = max([0] + [abs(aa[k] - b[k]) for k in b if k in aa and aa[k] is not None])
            deltas = [c[r] - b[r] for r in b if r in c and c[r] is not None]
            if cell != "peers100":
                verdict = "INFO"
            else:
                verdict = "PASS" if len(deltas) == len(b) and b and all(d <= noise for d in deltas) else "FAIL"
            gate("L5-NFT-RULES-REGRESSION[%s]" % cell, verdict,
                 {"base_role": base_role, "base_sha": base_sha,
                  "ratio_cand_over_base": ratio,
                  "rule": "cand - base <= max(0, max |aa - base|) every round; ratio informational",
                  "aa_noise_count": noise,
                  "per_round": {r: {"base": b[r], "cand": c.get(r), "aa": aa.get(r)} for r in b}})
    for cell, legs in TCP_CELLS.items():
        if "srv-base" in legs and "srv-cand" in legs:
            aa, floor = noise_floor(cell, "srv-base", "aa-srv-base")
            gate("G-AA[%s]" % cell, "INFO", aa)
            regr = []
            for rnd in all_rounds(cell, "srv-cand"):
                c2 = round_median(cell, "srv-cand", rnd); b2 = round_median(cell, "srv-base", rnd)
                if c2 is not None and b2: regr.append(100.0 * (b2 - c2) / b2)
            v = med(regr)
            gate("L5-THROUGHPUT[%s]" % cell,
                 "PASS" if v is not None and v <= floor else "FAIL",
                 {"floor_pct": floor, "per_round_regression_pct": [round(x, 2) for x in regr]})
    gate("L5-COORD-SNAPSHOT", "BLOCKED",
         "accepted limitation: TLS bootstrap out of harness scope; correctness and "
         "scale covered by internal/coord tests and benchmarks (PROTOCOL.md, "
         "Accepted limitations). Not a PASS.")

# ---------- manifest + report ---------------------------------------------------
env = {}
et = read(os.path.join(RUN_DIR, "env.txt")) or ""
for line in et.splitlines():
    if "=" in line:
        k, v = line.split("=", 1); env.setdefault(k, []).append(v)
def envv(k, d="unrecorded"):
    v = env.get(k); return v[-1] if v else d

import hashlib
DIAGNOSTIC_SUITE = SUITE in ("m3-knobs", "m5-retrans", "netem")

# ---- M3 pprof / stats artifact inventory ---------------------------------------
pprof_dir = os.path.join(RUN_DIR, "pprof")
pprof_files = []
if os.path.isdir(pprof_dir):
    for root, dirs, files in os.walk(pprof_dir):
        dirs.sort()
        for fn in sorted(files):
            rel = os.path.relpath(os.path.join(root, fn), RUN_DIR)
            pprof_files.append(rel.replace(os.sep, "/"))
pprof_enabled = envv("pprof", "0") == "1"
pprof_addr = envv("pprof_addr", "")
pprof_info = {"enabled": pprof_enabled, "addr": pprof_addr,
              "dir": "pprof", "files": pprof_files}

def pprof_stat_scan(obj):
    out = {}
    pat = re.compile(r'drain|overflow|rx_?queue|gro|gso', re.I)
    def walk(o, prefix="", in_match=False):
        if isinstance(o, dict):
            for k, v in o.items():
                key = "%s.%s" % (prefix, k) if prefix else str(k)
                km = in_match or pat.search(str(k)) is not None
                if isinstance(v, (dict, list)):
                    walk(v, key, km)
                elif km:
                    out[key] = v
        elif isinstance(o, list):
            if (in_match or pat.search(prefix)) and all(not isinstance(x, (dict, list)) for x in o):
                out[prefix] = o
                return
            for i, v in enumerate(o):
                if isinstance(v, (dict, list)):
                    walk(v, "%s[%d]" % (prefix, i), in_match or pat.search(prefix) is not None)
    walk(obj)
    return out

stats_counters = {}
for rel in pprof_files:
    base = rel.rsplit("/", 1)[-1]
    if not (base.startswith("stats-") and base.endswith(".json")):
        continue
    try:
        with open(os.path.join(RUN_DIR, rel)) as f:
            data = json.load(f)
    except Exception:
        continue
    sel = pprof_stat_scan(data)
    if not sel:
        continue
    parts = rel.split("/")
    leg = parts[1] if len(parts) > 2 and parts[0] == "pprof" else "unknown"
    stats_counters.setdefault(leg, {}).update(sel)

# ---- M3/M5 attribution table (diagnostic only, never a gate) ------------------
KNOB_RE = re.compile(r'^(m\d+-p\d+)-kd(\d+)-gro(\d+)-gso(\d+)$')
M5_ARM_TABLE = {
    "ctrl": (16, 1, 1, 0, 0, 0), "txqv4096": (16, 1, 1, 4096, 0, 0),
    "txqt4096": (16, 1, 1, 0, 4096, 0), "txqs4096": (16, 1, 1, 0, 0, 4096),
    "txqall4096": (16, 1, 1, 4096, 4096, 4096), "gro0": (16, 0, 1, 0, 0, 0),
    "gso0": (16, 1, 0, 0, 0, 0), "gro0gso0": (16, 0, 0, 0, 0, 0),
    "d64": (64, 1, 1, 0, 0, 0), "d128": (128, 1, 1, 0, 0, 0),
    "w4m": (16, 1, 1, 0, 0, 0), "w16m": (16, 1, 1, 0, 0, 0),
}

def parse_queue_file(path):
    txt = read(path)
    if not txt:
        return None
    devs = {}
    cur = None
    mode = None
    section = None
    ss_retrans_cur = 0
    ss_retrans_tot = 0
    ss_drops = 0
    for line in txt.splitlines():
        if line.startswith("## device "):
            parts = line.split()
            cur = parts[2] if len(parts) > 2 else None
            section = "device"
            mode = None
            if cur:
                devs.setdefault(cur, {})
            continue
        if line.startswith("## "):
            cur = None
            mode = None
            section = line[3:].strip()
            continue
        if section == "device" and cur is not None:
            s = line.strip()
            if "qlen" not in devs[cur]:
                qm = re.search(r'qlen (\d+)', line)
                if qm:
                    devs[cur]["qlen"] = int(qm.group(1))
            if s.startswith("RX:"):
                mode = "rx"; continue
            if s.startswith("TX:"):
                mode = "tx"; continue
            if mode and re.match(r'^\d+(\s+\d+)+$', s):
                nums = [int(x) for x in s.split()]
                if len(nums) >= 4:
                    devs[cur][mode + "_dropped"] = nums[3]
                mode = None
            continue
        if section == "ss_estab":
            for mm in re.finditer(r'retrans:(\d+)/(\d+)', line):
                ss_retrans_cur += int(mm.group(1))
                ss_retrans_tot += int(mm.group(2))
            for mm in re.finditer(r'\b(drops?|lost):(\d+)', line):
                ss_drops += int(mm.group(2))
    return {"devs": devs, "ss_retrans_current": ss_retrans_cur,
            "ss_retrans_total": ss_retrans_tot, "ss_drops": ss_drops}

QUEUE_DELTA_KEYS = ("veth0_tx_dropped", "woobeat_tx_dropped", "vethsrv_tx_dropped",
                    "vethsrv_rx_dropped", "wg0_tx_dropped", "wgcli_tx_dropped",
                    "ss_retrans_total", "ss_drops")

def queue_deltas(cell, leg):
    tot = {k: 0 for k in QUEUE_DELTA_KEYS}
    found = False
    qlens = {}
    devmap = (("veth0", "tx_dropped", "veth0_tx_dropped"),
              ("woobeat", "tx_dropped", "woobeat_tx_dropped"),
              ("veth-srv", "tx_dropped", "vethsrv_tx_dropped"),
              ("veth-srv", "rx_dropped", "vethsrv_rx_dropped"),
              ("wg0", "tx_dropped", "wg0_tx_dropped"),
              ("wgcli", "tx_dropped", "wgcli_tx_dropped"))
    for rnd in all_rounds(cell, leg):
        pre = parse_queue_file(os.path.join(RAW, "queue-%s-%s-%s-pre.txt" % (cell, leg, rnd)))
        post = parse_queue_file(os.path.join(RAW, "queue-%s-%s-%s-post.txt" % (cell, leg, rnd)))
        if not pre or not post:
            continue
        found = True
        for dname, field, outk in devmap:
            pv = pre["devs"].get(dname, {}).get(field)
            qv = post["devs"].get(dname, {}).get(field)
            if pv is not None and qv is not None:
                tot[outk] += qv - pv
        for dname in ("veth0", "woobeat", "veth-srv", "wg0", "wgcli"):
            qq = (post["devs"].get(dname) or {}).get("qlen")
            if qq is not None:
                qlens[dname] = qq
        for k in ("ss_retrans_total", "ss_drops"):
            tot[k] += post[k] - pre[k]
    if not found:
        return None, {}
    return tot, qlens

def retrans_stats(cell, leg, secs):
    rr = cells.get(cell, {}).get(leg, {}).get("rounds", {})
    per_round = {}
    all_rets = []
    rpg_rounds = []
    for rnd in sorted(rr.keys()):
        rec = rr[rnd]
        rets = rec.get("retrans_runs") or []
        mibs = rec.get("mib_s_runs") or []
        per_round[rnd] = rets
        all_rets.extend([x for x in rets if isinstance(x, (int, float))])
        sret = 0.0
        sgib = 0.0
        for i, ret in enumerate(rets):
            if i < len(mibs) and mibs[i] is not None and ret is not None:
                sret += ret
                sgib += mibs[i] * secs / 1024.0
        if sgib > 0:
            rpg_rounds.append(sret / sgib)
    return per_round, med(all_rets), med(rpg_rounds)

attribution_rows = []
if DIAGNOSTIC_SUITE:
    ref_m3 = {}
    ref_m5 = {}
    for cell, legs in cells.items():
        m = KNOB_RE.match(cell)
        if m:
            base = m.group(1)
            for leg, s_ in legs.items():
                val = s_.get("mib_s_median_of_rounds")
                if (m.group(2), m.group(3), m.group(4)) == ("16", "0", "0") and val:
                    ref_m3[(base, leg)] = val
            continue
        m5r = M5_ARM_RE.match(cell)
        if m5r and m5r.group(2) == "ctrl":
            base = m5r.group(1)
            for leg, s_ in legs.items():
                val = s_.get("mib_s_median_of_rounds")
                if val:
                    ref_m5[(base, leg)] = val
    try:
        secs = float(envv("iperf_secs", "10") or 10)
    except Exception:
        secs = 10.0
    for cell, legs in cells.items():
        m = KNOB_RE.match(cell)
        m5 = M5_ARM_RE.match(cell) if SUITE == "m5-retrans" else None
        base = m.group(1) if m else (m5.group(1) if m5 else cell)
        knobs = ({"tun_drain": int(m.group(2)), "udp_gro": int(m.group(3)),
                  "udp_gso": int(m.group(4))} if m else None)
        arm = None
        txq = None
        if m5:
            arm = m5.group(2)
            kstr = envv("retrans_knobs_" + cell, "")
            if kstr and kstr != "unrecorded":
                kp = kstr.split(":")
                if len(kp) == 3:
                    try:
                        knobs = {"tun_drain": int(kp[0]), "udp_gro": int(kp[1]),
                                 "udp_gso": int(kp[2])}
                    except Exception:
                        pass
            if knobs is None and arm in M5_ARM_TABLE:
                a = M5_ARM_TABLE[arm]
                knobs = {"tun_drain": a[0], "udp_gro": a[1], "udp_gso": a[2]}
            tstr = envv("retrans_txq_" + cell, "")
            if tstr and tstr != "unrecorded":
                tp2 = tstr.split(":")
                if len(tp2) == 6:
                    try:
                        txq = {"veth0": int(tp2[1]), "woobeat": int(tp2[3]),
                               "veth-srv": int(tp2[5])}
                    except Exception:
                        txq = None
            if txq is None and arm in M5_ARM_TABLE:
                a = M5_ARM_TABLE[arm]
                txq = {"veth0": a[3], "woobeat": a[4], "veth-srv": a[5]}
        for leg, s_ in legs.items():
            val = s_.get("mib_s_median_of_rounds")
            row = {"cell": cell, "param": base, "arm": arm, "knobs": knobs,
                   "txq": txq, "leg": leg,
                   "mib_s_median": val, "mib_s_min": s_.get("mib_s_min"),
                   "mib_s_max": s_.get("mib_s_max"),
                   "cpu_s_per_GiB_total_median": s_.get("cpu_s_per_GiB_total_median"),
                   "rounds": len(s_.get("rounds", {}))}
            if m5:
                rr_n, ret_med, rpg_med = retrans_stats(cell, leg, secs)
                row["retrans_runs"] = rr_n
                row["retrans_median"] = ret_med
                row["retrans_per_gib_median"] = round(rpg_med, 4) if rpg_med is not None else None
                rv = ref_m5.get((base, leg))
                if rv and val is not None:
                    row["rel_to_ctrl_pct"] = round(100.0 * (val - rv) / rv, 2)
                else:
                    row["rel_to_ctrl_pct"] = None
                qd, qlens = queue_deltas(cell, leg)
                row["queue_deltas"] = qd
                row["qlen_observed"] = qlens
                for k in QUEUE_DELTA_KEYS:
                    row[k] = qd.get(k) if qd else None
            else:
                row["retrans_runs"] = None
                row["retrans_median"] = None
                row["retrans_per_gib_median"] = None
                row["rel_to_ctrl_pct"] = None
                row["queue_deltas"] = None
                row["qlen_observed"] = {}
                for k in QUEUE_DELTA_KEYS:
                    row[k] = None
                rv = ref_m3.get((base, leg))
                if rv and val is not None:
                    row["rel_to_kd16_gro0_gso0_pct"] = round(100.0 * (val - rv) / rv, 2)
                else:
                    row["rel_to_kd16_gro0_gso0_pct"] = None
            attribution_rows.append(row)
    attribution_rows.sort(key=lambda r: (
        r["param"],
        (r["knobs"] or {}).get("tun_drain", -1),
        (r["knobs"] or {}).get("udp_gro", -1),
        (r["knobs"] or {}).get("udp_gso", -1),
        r.get("arm") or "",
        r["leg"]))

if DIAGNOSTIC_SUITE:
    overall = "DIAGNOSTIC"
else:
    overall = "PASS" if gates and all(g["verdict"] in ("PASS", "INFO", "BLOCKED") for g in gates) \
              else ("FAIL" if any(g["verdict"] == "FAIL" for g in gates) else "INCONCLUSIVE")

summary = {
    "run_id": os.path.basename(RUN_DIR), "lane": LANE, "suite": SUITE,
    "env": {k: v[-1] if len(v) == 1 else v for k, v in env.items()},
    "cells": cells, "dns_cells": dns_runs, "dns_sources": dns_sources,
    "nft_counts": nft_counts,
    "gates": gates, "overall": overall, "ref_473": REF_473,
    "diagnostic": DIAGNOSTIC_SUITE,
    "gate_mode": "diagnostic" if DIAGNOSTIC_SUITE else "product-gate",
    "diagnostic_note": ("DIAGNOSTIC / attribution only; no 95%/lane/L4/L5 product gate is evaluated"
                        if DIAGNOSTIC_SUITE else None),
    "diagnostic_cells": DIAG_CELLS,
    "pprof": pprof_info,
    "stats_counters": stats_counters,
    "attribution": attribution_rows,
    "native_fwmark": envv("native_fwmark", "0x51820"),
    "fwmark_evidence_files": sorted(f for f in os.listdir(RAW) if f.startswith("fwmark-")),
}
with open(os.path.join(RUN_DIR, "summary.json"), "w") as f:
    json.dump(summary, f, indent=2)

manifest = {
    "run_id": summary["run_id"], "lane": LANE, "suite": SUITE,
    "repo": envv("repo"), "cand_sha": envv("cand_sha"),
    "base_dir": envv("base_dir"), "base_sha": envv("base_sha"),
    "binaries": {b: hashlib.sha256(open(os.path.join(RAW, b), "rb").read()).hexdigest()
                 for b in ("labctl-cand", "labctl-base") if os.path.exists(os.path.join(RAW, b))},
    "tools": {k: envv(k) for k in ("go", "docker_client", "docker_server", "iperf3", "wg", "ip", "nft")},
    "container": {k: envv(k) for k in ("container_kernel", "clk_tck", "nproc_container", "image")},
    "cpu_scope": envv("cpu_scope.cpu_stat_exists"),
    "native_fwmark": summary["native_fwmark"],
    "cells": {c: sorted(legs.keys()) for c, legs in cells.items()},
    "dns_sources": dns_sources,
    "blocked": {k: v[-1] for k, v in env.items()
                if k.endswith("blocked") or k.endswith("undefined")},
    "diagnostic_cells": DIAG_CELLS,
    "diagnostic": DIAGNOSTIC_SUITE,
    "gate_mode": "diagnostic" if DIAGNOSTIC_SUITE else "product-gate",
    "pprof": pprof_info,
    "stats_counters": stats_counters,
    "gates": gates, "overall": overall,
}
with open(os.path.join(RUN_DIR, "manifest.json"), "w") as f:
    json.dump(manifest, f, indent=2)

lines = ["# perf-race report", "",
         "- run_id: %s  lane=%s suite=%s" % (summary["run_id"], LANE, SUITE),
         "- command: perf-race.sh --lane %s --suite %s --repo %s" % (LANE, SUITE, envv("repo")),
         "- cand=%s base=%s" % (envv("cand_sha"), envv("base_dir", "(== cand)")),
         "- kernel=%s clk_tck=%s nproc=%s" % (envv("container_kernel"), envv("clk_tck"), envv("nproc_container")),
         "- native fwmark required: %s (evidence: %d fwmark-*.txt files)" % (summary["native_fwmark"], len(summary["fwmark_evidence_files"])),
         "- pprof capture: %s (addr=%s; files=%d)" % ("enabled" if pprof_enabled else "disabled", pprof_addr or "n/a", len(pprof_files)),
         "", "## Gates", ""]
if DIAGNOSTIC_SUITE:
    lines += ["> **DIAGNOSTIC / attribution run — NOT a product gate.** "
              "No 95% / lane / L4 / L5 gate is evaluated for this suite.", ""]
else:
    lines += ["| gate | verdict | detail |", "|---|---|---|"]
    for g in gates:
        d = json.dumps(g["detail"], ensure_ascii=False)
        lines.append("| %s | %s | %s |" % (g["gate"], g["verdict"], d[:160]))
if DIAGNOSTIC_SUITE:
    lines += ["", "**overall: DIAGNOSTIC (attribution only; NOT a product gate)**", ""]
else:
    lines += ["", "**overall: %s**" % overall, ""]
if DIAG_CELLS:
    lines.append("- diagnostic cells (excluded from gates): %s" % ", ".join(DIAG_CELLS))
if attribution_rows:
    lines += ["", "## Attribution — env knob/arm matrix (DIAGNOSTIC, no gate)", "",
              "| cell | arm | drain | gro | gso | txq veth0 | txq woobeat | txq veth-srv | leg | retrans med | retrans/GiB med | med MiB/s | min | max | cpu_s/GiB | rel ctrl/kd16 % | veth0 txdrop | woobeat txdrop | vethsrv txdrop | vethsrv rxdrop | wg0 txdrop | ss retrans | ss drops |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for row in attribution_rows:
        k = row.get("knobs") or {}
        tq = row.get("txq") or {}
        rel = row.get("rel_to_ctrl_pct")
        if rel is None:
            rel = row.get("rel_to_kd16_gro0_gso0_pct")
        def dash(v):
            return "-" if v is None else v
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            row["cell"], dash(row.get("arm")), dash(k.get("tun_drain")), dash(k.get("udp_gro")),
            dash(k.get("udp_gso")), dash(tq.get("veth0")), dash(tq.get("woobeat")),
            dash(tq.get("veth-srv")), row["leg"], dash(row.get("retrans_median")),
            dash(row.get("retrans_per_gib_median")), dash(row.get("mib_s_median")),
            dash(row.get("mib_s_min")), dash(row.get("mib_s_max")),
            dash(row.get("cpu_s_per_GiB_total_median")), dash(rel),
            dash(row.get("veth0_tx_dropped")), dash(row.get("woobeat_tx_dropped")),
            dash(row.get("vethsrv_tx_dropped")), dash(row.get("vethsrv_rx_dropped")),
            dash(row.get("wg0_tx_dropped")), dash(row.get("ss_retrans_total")),
            dash(row.get("ss_drops"))))
lines += ["", "## Same-round cells (median MiB/s; per-round in summary.json)", "",
          "| cell | leg | rounds | med | min | max | cpu_s/GiB |", "|---|---|---|---|---|---|---|"]
for cell, legs in sorted(cells.items()):
    for leg, s_ in sorted(legs.items()):
        c = s_.get("cpu_s_per_GiB_total_median")
        lines.append("| %s | %s | %d | %s | %s | %s | %s |" %
                     (cell, leg, len(s_["rounds"]), s_["mib_s_median_of_rounds"],
                      s_["mib_s_min"], s_["mib_s_max"], c))
if dns_runs:
    lines += ["", "## DNS cells", "", "| cell | leg | round | qps | p50 | p95 | p99 |", "|---|---|---|---|---|---|---|"]
    for cell, legs in sorted(dns_runs.items()):
        for leg, rr in sorted(legs.items()):
            for rnd, d in sorted(rr.items()):
                lines.append("| %s | %s | %s | %s | %s | %s | %s |" %
                             (cell, leg, rnd, d.get("qps"), d.get("p50_ms"), d.get("p95_ms"), d.get("p99_ms")))
lines += ["", "## CPU accounting", "",
          "- primary: container cgroup v2 cpu.stat usage_usec/user_usec/system_usec deltas",
          "  -> cpu_s_per_GiB_{total,user,system}, cpu_pct_one_core, cpu_pct_all_cpus",
          "- cpu_scope.cpu_stat_exists=%s; missing => CPU_SCOPE=blocked" % envv("cpu_scope.cpu_stat_exists"),
          "- process cpu: /proc/<pid>/stat utime+stime summed over all matching pids (userspace legs; kernel legs = n/a)",
          "- /proc/stat recorded per-field (user nice system idle iowait irq softirq steal), diagnostic only; old 'CPU s/MiB sys' convention is dead",
          "", "## pprof / stats diagnostics", "",
          "- pprof enabled=%s addr=%s (attribution only; pprof runs are never gate evidence)" % (pprof_enabled, pprof_addr or "n/a"),
          "- captured files: %d under pprof/<leg>/ (full list in summary.json / manifest.json)" % len(pprof_files)]
if pprof_files:
    legs_pprof = sorted({parts[1] for parts in (rel.split("/") for rel in pprof_files) if len(parts) > 2})
    for leg in legs_pprof:
        n = sum(1 for rel in pprof_files if rel.startswith("pprof/%s/" % leg))
        lines.append("- pprof/%s/: %d files" % (leg, n))
if stats_counters:
    lines += ["", "### stats counters extracted (drain/overflow/rxqueue/gro/gso)", ""]
    for leg, vals in sorted(stats_counters.items()):
        lines.append("- %s: %s" % (leg, json.dumps(vals, ensure_ascii=False, sort_keys=True)[:500]))
lines += ["", "## Blocked / reference-only", ""]
for k, v in env.items():
    if k.endswith("blocked") or k.endswith("undefined"):
        lines.append("- %s=%s" % (k, v[-1]))
lines.append("- REF-473: %s MiB/s - REFERENCE_ONLY, never a gate" % REF_473["value_mib_s"])
lines.append("")
with open(os.path.join(RUN_DIR, "REPORT.md"), "w") as f:
    f.write("\n".join(lines))

print("summarize: overall=%s gates=%d cells=%d pprof_files=%d" % (overall, len(gates), len(cells), len(pprof_files)))
if DIAGNOSTIC_SUITE:
    sys.exit(0)
sys.exit(0 if overall == "PASS" else 1)
