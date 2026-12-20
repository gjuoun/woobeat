#!/usr/bin/env python3
"""dnsload.py - self-contained DNS load generator + authoritative responder.

Modes:
  --serve --addr A --port P     authoritative responder (UDP+TCP). Answers any
                                A query with 10.250.0.1.
  --probe --server S --port P   single query, exit 0 on any response.
  load (default)                --server --port --proto udp|tcp --mode on|off
                                --duration S --qps N
JSON stdout: qps, sent, answered, errors, timeouts, p50_ms, p95_ms, p99_ms,
workers, saturate, offered_qps, tcp_keepalive.
mode=on  -> all queries for the same name (cache-hit cell)
mode=off -> unique names per query (cache-miss cell); names alternate between
the generated 'bench-' rule domain (tunnel) and '.example.org' (direct).
"""
import json, os, signal, socket, struct, sys, threading, time, argparse

def build_query(qid, name, qtype=1):
    flags = 0x0100  # RD
    q = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0)
    for part in name.rstrip(".").split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", qtype, 1)

def build_response(query):
    qid, flags, qd = struct.unpack(">HHH", query[:6])
    i = 12
    while query[i] != 0:
        i += query[i] + 1
    i += 5  # null + qtype + qclass
    question = query[12:i]
    rflags = 0x8180  # QR|AA|RD|RA, noerror
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("10.250.0.1")
    return struct.pack(">HHHHHH", qid, rflags, 1, 1, 0, 0) + question + answer

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf

def serve(addr, port, stats_file=None, tcp_single=False):
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    us.bind((addr, port))
    ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ts.bind((addr, port)); ts.listen(64)
    lock = threading.Lock()
    stats = {"tcp_connections": 0, "by_src": {}}
    last_write = [0.0]
    def bump(src, proto):
        with lock:
            rec = stats["by_src"].setdefault(src, {"udp": 0, "tcp": 0, "queries": 0})
            rec[proto] += 1
            rec["queries"] += 1
    def bump_conn():
        with lock:
            stats["tcp_connections"] += 1
    def reset_stats():
        with lock:
            stats["tcp_connections"] = 0
            stats["by_src"].clear()
    def write_stats(force=False):
        if not stats_file: return
        now = time.monotonic()
        if not force and now - last_write[0] < 0.2: return
        last_write[0] = now
        with lock:
            data = {"tcp_connections": stats["tcp_connections"],
                    "by_src": {k: dict(v) for k, v in stats["by_src"].items()}}
        tmp = stats_file + ".tmp"
        try:
            with open(tmp, "w") as f:
                json.dump(data, f, sort_keys=True)
            os.replace(tmp, stats_file)
        except Exception:
            pass
    def stats_loop():
        while True:
            if stats_file:
                try:
                    missing = (not os.path.exists(stats_file)) or os.path.getsize(stats_file) == 0
                except OSError:
                    missing = True
                if missing:
                    reset_stats()
                    write_stats(force=True)
                else:
                    write_stats()
            time.sleep(0.1)
    def tcp_one(c, src):
        try:
            c.settimeout(5)
            while True:
                hdr = recv_exact(c, 2)
                if len(hdr) < 2: return
                n = struct.unpack(">H", hdr)[0]
                data = recv_exact(c, n)
                if len(data) < n: return
                bump(src, "tcp")
                resp = build_response(data)
                c.sendall(struct.pack(">H", len(resp)) + resp)
                if tcp_single: return
        except Exception:
            pass
        finally:
            c.close()
    def udp_loop():
        while True:
            try:
                data, peer = us.recvfrom(4096)
                bump(peer[0], "udp")
                us.sendto(build_response(data), peer)
            except Exception:
                pass
    def tcp_loop():
        while True:
            try:
                conn, peer = ts.accept()
                bump_conn()
                threading.Thread(target=tcp_one, args=(conn, peer[0]), daemon=True).start()
            except Exception:
                pass
    def stop(signum, frame):
        write_stats(force=True)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if stats_file:
        if not os.path.exists(stats_file):
            reset_stats()
            write_stats(force=True)
        threading.Thread(target=stats_loop, daemon=True).start()
    threading.Thread(target=udp_loop, daemon=True).start()
    tcp_loop()

def probe(server, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    s.sendto(build_query(1, "probe.bench"), (server, port))
    try:
        s.recvfrom(4096); return True
    except Exception:
        return False

def load(server, port, proto, mode, duration, qps, saturate=False, workers=1, tcp_keepalive=False):
    saturate = bool(saturate or qps <= 0)
    workers = max(1, int(workers))
    offered_qps = None if saturate else qps
    deadline = time.monotonic() + duration
    def name_for(i):
        if mode == "on":
            return "hit.bench-000.example.com"
        if i % 2 == 0:
            return "u%d.bench-%03d.example.com" % (i, i % 200 + 1)
        return "u%d.other-%03d.example.org" % (i, i % 200 + 1)
    def recv_tcp_reply(s):
        hdr = recv_exact(s, 2)
        if len(hdr) < 2:
            raise ConnectionError("closed before length")
        n = struct.unpack(">H", hdr)[0]
        got = recv_exact(s, n)
        if len(got) < n:
            raise ConnectionError("closed mid-reply")
    def worker(wid):
        lat = []
        errors = [0]; timeouts = [0]; sent = [0]; qid = [wid * 4096]
        idx = [wid * 1000000]
        interval = None if saturate else (float(workers) / qps)
        next_send = time.monotonic()
        conn = [None]
        def exchange_tcp(name):
            if not tcp_keepalive:
                s = socket.create_connection((server, port), timeout=2)
                try:
                    t0 = time.monotonic()
                    qid[0] += 1
                    q = build_query(qid[0] & 0xFFFF, name)
                    s.sendall(struct.pack(">H", len(q)) + q)
                    recv_tcp_reply(s)
                    return time.monotonic() - t0
                finally:
                    s.close()
            for attempt in (0, 1):
                try:
                    if conn[0] is None:
                        conn[0] = socket.create_connection((server, port), timeout=2)
                        conn[0].settimeout(2)
                    t0 = time.monotonic()
                    qid[0] += 1
                    q = build_query(qid[0] & 0xFFFF, name)
                    conn[0].sendall(struct.pack(">H", len(q)) + q)
                    recv_tcp_reply(conn[0])
                    return time.monotonic() - t0
                except (ConnectionError, OSError, struct.error):
                    if conn[0] is not None:
                        try: conn[0].close()
                        except Exception: pass
                        conn[0] = None
                    if attempt == 1:
                        raise
        while time.monotonic() < deadline:
            if not saturate:
                next_send += interval
            name = name_for(idx[0])
            try:
                if proto == "udp":
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
                    t0 = time.monotonic()
                    qid[0] += 1
                    s.sendto(build_query(qid[0] & 0xFFFF, name), (server, port))
                    s.recvfrom(4096); s.close()
                    dt = time.monotonic() - t0
                else:
                    dt = exchange_tcp(name)
                lat.append(dt * 1000)
            except socket.timeout:
                timeouts[0] += 1
            except Exception:
                errors[0] += 1
            sent[0] += 1
            idx[0] += 1
            if not saturate:
                sleep = next_send - time.monotonic()
                if sleep > 0: time.sleep(sleep)
        if conn[0] is not None:
            try: conn[0].close()
            except Exception: pass
        return lat, errors[0], timeouts[0], sent[0]
    if workers == 1:
        results = [worker(0)]
    else:
        results = []
        threads = []
        for wid in range(workers):
            t = threading.Thread(target=lambda w=wid: results.append(worker(w)))
            threads.append(t); t.start()
        for t in threads:
            t.join()
    lat, errors, timeouts, sent = [], 0, 0, 0
    for r in results:
        lat.extend(r[0]); errors += r[1]; timeouts += r[2]; sent += r[3]
    lat.sort()
    def q(p): return round(lat[int(p * (len(lat) - 1))], 3) if lat else None
    out = {"sent": sent, "answered": len(lat), "errors": errors, "timeouts": timeouts,
           "qps": round(len(lat) / duration, 1), "p50_ms": q(0.5), "p95_ms": q(0.95),
           "p99_ms": q(0.99), "mode": mode, "proto": proto, "workers": workers,
           "saturate": saturate, "offered_qps": offered_qps,
           "tcp_keepalive": bool(tcp_keepalive)}
    print(json.dumps(out))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serve", action="store_true")
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--addr", default="0.0.0.0")
    ap.add_argument("--server", default="127.0.0.53")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--proto", default=None)
    ap.add_argument("--mode", default="on")
    ap.add_argument("--duration", type=float, default=10)
    ap.add_argument("--qps", type=float, default=1500)
    ap.add_argument("--rules-domain", default="bench-")
    ap.add_argument("--saturate", action="store_true")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--tcp-keepalive", action="store_true")
    ap.add_argument("--stats-file", default=None)
    ap.add_argument("--tcp-single", action="store_true")
    a = ap.parse_args()
    proto = a.proto or ("tcp" if a.tcp_keepalive else "udp")
    if a.serve: serve(a.addr, a.port, a.stats_file, tcp_single=a.tcp_single)
    elif a.probe: sys.exit(0 if probe(a.server, a.port) else 1)
    else: load(a.server, a.port, proto, a.mode, a.duration, a.qps,
               saturate=a.saturate, workers=a.workers, tcp_keepalive=a.tcp_keepalive)

if __name__ == "__main__":
    main()
