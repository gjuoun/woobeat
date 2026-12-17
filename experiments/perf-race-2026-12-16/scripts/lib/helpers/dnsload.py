#!/usr/bin/env python3
"""dnsload.py - self-contained DNS load generator + authoritative responder.

Modes:
  --serve --addr A --port P     authoritative responder (UDP+TCP). Answers any
                                A query with 10.250.0.1.
  --probe --server S --port P   single query, exit 0 on any response.
  load (default)                --server --port --proto udp|tcp --mode on|off
                                --duration S --qps N
JSON stdout: qps, sent, answered, errors, timeouts, p50_ms, p95_ms, p99_ms.
mode=on  -> all queries for the same name (cache-hit cell)
mode=off -> unique names per query (cache-miss cell); names alternate between
the generated 'bench-' rule domain (tunnel) and '.example.org' (direct).
"""
import json, socket, struct, sys, threading, time, argparse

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

def serve(addr, port):
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    us.bind((addr, port))
    ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ts.bind((addr, port)); ts.listen(64)
    def tcp_one(c):
        try:
            c.settimeout(5)
            hdr = c.recv(2)
            if len(hdr) < 2: return
            n = struct.unpack(">H", hdr)[0]
            data = b""
            while len(data) < n:
                chunk = c.recv(n - len(data))
                if not chunk: return
                data += chunk
            resp = build_response(data)
            c.sendall(struct.pack(">H", len(resp)) + resp)
        except Exception:
            pass
        finally:
            c.close()
    def udp_loop():
        while True:
            try:
                data, peer = us.recvfrom(4096)
                us.sendto(build_response(data), peer)
            except Exception:
                pass
    def tcp_loop():
        while True:
            try:
                conn, _ = ts.accept()
                threading.Thread(target=tcp_one, args=(conn,), daemon=True).start()
            except Exception:
                pass
    threading.Thread(target=udp_loop, daemon=True).start()
    tcp_loop()

def probe(server, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    s.sendto(build_query(1, "probe.bench"), (server, port))
    try:
        s.recvfrom(4096); return True
    except Exception:
        return False

def load(server, port, proto, mode, duration, qps):
    interval = 1.0 / qps
    deadline = time.monotonic() + duration
    lat, errors, timeouts, sent = [], 0, 0, 0
    next_send = time.monotonic()
    qid = [0]
    def name_for(i):
        if mode == "on":
            return "hit.bench-000.example.com"
        if i % 2 == 0:
            return "u%d.bench-%03d.example.com" % (i, i % 200 + 1)
        return "u%d.other-%03d.example.org" % (i, i % 200 + 1)
    def one_query(name):
        nonlocal errors, timeouts
        try:
            if proto == "udp":
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
                t0 = time.monotonic()
                qid[0] += 1
                s.sendto(build_query(qid[0] & 0xFFFF, name), (server, port))
                s.recvfrom(4096); s.close()
                dt = time.monotonic() - t0
            else:
                s = socket.create_connection((server, port), timeout=2)
                t0 = time.monotonic()
                qid[0] += 1
                q = build_query(qid[0] & 0xFFFF, name)
                s.sendall(struct.pack(">H", len(q)) + q)
                hdr = s.recv(2)
                n = struct.unpack(">H", hdr)[0]
                got = b""
                while len(got) < n:
                    got += s.recv(n - len(got))
                s.close()
                dt = time.monotonic() - t0
            lat.append(dt * 1000)
        except socket.timeout:
            timeouts += 1
        except Exception:
            errors += 1
    i = 0
    while time.monotonic() < deadline:
        next_send += interval
        one_query(name_for(i)); sent += 1; i += 1
        sleep = next_send - time.monotonic()
        if sleep > 0: time.sleep(sleep)
    lat.sort()
    def q(p): return round(lat[int(p * (len(lat) - 1))], 3) if lat else None
    out = {"sent": sent, "answered": len(lat), "errors": errors, "timeouts": timeouts,
           "qps": round(len(lat) / duration, 1), "p50_ms": q(0.5), "p95_ms": q(0.95),
           "p99_ms": q(0.99), "mode": mode, "proto": proto}
    print(json.dumps(out))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serve", action="store_true")
    ap.add_argument("--probe", action="store_true")
    ap.add_argument("--addr", default="0.0.0.0")
    ap.add_argument("--server", default="127.0.0.53")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--proto", default="udp")
    ap.add_argument("--mode", default="on")
    ap.add_argument("--duration", type=float, default=10)
    ap.add_argument("--qps", type=float, default=1500)
    ap.add_argument("--rules-domain", default="bench-")
    a = ap.parse_args()
    if a.serve: serve(a.addr, a.port)
    elif a.probe: sys.exit(0 if probe(a.server, a.port) else 1)
    else: load(a.server, a.port, a.proto, a.mode, a.duration, a.qps)

if __name__ == "__main__":
    main()
