package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPProfListenAddr(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "empty disabled", raw: "", want: ""},
		{name: "ipv4 loopback", raw: "127.0.0.1:6060", want: "127.0.0.1:6060"},
		{name: "ipv4 loopback range", raw: "127.0.0.2:6060", want: "127.0.0.2:6060"},
		{name: "ipv6 loopback", raw: "[::1]:6060", want: "[::1]:6060"},
		{name: "wildcard v4", raw: "0.0.0.0:6060", wantErr: true},
		{name: "wildcard v6", raw: "[::]:6060", wantErr: true},
		{name: "empty host", raw: ":6060", wantErr: true},
		{name: "lan address", raw: "192.168.1.10:6060", wantErr: true},
		{name: "hostname", raw: "localhost:6060", wantErr: true},
		{name: "missing port", raw: "127.0.0.1", wantErr: true},
		{name: "space", raw: " 127.0.0.1:6060", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := pprofListenAddr(c.raw)
			if c.wantErr {
				if err == nil {
					t.Fatalf("pprofListenAddr(%q) = %q, want error", c.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("pprofListenAddr(%q): %v", c.raw, err)
			}
			if got != c.want {
				t.Fatalf("pprofListenAddr(%q) = %q, want %q", c.raw, got, c.want)
			}
		})
	}
}

func TestPProfEnvDisabledByDefault(t *testing.T) {
	t.Setenv(envPProfAddr, "")
	srv, err := startPProfFromEnv()
	if err != nil {
		t.Fatalf("startPProfFromEnv with empty env: %v", err)
	}
	if srv != nil {
		t.Fatalf("startPProfFromEnv with empty env started a server")
	}
}

func TestPProfEnvRejectsNonLoopback(t *testing.T) {
	for _, raw := range []string{"0.0.0.0:6060", "[::]:6060", "192.168.1.10:6060", "localhost:6060"} {
		t.Setenv(envPProfAddr, raw)
		srv, err := startPProfFromEnv()
		if err == nil {
			if srv != nil {
				_ = srv.Close()
			}
			t.Fatalf("startPProfFromEnv(%q) succeeded, want error", raw)
		}
	}
}

func TestRunRejectsNonLoopbackPProfAddr(t *testing.T) {
	t.Setenv(envPProfAddr, "0.0.0.0:6060")
	if code := run([]string{"-h"}); code != 2 {
		t.Fatalf("run(-h) with non-loopback %s = %d, want 2", envPProfAddr, code)
	}
}

func TestPProfEndpoints(t *testing.T) {
	srv, addr, err := startPProf("127.0.0.1:0")
	if err != nil {
		t.Fatalf("startPProf: %v", err)
	}
	defer srv.Close()
	base := "http://" + addr.String()

	resp, err := http.Get(base + "/debug/woobeat/stats")
	if err != nil {
		t.Fatalf("GET stats: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read stats: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET stats status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("GET stats Content-Type = %q, want application/json", ct)
	}
	var got struct {
		Stats   map[string]uint64 `json:"stats"`
		Runtime map[string]uint64 `json:"runtime"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("stats JSON: %v (%s)", err, body)
	}
	for _, key := range []string{
		"tun_read_calls", "tun_read_slots", "tun_read_batches_full",
		"bind_rx_batches", "bind_rx_packets", "bind_rx_gro_splits",
		"bind_tx_calls", "bind_tx_packets", "bind_tx_gso",
	} {
		if _, ok := got.Stats[key]; !ok {
			t.Fatalf("stats missing %q: %s", key, body)
		}
	}
	for _, key := range []string{"goroutines", "num_cpu"} {
		if _, ok := got.Runtime[key]; !ok {
			t.Fatalf("runtime missing %q: %s", key, body)
		}
	}

	postResp, err := http.Post(base+"/debug/woobeat/stats", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST stats: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST stats status = %d, want 405", postResp.StatusCode)
	}

	pprofResp, err := http.Get(base + "/debug/pprof/")
	if err != nil {
		t.Fatalf("GET /debug/pprof/: %v", err)
	}
	pprofResp.Body.Close()
	if pprofResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /debug/pprof/ status = %d, want 200", pprofResp.StatusCode)
	}
}
