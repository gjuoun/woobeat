package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"os"
	"time"

	"woobeat/internal/wg"
)

const envPProfAddr = "WOOBEAT_PPROF_ADDR"

// pprofListenAddr validates WOOBEAT_PPROF_ADDR. Empty disables the endpoint.
// A non-empty value must be a literal loopback IP with a port (for example
// 127.0.0.1:6060 or [::1]:6060) so the debug surface can never bind a NIC.
func pprofListenAddr(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	addrPort, err := netip.ParseAddrPort(raw)
	if err != nil {
		return "", fmt.Errorf("must be a loopback IP:port such as 127.0.0.1:6060 or [::1]:6060: %w", err)
	}
	if !addrPort.Addr().IsLoopback() {
		return "", fmt.Errorf("refusing non-loopback address %q: must bind a loopback address such as 127.0.0.1 or [::1]", raw)
	}
	return addrPort.String(), nil
}

// startPProfFromEnv starts the pprof/stats server when WOOBEAT_PPROF_ADDR is
// set and valid. Empty means disabled and returns (nil, nil). The server lives
// until the process exits.
func startPProfFromEnv() (*http.Server, error) {
	addr, err := pprofListenAddr(os.Getenv(envPProfAddr))
	if err != nil || addr == "" {
		return nil, err
	}
	srv, bound, err := startPProf(addr)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "labctl: pprof listening on %s (%s)\n", bound, envPProfAddr)
	return srv, nil
}

func startPProf(addr string) (*http.Server, net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{Handler: pprofMux(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "labctl: pprof serve: %v\n", err)
		}
	}()
	return srv, ln.Addr(), nil
}

func pprofMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("/debug/woobeat/stats", handleStats)
	return mux
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(wg.StatsSnapshot())
}
