package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/coord"
	"woobeat/internal/wg"
)

func cmdSrv(args []string) int {
	fs := flag.NewFlagSet("srv", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	confPath := fs.String("c", "", "path to the YAML server config (<file.yaml> or <file.yml>)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *confPath == "" {
		fmt.Fprintln(os.Stderr, "labctl: srv needs -c <file.yaml>")
		return 2
	}
	conf, err := config.LoadFile(*confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: srv: %v\n", err)
		return 1
	}
	if !conf.IsServer() {
		fmt.Fprintln(os.Stderr, "labctl: srv: config is not a server config (want top-level mode: server)")
		return 1
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "labctl: srv needs root: creating a WireGuard interface, enabling forwarding and installing firewall rules are privileged operations.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s srv -c %s\n", os.Args[0], *confPath)
		return exitNeedsRoot
	}

	// Registered before bring-up so a Ctrl-C during setup still tears down.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	effectiveConf := conf
	var registry *coord.Registry
	var coordCfg *config.CoordConfig
	if conf.Server != nil && conf.Server.Coord != nil {
		coordCfg = conf.Server.Coord
		addrs := conf.Addresses.Prefixes()
		if len(addrs) == 0 {
			fmt.Fprintln(os.Stderr, "labctl: srv: coordinator: config has no interface address")
			return 1
		}
		poolStr := conf.Server.Pool
		if poolStr == "" {
			poolStr = addrs[0].Masked().String()
		}
		pool, err := netip.ParsePrefix(poolStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator pool %q: %v\n", poolStr, err)
			return 1
		}
		publicKey, err := wg.DerivePublicKey(conf.PrivateKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: derive public key: %v\n", err)
			return 1
		}
		reg, err := coord.NewRegistry(coord.RegistryConfig{
			Pool:            pool,
			ServerAddr:      addrs[0].Addr(),
			ServerPublicKey: publicKey.String(),
			ServerEndpoint:  conf.Server.PublicEndpoint,
			DNSSuffix:       conf.Server.DNSSuffix,
			ExposeEndpoints: coordCfg.ExposeEndpoints,
			DirectPeers:     coordCfg.DirectPeers,
			StatePath:       coordCfg.StateFile,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: %v\n", err)
			return 1
		}
		hashes, err := loadBootstrapTokenHashes(coordCfg.BootstrapTokensFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: %v\n", err)
			return 1
		}
		if err := reg.AddBootstrapHashes(hashes); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: %v\n", err)
			return 1
		}

		var effective []config.Peer
		if snap := reg.Snapshot(); len(snap.Peers) > 0 {
			effective = peersFromSnapshot(snap)
		} else {
			for _, p := range conf.Peers {
				prefixes := p.AllowedIPs.Prefixes()
				if len(prefixes) == 0 {
					fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: peer %q has no allowed-ips\n", p.Name)
					return 1
				}
				if err := reg.ImportNode(p.Name, p.PublicKey.String(), prefixes[0].Addr()); err != nil {
					fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: import peer %q: %v\n", p.Name, err)
					return 1
				}
			}
			effective = conf.Peers
		}
		confCopy := *conf
		confCopy.Peers = effective
		effectiveConf = &confCopy
		registry = reg
	}

	tunnel, err := wg.BringUpServer(effectiveConf, os.Stdout)
	if err != nil {
		if errors.Is(err, wg.ErrNeedsRoot) {
			fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s srv -c %s\n", os.Args[0], *confPath)
			return exitNeedsRoot
		}
		fmt.Fprintf(os.Stderr, "labctl: srv: %v\n", err)
		return 1
	}

	var coordServer *http.Server
	var coordListener net.Listener
	if registry != nil && coordCfg != nil {
		listenIP, err := coordListenIP(coordCfg.Listen)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: %v\n", err)
			_ = tunnel.Close()
			return 1
		}
		certFile, keyFile, fingerprint, err := coord.EnsureTLSFiles(coordCfg.StateFile, listenIP)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator TLS: %v\n", err)
			_ = tunnel.Close()
			return 1
		}
		fmt.Printf("labctl: coordinator https://%s (cert-sha256 %s)\n", coordCfg.Listen, fingerprint)
		ln, err := net.Listen("tcp", coordCfg.Listen)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: srv: coordinator listen %s: %v\n", coordCfg.Listen, err)
			_ = tunnel.Close()
			return 1
		}
		coordListener = ln
		var adminTokenHashes [][]byte
		if coordCfg.AdminTokenFile != "" {
			hashes, err := loadBootstrapTokenHashes(coordCfg.AdminTokenFile)
			if err != nil {
				fmt.Fprintf(os.Stderr, "labctl: srv: coordinator: admin token: %v (admin endpoints disabled)\n", err)
			} else {
				adminTokenHashes = hashes
			}
		}
		handler := coord.NewHandler(registry, coord.HandlerOptions{AdminTokenHashes: adminTokenHashes, OnChange: func(s coord.Snapshot) {
			if err := tunnel.UpdatePeers(peersFromSnapshot(s)); err != nil {
				fmt.Fprintf(os.Stderr, "labctl: coordinator apply: %v\n", err)
			}
		}})
		coordServer = coord.NewCoordServer(coordCfg.Listen, handler)
		go func() {
			// ErrServerClosed is the normal shutdown result; any other error
			// means the listener failed and is worth reporting.
			if err := coordServer.ServeTLS(ln, certFile, keyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(os.Stderr, "labctl: coordinator serve: %v\n", err)
			}
		}()
	}

	// Contract lines: scripts parse these to learn the interface and carrier.
	fmt.Printf("labctl: interface %s up (addr %s, %d peers)\n",
		tunnel.Interface(), effectiveConf.Addresses[0], tunnel.PeerCount())
	egress, dnsSuffix := "", ""
	if conf.Server != nil {
		egress, dnsSuffix = conf.Server.Egress, conf.Server.DNSSuffix
	}
	fmt.Printf("labctl: carrier kernel (egress %s, dns-suffix %s)\n", egress, dnsSuffix)

	state := tunnel.State(*confPath)
	if err := wg.SaveServerState(state); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v (labctl down will not find this tunnel)\n", err)
	}
	fmt.Printf("labctl: state %s (pid %d)\n", wg.ServerStatePath, state.PID)

	var observedTicker *time.Ticker
	var observedTick <-chan time.Time
	if registry != nil {
		observedTicker = time.NewTicker(serverObservedEndpointInterval)
		observedTick = observedTicker.C
	}
	waiting := true
	for waiting {
		select {
		case <-signals:
			waiting = false
		case <-observedTick:
			reportObservedEndpoints(tunnel, registry)
		}
	}
	if observedTicker != nil {
		observedTicker.Stop()
	}
	fmt.Println("labctl: teardown requested")
	if coordServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := coordServer.Shutdown(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "labctl: coordinator shutdown: %v\n", err)
		}
		cancel()
		if coordListener != nil {
			_ = coordListener.Close()
		}
	}
	if err := tunnel.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: teardown: %v\n", err)
		return 1
	}
	if err := wg.RemoveServerState(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v\n", err)
	}
	fmt.Printf("labctl: interface %s down\n", state.Interface)
	return 0
}

// serverObservedEndpointInterval is how often srv reads its own WireGuard
// peers' current endpoints and writes them back to the coordinator registry.
const serverObservedEndpointInterval = 30 * time.Second

// reportObservedEndpoints reads the server tunnel's live peer endpoints and
// stores each non-empty endpoint under the registry node owning that public
// key. All peers are submitted in one batch so one state persist covers the
// tick. Failures are logged and the next tick retries; observation problems
// never interrupt the coordinator.
func reportObservedEndpoints(tunnel *wg.ServerTunnel, registry *coord.Registry) {
	st, err := tunnel.Status()
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: server observed endpoints: %v\n", err)
		return
	}
	if len(st.Peers) == 0 {
		return
	}
	byKey := make(map[string]string)
	for _, n := range registry.Nodes() {
		byKey[n.PublicKey] = n.Name
	}
	updates := make(map[string][]string)
	for _, p := range st.Peers {
		if p.Endpoint == "" {
			continue
		}
		name, ok := byKey[p.PublicKey]
		if !ok {
			continue
		}
		updates[name] = []string{p.Endpoint}
	}
	if len(updates) == 0 {
		return
	}
	_, updateErrs, err := registry.SetObservedEndpointsBatch(updates)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: server observed endpoints: %v\n", err)
	}
	for name, uerr := range updateErrs {
		fmt.Fprintf(os.Stderr, "labctl: server observed endpoint for %s: %v\n", name, uerr)
	}
}

// coordListenIP parses the IP literal from server.coord.listen.
func coordListenIP(listen string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse listen %q: %w", listen, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse listen IP %q: %w", host, err)
	}
	return ip, nil
}
