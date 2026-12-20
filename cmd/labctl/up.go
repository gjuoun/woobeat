package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/coord"
	"woobeat/internal/wg"
)

func cmdUp(args []string) int {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	confPath := fs.String("c", "", "path to the YAML client config (<file.yaml> or <file.yml>)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *confPath == "" {
		fmt.Fprintln(os.Stderr, "labctl: up needs -c <file.yaml>")
		return 2
	}
	conf, err := config.LoadFile(*confPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: %v\n", err)
		return 1
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "labctl: up needs root: creating a utun interface, assigning its address and installing routes are privileged operations.")
		fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s up -c %s\n", os.Args[0], *confPath)
		return exitNeedsRoot
	}

	// Registered before bring-up so a Ctrl-C during setup still tears down.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	activeConf := conf
	var client *coord.Client
	var pollCtx context.Context
	var pollCancel context.CancelFunc
	advertiseEndpoints := false
	directEnabled := false
	ownPubStr := ""
	staticPeers := append([]config.Peer(nil), conf.Peers...)
	var tracker *directTracker
	var directMu sync.Mutex
	var directBasePeers []config.Peer
	if conf.Coordinator != nil {
		cc := conf.Coordinator
		advertiseEndpoints = cc.AdvertiseEndpoints
		ownPub, err := wg.DerivePublicKey(conf.PrivateKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: up: coordinator: derive public key: %v\n", err)
			return 1
		}
		ownPubStr = ownPub.String()
		c, err := coord.NewClient(coord.ClientOptions{
			BaseURL:            cc.URL,
			Name:               cc.Name,
			PublicKey:          ownPub.String(),
			BootstrapTokenFile: cc.BootstrapTokenFile,
			NodeTokenFile:      cc.NodeTokenFile,
			CacheFile:          cc.CacheFile,
			TLSFingerprint:     cc.TLSFingerprint,
			PollInterval:       10 * time.Second,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "labctl: up: coordinator: %v\n", err)
			return 1
		}

		var snap coord.Snapshot
		haveSnapshot := false
		regSnap, regErr := c.Register(context.Background())
		if regErr == nil {
			snap = regSnap
			haveSnapshot = true
		} else {
			cached, cacheErr := coord.LoadCachedSnapshot(cc.CacheFile)
			switch {
			case cacheErr == nil:
				fmt.Fprintf(os.Stderr, "labctl: warning: coordinator register failed (%v); using cached snapshot %s\n", regErr, cc.CacheFile)
				snap = cached
				haveSnapshot = true
			case len(conf.Addresses) > 0 && len(conf.Peers) > 0:
				fmt.Fprintf(os.Stderr, "labctl: warning: coordinator unavailable (%v); cached snapshot %s failed (%v); falling back to static config\n", regErr, cc.CacheFile, cacheErr)
			default:
				fmt.Fprintf(os.Stderr, "labctl: up: coordinator: %v (no cached snapshot at %s: %v; config has no static addresses/peers)\n", regErr, cc.CacheFile, cacheErr)
				return 1
			}
		}
		if haveSnapshot {
			confCopy := *conf
			if err := applySnapshotToConfig(&confCopy, snap, ownPub.String(), cc.Name); err != nil {
				fmt.Fprintf(os.Stderr, "labctl: up: coordinator: %v\n", err)
				return 1
			}
			activeConf = &confCopy
			client = c
			if cc.DirectPeers {
				directEnabled = true
				tracker = newDirectTracker()
				// Base peers reuse the applySnapshotToConfig result (server
				// peer) plus the static config peers; active direct peers
				// are merged on top and installed at bring-up so their host
				// routes exist from the start.
				directBasePeers = mergePeerLists(activeConf.Peers, staticPeers)
				var desired []directPeerCandidate
				if snap.DirectPeers {
					desired = directCandidatesFromSnapshot(snap, ownPubStr, localInterfaceAddrs())
				}
				tracker.Observe(time.Now(), desired, nil)
				activeConf.Peers = mergePeerLists(directBasePeers, tracker.ActivePeers())
			}
		}
		pollCtx, pollCancel = context.WithCancel(context.Background())
		defer pollCancel()
	}

	tunnel, err := wg.BringUp(activeConf, os.Stdout)
	if err != nil {
		if errors.Is(err, wg.ErrNeedsRoot) {
			fmt.Fprintf(os.Stderr, "needs sudo: run  sudo %s up -c %s\n", os.Args[0], *confPath)
			return exitNeedsRoot
		}
		fmt.Fprintf(os.Stderr, "labctl: up: %v\n", err)
		return 1
	}

	if client != nil {
		c := client
		confForPoll := activeConf
		var endpointMu sync.Mutex
		endpointState := endpointRefreshState{advertise: advertiseEndpoints}
		reportEndpoints := func(ctx context.Context, periodic bool) {
			endpointMu.Lock()
			defer endpointMu.Unlock()
			if periodic && !endpointState.onPeriodicTick() {
				return
			}
			var current []string
			if advertiseEndpoints {
				current = endpointCandidateStrings(tunnel.EndpointCandidates())
			}
			report, desired := endpointState.decide(current)
			if !report {
				return
			}
			if err := c.ReportEndpoints(ctx, desired); err != nil {
				fmt.Fprintf(os.Stderr, "labctl: warning: coordinator report endpoints: %v\n", err)
				return
			}
			endpointState.commit(desired)
		}
		reportEndpoints(context.Background(), false)
		if advertiseEndpoints {
			// Local interface changes never bump the snapshot version, so
			// resample on a fixed ticker independent of Poll's onChange and
			// the 1s direct-peer status ticker (which only runs when
			// direct-peers is enabled).
			go func() {
				ticker := time.NewTicker(endpointResampleInterval)
				defer ticker.Stop()
				for {
					select {
					case <-pollCtx.Done():
						return
					case <-ticker.C:
						reportEndpoints(pollCtx, true)
					}
				}
			}()
		}
		go func() {
			err := c.Poll(pollCtx, func(s coord.Snapshot) {
				defer reportEndpoints(pollCtx, false)
				peer, err := serverPeerFromSnapshotWithRoutes(s, tunnelDestinationCIDRs(confForPoll))
				if err != nil {
					fmt.Fprintf(os.Stderr, "labctl: coordinator apply: %v\n", err)
					return
				}
				updateErr := func() error {
					if !directEnabled {
						return tunnel.UpdatePeers([]config.Peer{peer})
					}
					directMu.Lock()
					defer directMu.Unlock()
					directBasePeers = mergePeerLists([]config.Peer{peer}, staticPeers)
					var desired []directPeerCandidate
					if s.DirectPeers {
						desired = directCandidatesFromSnapshot(s, ownPubStr, localInterfaceAddrs())
					}
					tracker.Observe(time.Now(), desired, nil)
					return tunnel.UpdatePeers(mergePeerLists(directBasePeers, tracker.ActivePeers()))
				}()
				if updateErr != nil {
					fmt.Fprintf(os.Stderr, "labctl: coordinator apply: %v\n", updateErr)
					return
				}
				if confForPoll.DNS != nil {
					if err := tunnel.UpdateLocalRecords(localRecordsFromSnapshot(s), s.Server.DNSSuffix); err != nil {
						fmt.Fprintf(os.Stderr, "labctl: coordinator apply: %v\n", err)
					}
				}
			})
			if err != nil && !errors.Is(err, context.Canceled) {
				fmt.Fprintf(os.Stderr, "labctl: coordinator poll: %v\n", err)
			}
		}()
		if directEnabled {
			go func() {
				ticker := time.NewTicker(time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-pollCtx.Done():
						return
					case now := <-ticker.C:
						st, err := tunnel.Status()
						if err != nil {
							fmt.Fprintf(os.Stderr, "labctl: warning: direct peers status: %v\n", err)
							continue
						}
						handshakes := make(map[string]time.Time, len(st.Peers))
						for _, ps := range st.Peers {
							handshakes[ps.PublicKey] = ps.LastHandshake
						}
						directMu.Lock()
						add, remove, changed := tracker.Observe(now, tracker.lastDesired(), handshakes)
						var updateErr error
						if len(add) > 0 || len(remove) > 0 || changed {
							updateErr = tunnel.UpdatePeers(mergePeerLists(directBasePeers, tracker.ActivePeers()))
						}
						directMu.Unlock()
						if updateErr != nil {
							fmt.Fprintf(os.Stderr, "labctl: warning: direct peers apply: %v\n", updateErr)
						}
					}
				}
			}()
		}
	}

	// Contract line: scripts parse this to learn the interface name.
	fmt.Printf("labctl: interface %s up (addr %s, %d routes)\n",
		tunnel.Interface(), activeConf.Addresses[0], tunnel.RouteCount())
	fmt.Printf("labctl: carrier %s (rules=%d, dns=%v)\n",
		tunnel.Carrier(), len(activeConf.Rules), activeConf.DNS != nil)

	state := tunnel.State(*confPath)
	if err := wg.SaveState(state); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v (labctl down will not find this tunnel)\n", err)
	}
	fmt.Printf("labctl: state %s (pid %d)\n", wg.StatePath, state.PID)

	<-signals
	if pollCancel != nil {
		pollCancel()
	}
	fmt.Println("labctl: teardown requested")
	if err := tunnel.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: teardown: %v\n", err)
		return 1
	}
	if err := wg.RemoveState(); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: warning: %v\n", err)
	}
	fmt.Printf("labctl: interface %s down\n", state.Interface)
	return 0
}
