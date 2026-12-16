//go:build darwin

package wg

import (
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/dns"
	"woobeat/internal/rules"
)

type darwinPolicy struct {
	iface   string
	engine  *rules.Engine
	dnsSrv  *dns.Server
	runner  *Runner
	audit   io.Writer
	mu      sync.Mutex
	dynHost map[netip.Prefix]struct{}
}

func startDarwinPolicy(iface string, conf *config.Config, runner *Runner, audit io.Writer) (*darwinPolicy, error) {
	eng, err := rules.Compile(conf)
	if err != nil {
		return nil, err
	}
	plan := eng.Plan()
	if err := validateDarwinPolicy(plan); err != nil {
		return nil, err
	}
	dp := &darwinPolicy{
		iface:   iface,
		engine:  eng,
		runner:  runner,
		audit:   audit,
		dynHost: make(map[netip.Prefix]struct{}),
	}
	if conf.DNS != nil {
		srv, err := dns.NewServer(dns.Options{
			Config:       conf.DNS,
			Engine:       eng,
			Observer:     dns.IPObserverFunc(dp.onDNSResolve),
			LocalSuffix:  conf.DNS.LocalSuffix,
			LocalRecords: conf.DNS.LocalRecords,
		})
		if err != nil {
			return nil, fmt.Errorf("start split dns: %w", err)
		}
		dp.dnsSrv = srv
		if audit != nil {
			fmt.Fprintf(audit, "dns: listening on %s (darwin dynamic /32 routes)\n", srv.ListenAddr())
		}
	}
	return dp, nil
}

func (dp *darwinPolicy) onDNSResolve(_ string, dec rules.Decision, ips []netip.Addr, _ time.Duration) {
	if dec != rules.Route {
		return
	}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	for _, ip := range ips {
		if !ip.Is4() {
			continue
		}
		p := netip.PrefixFrom(ip, 32)
		if _, exists := dp.dynHost[p]; exists {
			continue
		}
		if err := dp.runner.AddRoute(dp.iface, p); err == nil || isRouteExists(err) {
			dp.dynHost[p] = struct{}{}
		}
	}
}

func (dp *darwinPolicy) Close() error {
	var firstErr error
	if dp.dnsSrv != nil {
		if err := dp.dnsSrv.Close(); err != nil {
			firstErr = err
		}
		dp.dnsSrv = nil
	}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	for p := range dp.dynHost {
		if err := dp.runner.DeleteRoute(dp.iface, p); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	dp.dynHost = nil
	return firstErr
}
