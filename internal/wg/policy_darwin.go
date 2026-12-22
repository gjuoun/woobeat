//go:build darwin

package wg

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/dns"
	"woobeat/internal/rules"
	"woobeat/internal/wg/routes"
)

type darwinPolicy struct {
	iface      string
	engine     *rules.Engine
	dnsSrv     *dns.Server
	runner     *routes.Runner
	output     outputRunner
	audit      io.Writer
	mu         sync.Mutex
	dynHost    map[netip.Prefix]struct{}
	dnsService string
	dnsOrig    []string
	dnsManaged bool
}

func startDarwinPolicy(iface string, conf *config.Config, runner *routes.Runner, audit io.Writer) (*darwinPolicy, error) {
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
		output:  execOutput,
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
			fmt.Fprintf(audit, "dns: listening on %s (darwin dynamic /32 and /128 routes)\n", srv.ListenAddr())
		}
		if err := dp.applySystemDNS(srv.ListenAddr()); err != nil {
			_ = srv.Close()
			dp.dnsSrv = nil
			return nil, err
		}
	}
	return dp, nil
}

func (dp *darwinPolicy) onDNSResolve(_ string, _ int, dec rules.Decision, ips []netip.Addr, _ time.Duration) {
	if dec != rules.Route {
		return
	}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	for _, ip := range ips {
		ip = ip.Unmap().WithZone("")
		if !ip.IsValid() {
			continue
		}
		p := netip.PrefixFrom(ip, ip.BitLen())
		if _, exists := dp.dynHost[p]; exists {
			continue
		}
		if err := dp.runner.AddRoute(dp.iface, p); err == nil || routes.IsRouteExists(err) {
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
	if dp.dnsManaged {
		if err := restoreDarwinDNS(dp.dnsService, dp.dnsOrig, true, dp.runner); err != nil && firstErr == nil {
			firstErr = err
		}
		dp.dnsManaged = false
	}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	for p := range dp.dynHost {
		if err := dp.runner.DeleteRoute(dp.iface, p); err != nil && !isAlreadyGoneErr(err) && firstErr == nil {
			firstErr = err
		}
	}
	dp.dynHost = nil
	return firstErr
}

func darwinLocalDNSIP(listenAddr string) string {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "127.0.0.1"
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() || addr.IsUnspecified() {
		return "127.0.0.1"
	}
	return addr.Unmap().String()
}

func (dp *darwinPolicy) applySystemDNS(listenAddr string) error {
	out := dp.output
	if out == nil {
		out = execOutput
	}
	service, err := detectDarwinService(out, "")
	if err != nil {
		return err
	}
	raw, err := out("networksetup", "-getdnsservers", service)
	if err != nil {
		return fmt.Errorf("read darwin dns servers: %w", err)
	}
	orig := parseDarwinDNS(raw)
	if err := applyDarwinDNS(service, darwinLocalDNSIP(listenAddr), orig, dp.runner); err != nil {
		return err
	}
	dp.dnsService = service
	dp.dnsOrig = orig
	dp.dnsManaged = true
	return nil
}
