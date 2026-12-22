//go:build darwin

package wg

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
	"woobeat/internal/rules"
	"woobeat/internal/wg/routes"
)

var ErrNeedsRoot = os.ErrPermission

const darwinCoalesceBatchSize = 2

const darwinCoalesceAdaptiveWindow = 25 * time.Microsecond

type Tunnel struct {
	iface   string
	conf    *config.Config
	carrier Carrier
	runner  *routes.Runner
	routes  []netip.Prefix
	policy  *darwinPolicy
}

func BringUp(conf *config.Config, audit io.Writer) (*Tunnel, error) {
	if err := validateDarwinCarrier(conf); err != nil {
		return nil, err
	}
	if eng, err := rules.Compile(conf); err != nil {
		return nil, fmt.Errorf("compile rules: %w", err)
	} else if err := validateDarwinPolicy(eng.Plan()); err != nil {
		return nil, err
	}
	if os.Geteuid() != 0 {
		return nil, ErrNeedsRoot
	}
	if len(conf.Addresses) == 0 {
		return nil, fmt.Errorf("config has no [Interface] Address")
	}

	tdev, err := tun.CreateTUN("utun", conf.MTU.Int())
	if err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	tdev = wrapCoalescingTUNAdaptive(tdev, darwinCoalesceBatchSize, darwinCoalesceAdaptiveWindow)
	name, err := tdev.Name()
	if err != nil {
		tdev.Close()
		return nil, fmt.Errorf("utun name: %w", err)
	}
	t := &Tunnel{iface: name, conf: conf, runner: routes.NewRunner(audit)}

	if err := configureDarwinAddresses(t.runner, name, conf.Addresses); err != nil {
		tdev.Close()
		return nil, err
	}
	subnetRoutes, err := installDarwinLocalSubnetRoutes(t.runner, name, conf.Addresses, t.routes, audit)
	t.routes = append(t.routes, subnetRoutes...)
	if err != nil {
		_ = t.Close()
		tdev.Close()
		return nil, err
	}

	dev, err := New(conf, tdev)
	if err != nil {
		tdev.Close()
		return nil, err
	}
	t.carrier = newUserspaceCarrier(name, tdev, dev)

	locals := conf.Addresses.Prefixes()
	seenRoutes := make(map[netip.Prefix]struct{}, len(t.routes))
	for _, r := range t.routes {
		seenRoutes[r] = struct{}{}
	}
	for _, prefix := range AllowedIPs(conf) {
		p := prefix.Masked()
		if _, dup := seenRoutes[p]; dup {
			continue
		}
		if prefixWithinAny(p, locals) {
			continue
		}
		if err := t.runner.AddRoute(name, p); err != nil {
			if !routes.IsRouteExists(err) {
				_ = t.Close()
				return nil, err
			}
			if audit != nil {
				fmt.Fprintf(audit, "route %s already present, keeping it\n", p)
			}
		}
		seenRoutes[p] = struct{}{}
		t.routes = append(t.routes, p)
	}

	if err := dev.Up(); err != nil {
		_ = t.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}
	if len(conf.Rules) > 0 || conf.DNS != nil {
		dp, err := startDarwinPolicy(name, conf, t.runner, audit)
		if err != nil {
			_ = t.Close()
			return nil, err
		}
		t.policy = dp
	}
	return t, nil
}

func configureDarwinAddresses(runner *routes.Runner, iface string, addrs config.PrefixList) error {
	for _, addr := range addrs.Prefixes() {
		if err := runner.SetAddress(iface, addr); err != nil {
			return err
		}
	}
	return nil
}

func installDarwinLocalSubnetRoutes(runner *routes.Runner, iface string, addrs config.PrefixList, existing []netip.Prefix, audit io.Writer) ([]netip.Prefix, error) {
	seen := make(map[netip.Prefix]struct{}, len(existing))
	for _, p := range existing {
		seen[p.Masked()] = struct{}{}
	}
	var installed []netip.Prefix
	for _, addr := range addrs.Prefixes() {
		if !addr.IsValid() || addr.Bits() >= addr.Addr().BitLen() {
			continue
		}
		p := addr.Masked()
		if _, dup := seen[p]; dup {
			continue
		}
		if err := runner.AddRoute(iface, p); err != nil {
			if !routes.IsRouteExists(err) {
				return installed, err
			}
			if audit != nil {
				fmt.Fprintf(audit, "route %s already present, keeping it\n", p)
			}
		}
		seen[p] = struct{}{}
		installed = append(installed, p)
	}
	return installed, nil
}

func (t *Tunnel) Interface() string { return t.iface }

func (t *Tunnel) Carrier() config.Carrier {
	if t.carrier == nil {
		return ""
	}
	return t.carrier.Kind()
}

func (t *Tunnel) Status() (CarrierStatus, error) {
	if t.carrier == nil {
		return CarrierStatus{}, nil
	}
	return t.carrier.Status()
}

func (t *Tunnel) ListenPort() int {
	if t.carrier == nil {
		return 0
	}
	st, err := t.carrier.Status()
	if err != nil {
		return 0
	}
	return st.ListenPort
}

func (t *Tunnel) EndpointCandidates() []netip.AddrPort {
	port := t.ListenPort()
	if port <= 0 {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []netip.Addr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			switch v := a.(type) {
			case *net.IPNet:
				if ip, ok := netip.AddrFromSlice(v.IP); ok {
					ips = append(ips, ip)
				}
			case *net.IPAddr:
				if ip, ok := netip.AddrFromSlice(v.IP); ok {
					ips = append(ips, ip)
				}
			}
		}
	}
	return EndpointCandidates(ips, port)
}

func (t *Tunnel) Routes() []netip.Prefix {
	out := make([]netip.Prefix, len(t.routes))
	copy(out, t.routes)
	return out
}

func (t *Tunnel) RouteCount() int { return len(t.routes) }

func (t *Tunnel) UpdatePeers(peers []config.Peer) error {
	current := canonicalPrefixes(t.routes)
	desired := peerAllowedIPs(peers)
	if t.conf != nil && len(t.conf.Addresses) > 0 {
		locals := t.conf.Addresses.Prefixes()
		current = excludeLocalPrefixes(current, locals)
		desired = excludeLocalPrefixes(desired, locals)
	}
	if !samePrefixSet(current, desired) {
		return fmt.Errorf("peer allowed-ips changed (%v -> %v); restart required", current, desired)
	}
	if t.carrier == nil {
		return fmt.Errorf("tunnel: carrier is not open")
	}
	if err := t.carrier.UpdatePeers(peers); err != nil {
		return err
	}
	if t.conf != nil {
		t.conf.Peers = peers
	}
	return nil
}

func (t *Tunnel) UpdateLocalRecords(records map[string]netip.Addr, suffix string) error {
	if t.policy == nil || t.policy.dnsSrv == nil {
		return nil
	}
	return t.policy.dnsSrv.UpdateLocalRecords(records, suffix)
}

func (t *Tunnel) State(configPath string) State {
	routes := make([]string, 0, len(t.routes))
	for _, p := range t.routes {
		routes = append(routes, p.String())
	}
	st := State{
		Interface: t.iface,
		Address:   t.conf.Addresses[0].String(),
		Carrier:   string(t.Carrier()),
		Routes:    routes,
		Config:    configPath,
		PID:       os.Getpid(),
		StartedAt: time.Now().UTC(),
	}
	if t.policy != nil {
		st.DarwinDNSService = t.policy.dnsService
		st.DarwinOrigDNS = append([]string(nil), t.policy.dnsOrig...)
		st.DarwinDNSManaged = t.policy.dnsManaged
	}
	return st
}

func (t *Tunnel) Close() error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if t.policy != nil {
		keep(t.policy.Close())
		t.policy = nil
	}
	for _, p := range t.routes {
		if err := t.runner.DeleteRoute(t.iface, p); err != nil && !isAlreadyGoneErr(err) {
			keep(err)
		}
	}
	t.routes = nil
	if t.carrier != nil {
		keep(t.carrier.Close())
		t.carrier = nil
	}
	return firstErr
}

func prefixWithinAny(p netip.Prefix, locals []netip.Prefix) bool {
	for _, local := range locals {
		if prefixWithin(p, local.Masked()) {
			return true
		}
	}
	return false
}

func excludeLocalPrefixes(in []netip.Prefix, locals []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if prefixWithinAny(p, locals) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func CleanupLeftovers(state State, audit io.Writer) error {
	return cleanupDarwinLeftovers(state, audit, routes.NewRunner(audit), execOutput)
}

func cleanupDarwinLeftovers(state State, _ io.Writer, runner *routes.Runner, out outputRunner) error {
	if state.Kind == "server" {
		return fmt.Errorf("%w: server teardown is Linux-only", ErrUnsupportedServer)
	}
	var firstErr error
	if state.DarwinDNSManaged {
		if err := restoreDarwinDNSFromState(state, runner, out); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, route := range state.Routes {
		prefix, err := netip.ParsePrefix(route)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("state has a bad route %q: %w", route, err)
			}
			continue
		}
		if err := runner.DeleteRoute(state.Interface, prefix); err != nil && firstErr == nil && !isAlreadyGoneErr(err) {
			firstErr = err
		}
	}
	return firstErr
}

func restoreDarwinDNSFromState(state State, runner *routes.Runner, out outputRunner) error {
	service := state.DarwinDNSService
	if service == "" {
		detected, err := detectDarwinService(out, "")
		if err != nil {
			return err
		}
		service = detected
	}
	return restoreDarwinDNS(service, state.DarwinOrigDNS, true, runner)
}
