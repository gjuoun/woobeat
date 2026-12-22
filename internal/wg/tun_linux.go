//go:build linux

package wg

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
	"woobeat/internal/rules"
	"woobeat/internal/wg/routes"
)

var ErrNeedsRoot = os.ErrPermission

const (
	tunName = clientInterfaceName

	defaultLinuxCoalesceBatchSize = 16

	envTunDrain = "WOOBEAT_TUN_DRAIN"
)

func linuxCoalesceBatchSize() int {
	return parseTunDrainEnv(os.Getenv(envTunDrain))
}

func parseTunDrainEnv(value string) int {
	if value == "" {
		return defaultLinuxCoalesceBatchSize
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return defaultLinuxCoalesceBatchSize
	}
	return n
}

type Tunnel struct {
	iface      string
	conf       *config.Config
	carrier    Carrier
	runner     *routes.Runner
	routes     []netip.Prefix
	routeTable int
	policy     *linuxPolicy
}

func BringUp(conf *config.Config, audit io.Writer) (*Tunnel, error) {
	if os.Geteuid() != 0 {
		return nil, ErrNeedsRoot
	}
	if len(conf.Addresses) == 0 {
		return nil, fmt.Errorf("config has no [Interface] Address")
	}

	eng, err := rules.Compile(conf)
	if err != nil {
		return nil, fmt.Errorf("compile rules: %w", err)
	}
	plan := eng.Plan()

	runner := routes.NewRunner(audit)
	t := &Tunnel{conf: conf, runner: runner}

	carrierPref := conf.Carrier
	if carrierPref == "" {
		carrierPref = config.CarrierAuto
	}

	switch carrierPref {
	case config.CarrierKernel:
		kc, err := openKernelCarrier(tunName, conf, FirewallMarkDirect, audit)
		if err != nil {
			return nil, err
		}
		t.carrier = kc
		t.iface = kc.Name()
	case config.CarrierAuto:
		kc, err := openKernelCarrier(tunName, conf, FirewallMarkDirect, audit)
		switch {
		case err == nil:
			t.carrier = kc
			t.iface = kc.Name()
		case errors.Is(err, ErrUnsupportedCarrier):
			if audit != nil {
				fmt.Fprintf(audit, "carrier auto: kernel unavailable (%v), falling back to userspace\n", err)
			}
			uc, uerr := openUserspaceLinux(conf, runner)
			if uerr != nil {
				return nil, uerr
			}
			t.carrier = uc
			t.iface = uc.Name()
		default:
			return nil, err
		}
	case config.CarrierUserspace:
		uc, err := openUserspaceLinux(conf, runner)
		if err != nil {
			return nil, err
		}
		t.carrier = uc
		t.iface = uc.Name()
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedCarrier, carrierPref)
	}

	if needsLinuxPolicy(conf, plan) {
		lp, err := startLinuxPolicy(t.iface, conf.Addresses[0].Addr(), conf, eng, t.runner, audit)
		if err != nil {
			_ = t.Close()
			return nil, err
		}
		t.policy = lp
		t.routeTable = PolicyRouteTable
		if !plan.FullTunnel {
			locals := localPrefixes(conf)
			for _, prefix := range AllowedIPs(conf) {
				p := prefix.Masked()
				if prefixWithinAny(p, locals) || p.Bits() == 0 {
					continue
				}
				if err := t.runner.AddIPRoute(t.iface, p); err != nil {
					if !routes.IsRouteExists(err) {
						_ = t.Close()
						return nil, err
					}
					if audit != nil {
						fmt.Fprintf(audit, "route %s already present, keeping it\n", p)
					}
				}
				t.routes = append(t.routes, p)
			}
		}
	} else {
		locals := localPrefixes(conf)
		for _, prefix := range AllowedIPs(conf) {
			p := prefix.Masked()
			if prefixWithinAny(p, locals) {
				continue
			}
			if err := t.runner.AddIPRoute(t.iface, p); err != nil {
				if !routes.IsRouteExists(err) {
					_ = t.Close()
					return nil, err
				}
				if audit != nil {
					fmt.Fprintf(audit, "route %s already present, keeping it\n", p)
				}
			}
			t.routes = append(t.routes, p)
		}
	}

	return t, nil
}

func localPrefixes(conf *config.Config) []netip.Prefix {
	if conf == nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(conf.Addresses))
	for _, addr := range conf.Addresses {
		out = append(out, addr.Masked())
	}
	return out
}

func prefixWithinAny(p netip.Prefix, locals []netip.Prefix) bool {
	for _, local := range locals {
		if prefixWithin(p, local) {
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

func openUserspaceLinux(conf *config.Config, runner *routes.Runner) (*userspaceCarrier, error) {
	return openUserspaceLinuxNamed(tunName, conf, runner)
}

func openUserspaceLinuxNamed(ifname string, conf *config.Config, runner *routes.Runner) (*userspaceCarrier, error) {
	tdev, err := tun.CreateTUN(ifname, conf.MTU.Int())
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w", ifname, err)
	}
	tdev = wrapCoalescingTUNForced(tdev, linuxCoalesceBatchSize(), 0)
	name, err := tdev.Name()
	if err != nil {
		tdev.Close()
		return nil, fmt.Errorf("tun name: %w", err)
	}
	for _, addr := range conf.Addresses.Prefixes() {
		if err := runner.SetIPAddress(name, addr); err != nil {
			tdev.Close()
			return nil, err
		}
	}
	if err := runner.LinkUp(name); err != nil {
		tdev.Close()
		return nil, err
	}
	dev, err := New(conf, tdev)
	if err != nil {
		tdev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		tdev.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}
	return newUserspaceCarrier(name, tdev, dev), nil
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
	if t.conf != nil {
		locals := localPrefixes(t.conf)
		current = excludeLocalPrefixes(current, locals)
		desired = excludeLocalPrefixes(desired, locals)
	}
	if !samePrefixSet(current, desired) {
		return fmt.Errorf("peer allowed-ips changed (%v -> %v); restart required", current, desired)
	}
	if t.carrier == nil {
		return errors.New("tunnel: carrier is not open")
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
		Interface:  t.iface,
		Address:    t.conf.Addresses[0].String(),
		Carrier:    string(t.Carrier()),
		RouteTable: t.routeTable,
		Routes:     routes,
		Config:     configPath,
		PID:        os.Getpid(),
		StartedAt:  time.Now().UTC(),
	}
	if t.policy != nil && t.policy.routeLocalnetOrig != nil {
		orig := *t.policy.routeLocalnetOrig
		st.RouteLocalnetOrig = &orig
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
		keep(t.runner.DeleteIPRoute(t.iface, p))
	}
	t.routes = nil
	if t.carrier != nil {
		keep(t.carrier.Close())
		t.carrier = nil
	}
	return firstErr
}

func CleanupLeftovers(state State, audit io.Writer) error {
	runner := routes.NewRunner(audit)
	if state.Kind == "server" {
		return cleanupServerLeftovers(runner, state, writeIPForward, writeIPv6Forward, deleteServerLink)
	}
	cleanupPolicyLeftovers(runner, state.RouteTable)
	return cleanupClientLeftovers(runner, state, writeRouteLocalnet, deleteClientLink)
}

func deleteClientLink(name string) error {
	if name != clientInterfaceName {
		return nil
	}
	if err := routes.NewRunner(nil).DeleteLink(name); err != nil && !isAlreadyGoneErr(err) {
		return err
	}
	return nil
}

var writeIPForward = func(value int) error {
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte(strconv.Itoa(value)+"\n"), 0o600)
}

var writeIPv6Forward = func(value int) error {
	return os.WriteFile(ipv6ForwardPath, []byte(strconv.Itoa(value)+"\n"), 0o600)
}

func deleteServerLink(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil
	}
	return netlink.LinkDel(l)
}
