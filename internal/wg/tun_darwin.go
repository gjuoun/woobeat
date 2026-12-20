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
)

// ErrNeedsRoot is returned when an operation needs privileges it does not have.
// The caller (cmd/labctl) turns it into exit 77 with the exact sudo command.
var ErrNeedsRoot = os.ErrPermission

// darwinCoalesceBatchSize wraps upstream darwin utun (hardcoded BatchSize=1)
// with zero-timeout poll(2) coalescing. The fakeTUN loopback harness (not a
// real utun result) measured batch=2 gains of +10..17% across 64/512/1200B
// while keeping 64B p50 at ~1.58x of 1-batch (under the 2x latency cap;
// batch>=3 breached 2x due to upstream's 1024-deep outbound container queue).
// Real utun validation remains blocked without root (DARWIN-REAL-UTUN=blocked).
const darwinCoalesceBatchSize = 2

// darwinCoalesceAdaptiveWindow is only armed after a Read actually coalesced
// more than one packet; idle and single-packet reads stay zero-wait. It is a
// small bounded wait to catch the next packet of a sustained burst without
// paying the old fixed 50us window on every read.
const darwinCoalesceAdaptiveWindow = 25 * time.Microsecond

// Tunnel is a live utun interface with the embedded device attached.
type Tunnel struct {
	iface   string
	conf    *config.Config
	carrier Carrier
	runner  *Runner
	routes  []netip.Prefix
	policy  *darwinPolicy
}

// BringUp creates the utun interface, configures its address, installs one route
// per tunnel CIDR and starts the embedded device. It must run as root; the
// error is wrapped so callers can tell "needs sudo" from a real failure.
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
	t := &Tunnel{iface: name, conf: conf, runner: NewRunner(audit)}

	if err := configureDarwinAddresses(t.runner, name, conf.Addresses); err != nil {
		tdev.Close()
		return nil, err
	}

	dev, err := New(conf, tdev)
	if err != nil {
		tdev.Close()
		return nil, err
	}
	t.carrier = newUserspaceCarrier(name, tdev, dev)

	// ifconfig already created the connected routes for the interface
	// subnets (v4 and v6), so only the remaining tunnel CIDRs need an
	// explicit route.
	locals := conf.Addresses.Prefixes()
	for _, prefix := range AllowedIPs(conf) {
		p := prefix.Masked()
		if prefixWithinAny(p, locals) {
			continue
		}
		if err := t.runner.AddRoute(name, p); err != nil {
			if !isRouteExists(err) {
				_ = t.Close()
				return nil, err
			}
			if audit != nil {
				fmt.Fprintf(audit, "route %s already present, keeping it\n", p)
			}
		}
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

// configureDarwinAddresses applies every configured interface address in one
// round: IPv4 uses the inet netmask form and IPv6 uses inet6, so a dual-stack
// config does not lose its v6 address.
func configureDarwinAddresses(runner *Runner, iface string, addrs config.PrefixList) error {
	for _, addr := range addrs.Prefixes() {
		if err := runner.SetAddress(iface, addr); err != nil {
			return err
		}
	}
	return nil
}

// Interface is the utun name, e.g. utun4.
func (t *Tunnel) Interface() string { return t.iface }

// Carrier returns the active data-plane carrier kind (always userspace on darwin).
func (t *Tunnel) Carrier() config.Carrier {
	if t.carrier == nil {
		return ""
	}
	return t.carrier.Kind()
}

// Status queries live handshake and transfer stats from the active carrier.
func (t *Tunnel) Status() (CarrierStatus, error) {
	if t.carrier == nil {
		return CarrierStatus{}, nil
	}
	return t.carrier.Status()
}

// ListenPort returns the actual UDP port the WireGuard device is bound to.
// It reports 0 when the carrier is unavailable or Status fails; this method is
// for metadata/observability only and intentionally does not return an error.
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

// EndpointCandidates enumerates the local unicast addresses paired with the
// live WireGuard listen port. It returns nil if the port or interfaces are
// unknown; reporting callers treat nil as "nothing to advertise".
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

// Routes returns the CIDRs routed through the tunnel.
func (t *Tunnel) Routes() []netip.Prefix {
	out := make([]netip.Prefix, len(t.routes))
	copy(out, t.routes)
	return out
}

// RouteCount is how many routes were installed (printed in the contract line).
func (t *Tunnel) RouteCount() int { return len(t.routes) }

// UpdatePeers hot-updates the peer list when the requested allowed-ips set
// matches the routes already installed. Any route-set change is rejected because
// it requires a full restart; on success t.conf.Peers is updated in place.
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

// UpdateLocalRecords replaces the local authoritative records served by this
// tunnel's split-DNS server. With no DNS server configured it is a no-op.
func (t *Tunnel) UpdateLocalRecords(records map[string]netip.Addr, suffix string) error {
	if t.policy == nil || t.policy.dnsSrv == nil {
		return nil
	}
	return t.policy.dnsSrv.UpdateLocalRecords(records, suffix)
}

// State renders what a later `labctl down` needs.
func (t *Tunnel) State(configPath string) State {
	routes := make([]string, 0, len(t.routes))
	for _, p := range t.routes {
		routes = append(routes, p.String())
	}
	return State{
		Interface: t.iface,
		Address:   t.conf.Addresses[0].String(),
		Carrier:   string(t.Carrier()),
		Routes:    routes,
		Config:    configPath,
		PID:       os.Getpid(),
		StartedAt: time.Now().UTC(),
	}
}

// Close removes policy rules, routes, stops the device and closes the interface.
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

// prefixWithinAny reports whether p is inside any of the interface's local
// subnets. Darwin can configure both an IPv4 and an IPv6 address on the same
// utun, so each family's connected route must stay out of Tunnel.routes and
// the UpdatePeers comparison.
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

// CleanupLeftovers removes macOS routes left behind by a crashed `labctl up`.
func CleanupLeftovers(state State, audit io.Writer) error {
	if state.Kind == "server" {
		return fmt.Errorf("%w: server teardown is Linux-only", ErrUnsupportedServer)
	}
	runner := NewRunner(audit)
	var firstErr error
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
