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
)

// ErrNeedsRoot is returned when an operation needs privileges it does not have.
// The caller (cmd/labctl) turns it into exit 77, the same contract as darwin.
var ErrNeedsRoot = os.ErrPermission

const (
	// tunName is the name handed to TUNSETIFF or netlink wireguard LinkAdd.
	// Keep it under IFNAMSIZ (15 chars).
	tunName = clientInterfaceName

	// defaultLinuxCoalesceBatchSize bounds how many already-queued TUN packets
	// one coalesced Read drains when WOOBEAT_TUN_DRAIN is unset or invalid.
	// Upstream Linux NativeTun advertises BatchSize=128 with IFF_VNET_HDR, but
	// its Read returns a single packet per syscall for non-GSO traffic;
	// draining queued packets into one device container lets wireguard-go
	// stage/encrypt/SendBuffers them together (bind_linux then coalesces
	// equal-sized packets into UDP_SEGMENT sends). The drain is zero-wait
	// poll(2) only, never a timer, so idle latency is unchanged.
	defaultLinuxCoalesceBatchSize = 16

	// envTunDrain overrides the TUN drain target with a positive integer
	// (capped at conn.IdealBatchSize by capCoalesceBatchSize). It is read at
	// the single wrap point in openUserspaceLinux; bench legs restart the
	// process per configuration (M2 audit §3 M2-L3 / L3-1).
	envTunDrain = "WOOBEAT_TUN_DRAIN"
)

// linuxCoalesceBatchSize is the single read point for the WOOBEAT_TUN_DRAIN
// knob: a positive integer selects the drain target, while unset or invalid
// values keep the stock default 16.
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

// Tunnel is a live WireGuard interface backed by either the Linux kernel
// wireguard module (carrier: kernel) or embedded wireguard-go (carrier: userspace).
type Tunnel struct {
	iface      string
	conf       *config.Config
	carrier    Carrier
	runner     *Runner
	routes     []netip.Prefix
	routeTable int
	policy     *linuxPolicy
}

// BringUp creates the interface, configures its address, installs routes/policy
// and starts the WireGuard carrier. On Linux, carrier: auto prefers kernel
// wireguard.ko and falls back to userspace wireguard-go if unsupported;
// explicit carrier: kernel fails loudly if the kernel module is unavailable.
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

	runner := NewRunner(audit)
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
		}
	} else {
		// Simple CIDR-only path (no rules / no DNS / no full-tunnel policy): zero nft overhead.
		locals := localPrefixes(conf)
		for _, prefix := range AllowedIPs(conf) {
			p := prefix.Masked()
			if prefixWithinAny(p, locals) {
				continue
			}
			if err := t.runner.AddIPRoute(t.iface, p); err != nil {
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
	}

	return t, nil
}

// localPrefixes returns the masked interface subnets for every configured
// [Interface] Address. The first address remains the primary address for
// single-address consumers (policy tunIP, DNS listen, state); route filtering
// must exclude prefixes inside any of them because the kernel installs a
// connected route for each configured address.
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

// excludeLocalPrefixes drops prefixes covered by any configured interface
// subnet, mirroring excludeLocalPrefix for multi-address configs.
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

func openUserspaceLinux(conf *config.Config, runner *Runner) (*userspaceCarrier, error) {
	tdev, err := tun.CreateTUN(tunName, conf.MTU.Int())
	if err != nil {
		return nil, fmt.Errorf("create tun %q: %w", tunName, err)
	}
	// Upstream already reports BatchSize 128 via IFF_VNET_HDR, so
	// wrapCoalescingTUN would leave it unwrapped; force the zero-wait drain
	// wrapper so non-GSO single-packet Reads still produce device batches.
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

// Interface is the interface name read back from the kernel, e.g. woobeat.
func (t *Tunnel) Interface() string { return t.iface }

// Carrier returns the active data-plane carrier kind.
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

// Close removes policy rules, routes, and destroys the active carrier interface.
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

// CleanupLeftovers removes Linux nft table, ip rules, routes, and link left
// behind by an abnormally terminated `labctl up`.
func CleanupLeftovers(state State, audit io.Writer) error {
	runner := NewRunner(audit)
	if state.Kind == "server" {
		return cleanupServerLeftovers(runner, state, writeIPForward, writeIPv6Forward, deleteServerLink)
	}
	cleanupPolicyLeftovers(runner, state.RouteTable)
	return cleanupClientLeftovers(runner, state, writeRouteLocalnet, deleteClientLink)
}

// deleteClientLink deletes the client interface via the ip command,
// mirroring deleteServerLink but on the command path so the delete is
// audited. Only the client interface name is deleted; a link that cannot
// be found is already gone, so it is not an error.
func deleteClientLink(name string) error {
	if name != clientInterfaceName {
		return nil
	}
	if err := NewRunner(nil).DeleteLink(name); err != nil && !isAlreadyGoneErr(err) {
		return err
	}
	return nil
}

// writeIPForward restores net.ipv4.ip_forward to the value recorded before
// server bring-up. It is a package var so tests can substitute a fake,
// following the commandTimeout seam in internal/config.
var writeIPForward = func(value int) error {
	return os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte(strconv.Itoa(value)+"\n"), 0o644) //nolint:gosec // G306: procfs sysctl; the mode is ignored by the kernel
}

// writeIPv6Forward restores net.ipv6.conf.all.forwarding to the value
// recorded before server bring-up. It is a package var for the same test
// seam as writeIPForward.
var writeIPv6Forward = func(value int) error {
	return os.WriteFile(ipv6ForwardPath, []byte(strconv.Itoa(value)+"\n"), 0o644) //nolint:gosec // G306: procfs sysctl; the mode is ignored by the kernel
}

// deleteServerLink deletes an interface via netlink. A link that cannot be
// found is already gone, so it is not an error, mirroring kernelCarrier.Close.
func deleteServerLink(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil //nolint:nilerr // link already absent is not an error
	}
	return netlink.LinkDel(l)
}
