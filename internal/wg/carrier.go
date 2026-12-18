package wg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"woobeat/internal/config"
)

// Linux policy-routing marks and table IDs shared by the kernel carrier,
// split DNS forwarder, and nftables/ip-rule policy enforcer.
const (
	// FirewallMarkDirect marks WireGuard outer encrypted UDP packets and
	// traffic explicitly forced direct, routed via the main table.
	FirewallMarkDirect = 0x51820
	// FirewallMarkTunnel marks traffic explicitly forced into the tunnel,
	// routed via PolicyRouteTable.
	FirewallMarkTunnel = 0x51821
	// FirewallMarkDNSDirect marks split-DNS upstream queries destined for direct
	// upstreams so nftables dns_redirect exempts them and routes via main.
	FirewallMarkDNSDirect = 0x51822
	// FirewallMarkDNSTunnel marks split-DNS upstream queries destined for tunnel
	// upstreams so nftables dns_redirect exempts them and routes via table 51820.
	FirewallMarkDNSTunnel = 0x51823
	// PolicyRouteTable is the dedicated Linux routing table holding the
	// tunnel interface default route when policy routing is active.
	PolicyRouteTable = 51820
)

// ErrUnsupportedCarrier is returned when a config asks for a carrier that
// cannot run on the current platform (e.g., carrier: kernel on darwin).
var ErrUnsupportedCarrier = errors.New("unsupported carrier on this platform")

// PeerStats is a carrier-agnostic snapshot of one peer's counters.
type PeerStats struct {
	PublicKey     string
	LastHandshake time.Time
	TransmitBytes int64
	ReceiveBytes  int64
	// Endpoint is the peer's current UDP endpoint in host:port form (IPv6
	// bracketed), as last configured or learned via WireGuard roaming. The
	// zero value "" means unknown or unavailable: the backend has no endpoint
	// for this peer (for example no inbound packet has been seen yet, or the
	// carrier does not expose one). An empty Endpoint never clears an
	// existing endpoint; callers should skip empty values.
	Endpoint string
}

// CarrierStatus is a carrier-agnostic snapshot of a live WireGuard interface.
type CarrierStatus struct {
	Interface    string
	Carrier      config.Carrier
	FirewallMark int
	// ListenPort is the actual UDP port the WireGuard device is listening on.
	// It differs from the configured listen-port when the config allows 0
	// (kernel/userspace pick an ephemeral port); 0 means unknown/unavailable.
	ListenPort int
	// RXOverflows is the cumulative count of datagrams dropped because the
	// bind's kernel receive queue overflowed (SO_RXQ_OVFL). It is populated by
	// the userspace carrier when its bind exposes RXQueueOverflows (Linux);
	// the kernel carrier does not report it and platforms without the
	// telemetry leave it at zero, so zero means "none seen or unavailable".
	RXOverflows uint64
	Peers       []PeerStats
}

// Carrier abstracts the WireGuard data plane (Linux kernel wireguard.ko vs
// embedded userspace wireguard-go).
type Carrier interface {
	Name() string
	Kind() config.Carrier
	Status() (CarrierStatus, error)
	// UpdatePeers replaces the peer set without tearing down the interface or
	// resetting existing sessions. Existing desired keys are updated in place;
	// keys absent from peers are removed.
	UpdatePeers(peers []config.Peer) error
	Close() error
}

// formatUDPEndpoint renders a carrier's *net.UDPAddr endpoint as host:port
// (IPv6 bracketed). A nil address yields the zero value "", meaning unknown.
func formatUDPEndpoint(ep *net.UDPAddr) string {
	if ep == nil {
		return ""
	}
	return ep.String()
}

// Status queries live peer stats (including endpoints learned via roaming)
// from the server tunnel's active carrier. A nil carrier yields an empty
// status without error.
func (t *ServerTunnel) Status() (CarrierStatus, error) {
	if t == nil {
		return CarrierStatus{}, nil
	}
	t.mu.Lock()
	c := t.carrier
	t.mu.Unlock()
	if c == nil {
		return CarrierStatus{}, nil
	}
	return c.Status()
}

// validateDarwinCarrier enforces that darwin never silently downgrades an
// explicit carrier: kernel request.
func validateDarwinCarrier(conf *config.Config) error {
	if conf != nil && conf.Carrier == config.CarrierKernel {
		return fmt.Errorf("%w: carrier %q is not available on darwin (only userspace wireguard-go is supported)", ErrUnsupportedCarrier, conf.Carrier)
	}
	return nil
}

// wgctrlConfigFromConfig translates a validated config.Config into a
// wgtypes.Config suitable for wgctrl.Client.ConfigureDevice.
func wgctrlConfigFromConfig(conf *config.Config, fwmark int) (wgtypes.Config, error) {
	if conf == nil {
		return wgtypes.Config{}, fmt.Errorf("wgctrl config: nil config")
	}
	priv, err := wgtypes.NewKey(conf.PrivateKey.Bytes())
	if err != nil {
		return wgtypes.Config{}, fmt.Errorf("wgctrl private key: %w", err)
	}
	cfg := wgtypes.Config{
		PrivateKey:   &priv,
		ReplacePeers: true,
		Peers:        make([]wgtypes.PeerConfig, 0, len(conf.Peers)),
	}
	if conf.ListenPort != 0 {
		lp := int(conf.ListenPort)
		cfg.ListenPort = &lp
	}
	if fwmark != 0 {
		m := fwmark
		cfg.FirewallMark = &m
	}
	for i, p := range conf.Peers {
		pub, err := wgtypes.NewKey(p.PublicKey.Bytes())
		if err != nil {
			return wgtypes.Config{}, fmt.Errorf("wgctrl peers[%d] public key: %w", i, err)
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         pub,
			ReplaceAllowedIPs: true,
			AllowedIPs:        prefixesToIPNets(p.AllowedIPs.Prefixes()),
		}
		if p.PresharedKey != nil {
			psk, err := wgtypes.NewKey(p.PresharedKey.Bytes())
			if err != nil {
				return wgtypes.Config{}, fmt.Errorf("wgctrl peers[%d] preshared key: %w", i, err)
			}
			pc.PresharedKey = &psk
		}
		if !p.Endpoint.IsZero() {
			ep, err := net.ResolveUDPAddr("udp", p.Endpoint.Addr())
			if err != nil {
				return wgtypes.Config{}, fmt.Errorf("wgctrl peers[%d] endpoint %q: %w", i, p.Endpoint.Addr(), err)
			}
			pc.Endpoint = ep
		}
		if p.PersistentKeepalive > 0 {
			ka := time.Duration(p.PersistentKeepalive.Seconds()) * time.Second
			pc.PersistentKeepaliveInterval = &ka
		}
		cfg.Peers = append(cfg.Peers, pc)
	}
	return cfg, nil
}

// kernelPeerConfigs computes the wgtypes peer operations needed to move from
// existing public keys to the desired peer set. Existing desired keys use
// UpdateOnly so unrelated peers are never created by accident; missing desired
// keys are created without UpdateOnly; keys absent from peers are removed.
func kernelPeerConfigs(existing []wgtypes.Key, peers []config.Peer) []wgtypes.PeerConfig {
	existingSet := make(map[wgtypes.Key]struct{}, len(existing))
	for _, k := range existing {
		existingSet[k] = struct{}{}
	}
	desiredSet := make(map[wgtypes.Key]struct{}, len(peers))
	for _, p := range peers {
		pub, err := wgtypes.NewKey(p.PublicKey.Bytes())
		if err != nil {
			continue
		}
		desiredSet[pub] = struct{}{}
	}

	var out []wgtypes.PeerConfig
	removed := make(map[wgtypes.Key]struct{}, len(existing))
	for _, k := range existing {
		if _, wanted := desiredSet[k]; wanted {
			continue
		}
		if _, dup := removed[k]; dup {
			continue
		}
		removed[k] = struct{}{}
		out = append(out, wgtypes.PeerConfig{
			PublicKey: k,
			Remove:    true,
		})
	}

	seen := make(map[wgtypes.Key]struct{}, len(peers))
	for _, p := range peers {
		pub, err := wgtypes.NewKey(p.PublicKey.Bytes())
		if err != nil {
			continue
		}
		if _, dup := seen[pub]; dup {
			continue
		}
		seen[pub] = struct{}{}
		_, exists := existingSet[pub]
		pc := wgtypes.PeerConfig{
			PublicKey:         pub,
			UpdateOnly:        exists,
			ReplaceAllowedIPs: true,
			AllowedIPs:        prefixesToIPNets(p.AllowedIPs.Prefixes()),
		}
		if p.PresharedKey != nil {
			psk, err := wgtypes.NewKey(p.PresharedKey.Bytes())
			if err == nil {
				pc.PresharedKey = &psk
			}
		}
		if !p.Endpoint.IsZero() {
			if ep, err := net.ResolveUDPAddr("udp", p.Endpoint.Addr()); err == nil {
				pc.Endpoint = ep
			}
		}
		if p.PersistentKeepalive > 0 {
			ka := time.Duration(p.PersistentKeepalive.Seconds()) * time.Second
			pc.PersistentKeepaliveInterval = &ka
		}
		out = append(out, pc)
	}
	return out
}

// canonicalPrefixes masks, de-duplicates, and sorts a prefix set so route and
// allowed-ips collections compare and render deterministically.
func canonicalPrefixes(in []netip.Prefix) []netip.Prefix {
	set := make(map[netip.Prefix]struct{}, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 || bits > 32 {
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		set[p.Masked()] = struct{}{}
	}
	out := make([]netip.Prefix, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// prefixWithin reports whether p is contained in local (including equal).
// Same-family containment only; cross-family prefixes are never within.
func prefixWithin(p, local netip.Prefix) bool {
	p = p.Masked()
	local = local.Masked()
	if p.Addr().Is4() != local.Addr().Is4() {
		return false
	}
	return p.Bits() >= local.Bits() && local.Contains(p.Addr())
}

// excludeLocalPrefix drops the interface's own subnet and any prefix
// inside it from a canonical set. Prefixes inside the local subnet need
// no route of their own: the connected route covers them and cryptokey
// routing decides delivery (this is what lets direct-peer /32s hot-update
// without a restart).
// Bring-up never adds that route to Tunnel.routes: the kernel installs it when
// the address is assigned. UpdatePeers must compare against the same set.
func excludeLocalPrefix(in []netip.Prefix, local netip.Prefix) []netip.Prefix {
	local = local.Masked()
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if prefixWithin(p, local) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func peerAllowedIPs(peers []config.Peer) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range peers {
		out = append(out, p.AllowedIPs.Prefixes()...)
	}
	return canonicalPrefixes(out)
}

func samePrefixSet(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func prefixesToIPNets(prefixes []netip.Prefix) []net.IPNet {
	out := make([]net.IPNet, 0, len(prefixes))
	for _, p := range prefixes {
		if p.Addr().Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 || bits > 32 {
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), bits)
		}
		p = p.Masked()
		addr := p.Addr()
		var ip net.IP
		var mask net.IPMask
		if addr.Is4() {
			a4 := addr.As4()
			ip = net.IP(a4[:])
			mask = net.CIDRMask(p.Bits(), 32)
		} else {
			a16 := addr.As16()
			ip = net.IP(a16[:])
			mask = net.CIDRMask(p.Bits(), 128)
		}
		out = append(out, net.IPNet{IP: ip, Mask: mask})
	}
	return out
}
