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

const (
	FirewallMarkDirect    = 0x51820
	FirewallMarkTunnel    = 0x51821
	FirewallMarkDNSDirect = 0x51822
	FirewallMarkDNSTunnel = 0x51823
	PolicyRouteTable      = 51820
)

var ErrUnsupportedCarrier = errors.New("unsupported carrier on this platform")

type PeerStats struct {
	PublicKey     string
	LastHandshake time.Time
	TransmitBytes int64
	ReceiveBytes  int64
	Endpoint      string
}

type CarrierStatus struct {
	Interface    string
	Carrier      config.Carrier
	FirewallMark int
	ListenPort   int
	RXOverflows  uint64
	Peers        []PeerStats
}

type Carrier interface {
	Name() string
	Kind() config.Carrier
	Status() (CarrierStatus, error)
	UpdatePeers(peers []config.Peer) error
	Close() error
}

func formatUDPEndpoint(ep *net.UDPAddr) string {
	if ep == nil {
		return ""
	}
	return ep.String()
}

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

func validateDarwinCarrier(conf *config.Config) error {
	if conf != nil && conf.Carrier == config.CarrierKernel {
		return fmt.Errorf("%w: carrier %q is not available on darwin (only userspace wireguard-go is supported)", ErrUnsupportedCarrier, conf.Carrier)
	}
	return nil
}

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

func prefixWithin(p, local netip.Prefix) bool {
	p = p.Masked()
	local = local.Masked()
	if p.Addr().Is4() != local.Addr().Is4() {
		return false
	}
	return p.Bits() >= local.Bits() && local.Contains(p.Addr())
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
