package wg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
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
}

// CarrierStatus is a carrier-agnostic snapshot of a live WireGuard interface.
type CarrierStatus struct {
	Interface    string
	Carrier      config.Carrier
	FirewallMark int
	Peers        []PeerStats
}

// Carrier abstracts the WireGuard data plane (Linux kernel wireguard.ko vs
// embedded userspace wireguard-go).
type Carrier interface {
	Name() string
	Kind() config.Carrier
	Status() (CarrierStatus, error)
	Close() error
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

func prefixesToIPNets(prefixes []netip.Prefix) []net.IPNet {
	out := make([]net.IPNet, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		addr := p.Addr()
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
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
