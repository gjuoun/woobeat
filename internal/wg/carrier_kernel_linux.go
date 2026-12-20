//go:build linux

package wg

import (
	"errors"
	"fmt"
	"io"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"woobeat/internal/config"
)

// kernelCarrier manages a native Linux wireguard.ko interface via netlink + wgctrl.
type kernelCarrier struct {
	name   string
	client *wgctrl.Client
	fwmark int
}

func openKernelCarrier(ifname string, conf *config.Config, fwmark int, audit io.Writer) (*kernelCarrier, error) {
	wgCfg, err := wgctrlConfigFromConfig(conf, fwmark)
	if err != nil {
		return nil, err
	}

	la := netlink.NewLinkAttrs()
	la.Name = ifname
	la.MTU = conf.MTU.Int()
	wgLink := &netlink.Wireguard{LinkAttrs: la}
	if audit != nil {
		fmt.Fprintf(audit, "netlink: add wireguard link %s mtu %d\n", ifname, conf.MTU.Int())
	}
	if err := netlink.LinkAdd(wgLink); err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.ENOENT) {
			return nil, fmt.Errorf("%w: kernel wireguard link add %q: %w", ErrUnsupportedCarrier, ifname, err)
		}
		return nil, fmt.Errorf("netlink add wireguard link %q: %w", ifname, err)
	}

	cleanupLink := func() {
		if l, err := netlink.LinkByName(ifname); err == nil {
			if err := netlink.LinkDel(l); err != nil && audit != nil {
				fmt.Fprintf(audit, "netlink: cleanup link del %s: %v\n", ifname, err)
			}
		}
	}

	for _, prefix := range conf.Addresses.Prefixes() {
		addr, err := netlink.ParseAddr(prefix.String())
		if err != nil {
			cleanupLink()
			return nil, fmt.Errorf("netlink parse addr %s: %w", prefix, err)
		}
		if audit != nil {
			fmt.Fprintf(audit, "netlink: addr add %s dev %s\n", prefix, ifname)
		}
		if err := netlink.AddrAdd(wgLink, addr); err != nil {
			cleanupLink()
			return nil, fmt.Errorf("netlink addr add %s dev %s: %w", prefix, ifname, err)
		}
	}

	client, err := wgctrl.New()
	if err != nil {
		cleanupLink()
		return nil, fmt.Errorf("wgctrl new: %w", err)
	}
	if audit != nil {
		fmt.Fprintf(audit, "wgctrl: configure device %s fwmark=0x%x peers=%d\n", ifname, fwmark, len(wgCfg.Peers))
	}
	if err := client.ConfigureDevice(ifname, wgCfg); err != nil {
		_ = client.Close()
		cleanupLink()
		return nil, fmt.Errorf("wgctrl configure %q: %w", ifname, err)
	}

	if audit != nil {
		fmt.Fprintf(audit, "netlink: link set %s up\n", ifname)
	}
	if err := netlink.LinkSetUp(wgLink); err != nil {
		_ = client.Close()
		cleanupLink()
		return nil, fmt.Errorf("netlink link up %q: %w", ifname, err)
	}

	return &kernelCarrier{
		name:   ifname,
		client: client,
		fwmark: fwmark,
	}, nil
}

// Name returns the WireGuard interface name.
func (k *kernelCarrier) Name() string { return k.name }

// Kind reports that this carrier is the Linux kernel WireGuard module.
func (k *kernelCarrier) Kind() config.Carrier { return config.CarrierKernel }

// Status reads the live listen port, firewall mark, and peer stats from wireguard.ko via wgctrl.
func (k *kernelCarrier) Status() (CarrierStatus, error) {
	st := CarrierStatus{
		Interface:    k.name,
		Carrier:      config.CarrierKernel,
		FirewallMark: k.fwmark,
	}
	if k.client == nil {
		return st, nil
	}
	dev, err := k.client.Device(k.name)
	if err != nil {
		return st, err
	}
	st.FirewallMark = dev.FirewallMark
	st.ListenPort = dev.ListenPort
	for _, p := range dev.Peers {
		st.Peers = append(st.Peers, PeerStats{
			PublicKey:     p.PublicKey.String(),
			LastHandshake: p.LastHandshakeTime,
			TransmitBytes: p.TransmitBytes,
			ReceiveBytes:  p.ReceiveBytes,
			Endpoint:      formatUDPEndpoint(p.Endpoint),
		})
	}
	return st, nil
}

// UpdatePeers applies peer additions, updates, and removals through wgctrl without replacing existing peers.
func (k *kernelCarrier) UpdatePeers(peers []config.Peer) error {
	if k.client == nil {
		return errors.New("kernel carrier: wgctrl client is closed")
	}
	dev, err := k.client.Device(k.name)
	if err != nil {
		return fmt.Errorf("wgctrl device %q: %w", k.name, err)
	}
	existing := make([]wgtypes.Key, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		existing = append(existing, p.PublicKey)
	}
	peerCfg := kernelPeerConfigs(existing, peers)
	if len(peerCfg) == 0 {
		return nil
	}
	// ReplacePeers stays false: peers are applied one at a time so existing
	// sessions and handshake state survive the update.
	cfg := wgtypes.Config{Peers: peerCfg}
	if err := k.client.ConfigureDevice(k.name, cfg); err != nil {
		return fmt.Errorf("wgctrl update peers %q: %w", k.name, err)
	}
	return nil
}

// Close releases the wgctrl client and deletes the WireGuard interface.
func (k *kernelCarrier) Close() error {
	var firstErr error
	if k.client != nil {
		if err := k.client.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		k.client = nil
	}
	if l, err := netlink.LinkByName(k.name); err == nil {
		if err := netlink.LinkDel(l); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
