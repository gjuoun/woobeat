//go:build linux

// hotupdate applies the same wgctrl call shape that
// internal/wg kernelPeerConfigs/UpdatePeers sends for an existing peer:
// ConfigureDevice(Peers: [{PublicKey, UpdateOnly:true,
// ReplaceAllowedIPs:true, AllowedIPs:[<allowed>], Endpoint:<new>}]).
// It then reads the device back and prints the peer endpoint/handshake.
package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	os.Exit(run())
}

func run() int {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: hotupdate <iface> <pubkey> <endpoint host:port> <allowed-prefix>")
		return 2
	}
	pub, err := wgtypes.ParseKey(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ep, err := net.ResolveUDPAddr("udp", os.Args[3])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	prefix, err := netip.ParsePrefix(os.Args[4])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	ipnet := net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
	client, err := wgctrl.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer client.Close()
	cfg := wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey: pub, UpdateOnly: true, ReplaceAllowedIPs: true,
		AllowedIPs: []net.IPNet{ipnet}, Endpoint: ep,
	}}}
	if err := client.ConfigureDevice(os.Args[1], cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("ConfigureDevice(UpdateOnly, endpoint=%s) ok\n", ep.String())
	dev, err := client.Device(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	found := false
	for _, p := range dev.Peers {
		if p.PublicKey == pub {
			found = true
			fmt.Printf("readback endpoint=%v last_handshake=%s\n", p.Endpoint, p.LastHandshakeTime.Format("2006-01-02T15:04:05Z07:00"))
		}
	}
	if !found {
		fmt.Fprintln(os.Stderr, "peer not found after update")
		return 1
	}
	return 0
}
