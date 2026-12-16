// Package wg embeds wireguard-go: one Device per TUN interface.
package wg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
)

// Device is an embedded wireguard-go device bound to a TUN interface.
type Device struct {
	conf *config.Config
	tun  tun.Device
	dev  *device.Device
}

// New builds the device and applies conf to it. The TUN interface itself is
// created by the caller (see internal/wg/tun_*.go), which keeps this
// constructor usable from tests with an in-memory TUN.
func New(conf *config.Config, tdev tun.Device) (*Device, error) {
	dev := device.NewDevice(tdev, newBind(conf), device.NewLogger(device.LogLevelError, "wg: "))
	if err := dev.IpcSet(UAPIFromConfig(conf)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("apply config: %w", err)
	}
	return &Device{conf: conf, tun: tdev, dev: dev}, nil
}

// Up starts the device: bind opens and peers begin handshaking.
func (d *Device) Up() error { return d.dev.Up() }

// Down stops the device without closing it.
func (d *Device) Down() error { return d.dev.Down() }

// Close releases the device goroutines and the bind.
func (d *Device) Close() { d.dev.Close() }

// IpcGet returns the wireguard-go UAPI state dump (peer handshake counters,
// transfer totals, allowed IPs).
func (d *Device) IpcGet() (string, error) { return d.dev.IpcGet() }

// IpcSet applies one UAPI "set" operation to the running device.
func (d *Device) IpcSet(uapi string) error { return d.dev.IpcSet(uapi) }

// Key returns the device private key.
func (d *Device) Key() config.Key { return d.conf.PrivateKey }

// UAPIFromConfig renders conf as the UAPI text IpcSet consumes.
//
// wireguard-go's IpcSet expects the kernel UAPI dialect, where keys are hex: the
// base64 keys in the YAML config have to be decoded first.
func UAPIFromConfig(conf *config.Config) string {
	var b strings.Builder
	line := func(k, v string) {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(v)
		b.WriteString("\n")
	}
	line("private_key", hex.EncodeToString(conf.PrivateKey.Bytes()))
	if conf.ListenPort != 0 {
		line("listen_port", strconv.Itoa(int(conf.ListenPort)))
	}
	line("replace_peers", "true")
	for _, p := range conf.Peers {
		line("public_key", hex.EncodeToString(p.PublicKey.Bytes()))
		if p.PresharedKey != nil {
			line("preshared_key", hex.EncodeToString(p.PresharedKey.Bytes()))
		}
		if !p.Endpoint.IsZero() {
			line("endpoint", p.Endpoint.Addr())
		}
		if p.PersistentKeepalive > 0 {
			line("persistent_keepalive_interval", strconv.Itoa(p.PersistentKeepalive.Seconds()))
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, prefix := range p.AllowedIPs.Prefixes() {
			line("allowed_ip", prefix.String())
		}
	}
	return b.String()
}

// parseListenPort extracts the live listen_port from a wireguard-go IpcGet
// dump. Missing, malformed, out-of-range, or zero values yield 0 (unknown).
func parseListenPort(get string) int {
	for _, line := range strings.Split(get, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || k != "listen_port" {
			continue
		}
		port, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || port <= 0 || port > 65535 {
			return 0
		}
		return port
	}
	return 0
}

// uapiPeerUpdates renders the incremental wireguard-go UAPI text for changing
// the peer set from existingHex to peers. It mirrors UAPIFromConfig's hex key
// encoding, but omits device-level lines (private_key/listen_port) and peer
// endpoint/keepalive state. Existing keys absent from peers are removed first;
// every desired peer gets its allowed-ips replaced atomically.
//
// Precondition: the device must already have been configured and brought Up
// (so private_key/listen_port live in the device). wireguard-go's IpcSet
// accepts peer-only updates in that state; adding a brand-new peer still works
// because creation only needs the public_key line plus its peer attributes.
func uapiPeerUpdates(existingHex []string, peers []config.Peer) string {
	var b strings.Builder
	line := func(k, v string) {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(v)
		b.WriteString("\n")
	}
	desired := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		desired[strings.ToLower(hex.EncodeToString(p.PublicKey.Bytes()))] = struct{}{}
	}
	removed := make(map[string]struct{}, len(existingHex))
	for _, old := range existingHex {
		key := strings.ToLower(old)
		if _, wanted := desired[key]; wanted {
			continue
		}
		if _, dup := removed[key]; dup {
			continue
		}
		removed[key] = struct{}{}
		line("public_key", old)
		line("remove", "true")
	}
	for _, p := range peers {
		line("public_key", hex.EncodeToString(p.PublicKey.Bytes()))
		line("replace_allowed_ips", "true")
		for _, prefix := range p.AllowedIPs.Prefixes() {
			line("allowed_ip", prefix.String())
		}
	}
	return b.String()
}

// DerivePublicKey returns the curve25519 public key for sk, base64 encoded the
// way the config format writes keys.
func DerivePublicKey(sk config.Key) (config.Key, error) {
	pub, err := curve25519.X25519(sk.Bytes(), curve25519.Basepoint)
	if err != nil {
		return config.Key{}, err
	}
	var out config.Key
	if err := out.UnmarshalText([]byte(base64.StdEncoding.EncodeToString(pub))); err != nil {
		return config.Key{}, err
	}
	return out, nil
}

// AllowedIPs returns the union of every peer's AllowedIPs, i.e. the destination
// CIDRs that must go through the tunnel.
func AllowedIPs(conf *config.Config) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range conf.Peers {
		out = append(out, p.AllowedIPs.Prefixes()...)
	}
	return out
}
