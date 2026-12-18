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
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
)

// Device is an embedded wireguard-go device bound to a TUN interface.
type Device struct {
	conf *config.Config
	tun  tun.Device
	dev  *device.Device
	// bind retains the newBind handle passed to device.NewDevice (the
	// concrete *linuxBind on Linux) so carrier observability can reach
	// bind-side getters such as RXQueueOverflows.
	bind conn.Bind
}

// New builds the device and applies conf to it. The TUN interface itself is
// created by the caller (see internal/wg/tun_*.go), which keeps this
// constructor usable from tests with an in-memory TUN.
func New(conf *config.Config, tdev tun.Device) (*Device, error) {
	bind := newBind(conf)
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelError, "wg: "))
	if err := dev.IpcSet(UAPIFromConfig(conf)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("apply config: %w", err)
	}
	return &Device{conf: conf, tun: tdev, dev: dev, bind: bind}, nil
}

// Up starts the device: bind opens and peers begin handshaking.
func (d *Device) Up() error { return d.dev.Up() }

// Down stops the device without closing it.
func (d *Device) Down() error { return d.dev.Down() }

// Close releases the device goroutines and the bind.
func (d *Device) Close() { d.dev.Close() }

// RXQueueOverflows reports how many datagrams the kernel dropped because the
// bind's receive queue was full (SO_RXQ_OVFL). On Linux the retained bind is a
// *linuxBind, so its RXQueueOverflows getter is surfaced unchanged; binds or
// platforms without overflow telemetry (e.g. the darwin default bind) return 0.
func (d *Device) RXQueueOverflows() uint64 {
	if d == nil {
		return 0
	}
	b, ok := d.bind.(interface{ RXQueueOverflows() uint64 })
	if !ok {
		return 0
	}
	return b.RXQueueOverflows()
}

// IpcGet returns the wireguard-go UAPI state dump (peer handshake counters,
// transfer totals, allowed IPs).
func (d *Device) IpcGet() (string, error) { return d.dev.IpcGet() }

// IpcSet applies one UAPI "set" operation to the running device.
func (d *Device) IpcSet(uapi string) error { return d.dev.IpcSet(uapi) }

// Key returns the device private key.
func (d *Device) Key() config.Key { return d.conf.PrivateKey }

// uapiBuilder renders wireguard-go UAPI text into a single byte buffer.
// Pre-sizing and appending hex/int/prefix text directly avoids the per-line
// temporary strings of strings.Builder + hex.EncodeToString + strconv.Itoa +
// prefix.String, and ranging PrefixList keeps the config type's clone-free path.
type uapiBuilder struct {
	buf []byte
}

func newUAPIBuilder(conf *config.Config) *uapiBuilder {
	n := 256
	for _, p := range conf.Peers {
		n += 96 // public_key + replace_allowed_ips
		if p.PresharedKey != nil {
			n += 80
		}
		if !p.Endpoint.IsZero() {
			n += 80
		}
		n += p.AllowedIPs.Len() * 48
	}
	return &uapiBuilder{buf: make([]byte, 0, n)}
}

func (b *uapiBuilder) str(k, v string) {
	b.buf = append(b.buf, k...)
	b.buf = append(b.buf, '=')
	b.buf = append(b.buf, v...)
	b.buf = append(b.buf, '\n')
}

func (b *uapiBuilder) integer(k string, v int) {
	b.buf = append(b.buf, k...)
	b.buf = append(b.buf, '=')
	b.buf = strconv.AppendInt(b.buf, int64(v), 10)
	b.buf = append(b.buf, '\n')
}

func (b *uapiBuilder) key(k string, key config.Key) {
	b.buf = append(b.buf, k...)
	b.buf = append(b.buf, '=')
	raw := key.Bytes()
	var tmp [64]byte
	if len(raw)*2 <= len(tmp) {
		n := hex.Encode(tmp[:], raw)
		b.buf = append(b.buf, tmp[:n]...)
	} else {
		b.buf = append(b.buf, []byte(hex.EncodeToString(raw))...)
	}
	b.buf = append(b.buf, '\n')
}

func (b *uapiBuilder) endpoint(k, host string, port uint16) {
	b.buf = append(b.buf, k...)
	b.buf = append(b.buf, '=')
	if strings.IndexByte(host, ':') >= 0 {
		b.buf = append(b.buf, '[')
		b.buf = append(b.buf, host...)
		b.buf = append(b.buf, ']')
	} else {
		b.buf = append(b.buf, host...)
	}
	b.buf = append(b.buf, ':')
	b.buf = strconv.AppendUint(b.buf, uint64(port), 10)
	b.buf = append(b.buf, '\n')
}

func (b *uapiBuilder) prefix(k string, p netip.Prefix) {
	b.buf = append(b.buf, k...)
	b.buf = append(b.buf, '=')
	b.buf = p.AppendTo(b.buf)
	b.buf = append(b.buf, '\n')
}

// String returns the accumulated UAPI text.
func (b *uapiBuilder) String() string { return string(b.buf) }

// UAPIFromConfig renders conf as the UAPI text IpcSet consumes.
//
// wireguard-go's IpcSet expects the kernel UAPI dialect, where keys are hex: the
// base64 keys in the YAML config have to be decoded first.
func UAPIFromConfig(conf *config.Config) string {
	b := newUAPIBuilder(conf)
	b.key("private_key", conf.PrivateKey)
	if conf.ListenPort != 0 {
		b.integer("listen_port", int(conf.ListenPort))
	}
	b.str("replace_peers", "true")
	for _, p := range conf.Peers {
		b.key("public_key", p.PublicKey)
		if p.PresharedKey != nil {
			b.key("preshared_key", *p.PresharedKey)
		}
		if !p.Endpoint.IsZero() {
			b.endpoint("endpoint", p.Endpoint.Host, p.Endpoint.Port.Uint16())
		}
		if p.PersistentKeepalive > 0 {
			b.integer("persistent_keepalive_interval", p.PersistentKeepalive.Seconds())
		}
		b.str("replace_allowed_ips", "true")
		for _, prefix := range p.AllowedIPs {
			b.prefix("allowed_ip", prefix)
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
// keepalive state. A peer with a non-zero Endpoint gets an endpoint line in
// the same format as UAPIFromConfig; a zero Endpoint emits no line, leaving
// any existing endpoint untouched (the same zero-endpoint semantics as the
// initial config). Existing keys absent from peers are removed first; every
// desired peer gets its allowed-ips replaced atomically.
//
// Precondition: the device must already have been configured and brought Up
// (so private_key/listen_port live in the device). wireguard-go's IpcSet
// accepts peer-only updates in that state; adding a brand-new peer still works
// because creation only needs the public_key line plus its peer attributes.
func uapiPeerUpdates(existingHex []string, peers []config.Peer) string {
	n := 128
	for _, old := range existingHex {
		n += len(old) + 32
	}
	for _, p := range peers {
		n += 96
		if !p.Endpoint.IsZero() {
			n += 80
		}
		n += p.AllowedIPs.Len() * 48
	}
	b := &uapiBuilder{buf: make([]byte, 0, n)}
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
		b.str("public_key", old)
		b.str("remove", "true")
	}
	for _, p := range peers {
		b.key("public_key", p.PublicKey)
		if !p.Endpoint.IsZero() {
			b.endpoint("endpoint", p.Endpoint.Host, p.Endpoint.Port.Uint16())
		}
		b.str("replace_allowed_ips", "true")
		for _, prefix := range p.AllowedIPs {
			b.prefix("allowed_ip", prefix)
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
	n := 0
	for _, p := range conf.Peers {
		n += p.AllowedIPs.Len()
	}
	if n == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, n)
	for _, p := range conf.Peers {
		out = append(out, []netip.Prefix(p.AllowedIPs)...)
	}
	return out
}
