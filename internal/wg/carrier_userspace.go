package wg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"woobeat/internal/config"
)

// userspaceCarrier adapts the embedded wireguard-go Device + TUN to Carrier.
type userspaceCarrier struct {
	name string
	tdev tun.Device
	dev  *Device
}

func newUserspaceCarrier(name string, tdev tun.Device, dev *Device) *userspaceCarrier {
	return &userspaceCarrier{name: name, tdev: tdev, dev: dev}
}

// Name returns the interface name.
func (u *userspaceCarrier) Name() string { return u.name }

// Kind reports that this carrier is the embedded userspace wireguard-go device.
func (u *userspaceCarrier) Kind() config.Carrier { return config.CarrierUserspace }

// Status returns the listen port, RX overflow count, and peer stats parsed from the device's IpcGet dump.
func (u *userspaceCarrier) Status() (CarrierStatus, error) {
	st := CarrierStatus{
		Interface: u.name,
		Carrier:   config.CarrierUserspace,
	}
	if u.dev == nil {
		return st, nil
	}
	st.RXOverflows = u.dev.RXQueueOverflows()
	raw, err := u.dev.IpcGet()
	if err != nil {
		return st, err
	}
	st.ListenPort, st.Peers = parseUserspaceStatus(raw)
	return st, nil
}

// parseUserspaceStatus parses a wireguard-go IpcGet dump into the live listen
// port and per-peer stats. The endpoint= line is emitted by wireguard-go only
// when the peer has an endpoint; its absence leaves PeerStats.Endpoint empty,
// matching wireguard-go's rendering.
func parseUserspaceStatus(raw string) (int, []PeerStats) {
	var peers []PeerStats
	var cur *PeerStats
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			peers = append(peers, PeerStats{PublicKey: normalizeUserspacePublicKey(v)})
			cur = &peers[len(peers)-1]
		case "last_handshake_time_sec":
			if cur != nil {
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
					cur.LastHandshake = time.Unix(sec, 0)
				}
			}
		case "tx_bytes":
			if cur != nil {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					cur.TransmitBytes = n
				}
			}
		case "rx_bytes":
			if cur != nil {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					cur.ReceiveBytes = n
				}
			}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = strings.TrimSpace(v)
			}
		}
	}
	return parseListenPort(raw), peers
}

// normalizeUserspacePublicKey converts the hex key rendered by wireguard-go
// IpcGet into the base64 form config.Key.String uses (the same form the
// kernel carrier reports), so callers matching peers by public key see
// identical keys. Unknown or malformed values are returned unchanged.
func normalizeUserspacePublicKey(s string) string {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != 32 {
		return s
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// UpdatePeers adds, updates, and removes peers through the UAPI without restarting the device.
func (u *userspaceCarrier) UpdatePeers(peers []config.Peer) error {
	if u.dev == nil {
		return fmt.Errorf("userspace carrier: device is closed")
	}
	raw, err := u.dev.IpcGet()
	if err != nil {
		return fmt.Errorf("userspace carrier ipc get: %w", err)
	}
	var existing []string
	for rem := raw; rem != ""; {
		var ln string
		ln, rem, _ = strings.Cut(rem, "\n")
		k, v, ok := strings.Cut(ln, "=")
		if ok && k == "public_key" {
			existing = append(existing, v)
		}
	}
	uapi := uapiPeerUpdates(existing, peers)
	if uapi == "" {
		return nil
	}
	// The device is already Up with private_key/listen_port installed by New
	// (UAPIFromConfig), so wireguard-go accepts this peer-only update.
	if err := u.dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("userspace carrier update peers: %w", err)
	}
	return nil
}

// Close brings the WireGuard device down, closes it, and closes the underlying TUN device.
func (u *userspaceCarrier) Close() error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if u.dev != nil {
		keep(u.dev.Down())
		u.dev.Close()
		u.dev = nil
	}
	if u.tdev != nil {
		keep(u.tdev.Close())
		u.tdev = nil
	}
	return firstErr
}
