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

type userspaceCarrier struct {
	name string
	tdev tun.Device
	dev  *Device
}

func newUserspaceCarrier(name string, tdev tun.Device, dev *Device) *userspaceCarrier {
	return &userspaceCarrier{name: name, tdev: tdev, dev: dev}
}

func (u *userspaceCarrier) Name() string { return u.name }

func (u *userspaceCarrier) Kind() config.Carrier { return config.CarrierUserspace }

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

func normalizeUserspacePublicKey(s string) string {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != 32 {
		return s
	}
	return base64.StdEncoding.EncodeToString(raw)
}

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
	if err := u.dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("userspace carrier update peers: %w", err)
	}
	return nil
}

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
