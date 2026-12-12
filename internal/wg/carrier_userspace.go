package wg

import (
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

func (u *userspaceCarrier) Name() string         { return u.name }
func (u *userspaceCarrier) Kind() config.Carrier { return config.CarrierUserspace }

func (u *userspaceCarrier) Status() (CarrierStatus, error) {
	st := CarrierStatus{
		Interface: u.name,
		Carrier:   config.CarrierUserspace,
	}
	if u.dev == nil {
		return st, nil
	}
	raw, err := u.dev.IpcGet()
	if err != nil {
		return st, err
	}
	var cur *PeerStats
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			st.Peers = append(st.Peers, PeerStats{PublicKey: v})
			cur = &st.Peers[len(st.Peers)-1]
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
		}
	}
	return st, nil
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
