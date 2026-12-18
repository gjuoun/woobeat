package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"

	"woobeat/internal/config"
	"woobeat/internal/wg"
)

// statusSection is one tunnel's status inputs: the persisted state plus,
// for kernel carriers, the live device peers and listen port read via
// wgctrl. PeerErr records a failed live read so the formatter can say so
// instead of inventing handshake data.
type statusSection struct {
	Label      string
	State      wg.State
	Peers      []wg.PeerStats
	PeerErr    error
	ListenPort int
}

func cmdStatus(args []string) int {
	var sections []statusSection
	if st, err := wg.LoadState(); err == nil {
		sections = append(sections, statusSectionFor("client", st))
	}
	if st, err := wg.LoadServerState(); err == nil {
		sections = append(sections, statusSectionFor("server", st))
	}
	if len(sections) == 0 {
		fmt.Fprintf(os.Stderr, "labctl: status: no state found (client %s, server %s)\n", wg.StatePath, wg.ServerStatePath)
		return 1
	}
	fmt.Print(formatStatus(sections, time.Now(), pidAlive))
	return 0
}

// statusSectionFor builds a section from persisted state, reading the live
// kernel device when the carrier is kernel and the interface is known.
func statusSectionFor(label string, st wg.State) statusSection {
	sec := statusSection{Label: label, State: st}
	if st.Carrier == string(config.CarrierKernel) {
		peers, port, err := kernelDeviceStatus(st.Interface)
		if err != nil {
			sec.PeerErr = err
		} else {
			sec.Peers = peers
			sec.ListenPort = port
		}
	}
	return sec
}

// kernelDeviceStatus reads one kernel WireGuard device via wgctrl.
func kernelDeviceStatus(iface string) ([]wg.PeerStats, int, error) {
	if iface == "" {
		return nil, 0, errors.New("empty interface name")
	}
	client, err := wgctrl.New()
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = client.Close() }()
	dev, err := client.Device(iface)
	if err != nil {
		return nil, 0, err
	}
	peers := make([]wg.PeerStats, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		peers = append(peers, wg.PeerStats{
			PublicKey:     p.PublicKey.String(),
			LastHandshake: p.LastHandshakeTime,
			TransmitBytes: p.TransmitBytes,
			ReceiveBytes:  p.ReceiveBytes,
		})
	}
	return peers, dev.ListenPort, nil
}

// pidAlive reports whether pid currently exists.
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// formatStatus renders one block per section. It is pure: live inputs
// (peers, listen port, pid liveness) arrive through the section values and
// pidAlive, so tests can drive it with synthetic state.
func formatStatus(sections []statusSection, now time.Time, alive func(int) bool) string {
	var b strings.Builder
	for _, sec := range sections {
		st := sec.State
		mode := st.Kind
		if mode == "" {
			mode = sec.Label
		}
		carrier := st.Carrier
		if carrier == "" {
			carrier = "unknown"
		}
		iface := st.Interface
		if iface == "" {
			iface = "unknown"
		}
		port := sec.ListenPort
		if port == 0 {
			port = st.ListenPort
		}
		portStr := "unknown"
		if port != 0 {
			portStr = fmt.Sprintf("%d", port)
		}
		pidStr := "unknown"
		if st.PID > 0 {
			if alive != nil && alive(st.PID) {
				pidStr = "alive"
			} else {
				pidStr = "dead"
			}
		}
		fmt.Fprintf(&b, "%s:\n", sec.Label)
		fmt.Fprintf(&b, "  mode: %s\n", mode)
		fmt.Fprintf(&b, "  interface: %s\n", iface)
		fmt.Fprintf(&b, "  carrier: %s\n", carrier)
		fmt.Fprintf(&b, "  pid: %d (%s)\n", st.PID, pidStr)
		fmt.Fprintf(&b, "  listen-port: %s\n", portStr)
		switch st.Carrier {
		case string(config.CarrierKernel):
			if sec.PeerErr != nil {
				fmt.Fprintf(&b, "  peers: unavailable (%v)\n", sec.PeerErr)
			} else if len(sec.Peers) == 0 {
				fmt.Fprintf(&b, "  peers: none\n")
			} else {
				for _, p := range sec.Peers {
					fmt.Fprintf(&b, "  peer %s: handshake %s, tx %d B, rx %d B\n", p.PublicKey, handshakeAge(now, p.LastHandshake), p.TransmitBytes, p.ReceiveBytes)
				}
			}
		case string(config.CarrierUserspace):
			fmt.Fprint(&b, "  handshake: unavailable (userspace)\n")
		default:
			fmt.Fprint(&b, "  handshake: unavailable (unknown carrier)\n")
		}
	}
	return b.String()
}

// handshakeAge renders a handshake time as an age ("5s ago", "never").
func handshakeAge(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := now.Sub(t)
	if d < 0 {
		d = 0
	}
	return d.Truncate(time.Second).String() + " ago"
}
