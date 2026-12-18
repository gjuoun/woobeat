//go:build !darwin && !linux

package wg

import (
	"errors"
	"io"
	"net/netip"

	"woobeat/internal/config"
)

// ErrUnsupported reports that this build has no TUN bring-up for the platform.
// macOS (tun_darwin.go) and Linux (tun_linux.go) are implemented this round;
// everything else still compiles and fails loudly here. See docs/rules.md.
var ErrUnsupported = errors.New("labctl: TUN bring-up is implemented for macOS and Linux only in this round")

// ErrNeedsRoot mirrors the darwin definition so callers compile everywhere.
var ErrNeedsRoot = ErrUnsupported

// Tunnel is a stub on platforms without a TUN implementation.
type Tunnel struct{}

// BringUp always fails on platforms without a TUN implementation.
func BringUp(*config.Config, io.Writer) (*Tunnel, error) { return nil, ErrUnsupported }

// Interface is empty on platforms without a TUN implementation.
func (t *Tunnel) Interface() string { return "" }

// Carrier is empty on platforms without a TUN implementation.
func (t *Tunnel) Carrier() config.Carrier { return "" }

// RouteCount is always zero on platforms without a TUN implementation.
func (t *Tunnel) RouteCount() int { return 0 }

// ListenPort is always zero on platforms without a TUN implementation.
func (t *Tunnel) ListenPort() int { return 0 }

// EndpointCandidates is always nil on platforms without a TUN implementation.
func (t *Tunnel) EndpointCandidates() []netip.AddrPort { return nil }

// Status is unsupported on platforms without a TUN implementation.
func (t *Tunnel) Status() (CarrierStatus, error) { return CarrierStatus{}, ErrUnsupported }

// Close does nothing on platforms without a TUN implementation.
func (t *Tunnel) Close() error { return nil }

// State is the zero value on platforms without a TUN implementation.
func (t *Tunnel) State(string) State { return State{} }

// UpdatePeers is unsupported on platforms without a TUN implementation.
func (t *Tunnel) UpdatePeers([]config.Peer) error { return ErrUnsupported }

// UpdateLocalRecords is unsupported on platforms without a TUN implementation.
func (t *Tunnel) UpdateLocalRecords(map[string]netip.Addr, string) error {
	return ErrUnsupported
}

// CleanupLeftovers is a no-op on unsupported platforms.
func CleanupLeftovers(State, io.Writer) error { return ErrUnsupported }
