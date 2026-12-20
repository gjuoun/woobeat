//go:build !darwin && !linux

package wg

import (
	"errors"
	"io"
	"net/netip"

	"woobeat/internal/config"
)

var ErrUnsupported = errors.New("labctl: TUN bring-up is implemented for macOS and Linux only in this round")

var ErrNeedsRoot = ErrUnsupported

type Tunnel struct{}

func BringUp(*config.Config, io.Writer) (*Tunnel, error) { return nil, ErrUnsupported }

func (t *Tunnel) Interface() string { return "" }

func (t *Tunnel) Carrier() config.Carrier { return "" }

func (t *Tunnel) RouteCount() int { return 0 }

func (t *Tunnel) ListenPort() int { return 0 }

func (t *Tunnel) EndpointCandidates() []netip.AddrPort { return nil }

func (t *Tunnel) Status() (CarrierStatus, error) { return CarrierStatus{}, ErrUnsupported }

func (t *Tunnel) Close() error { return nil }

func (t *Tunnel) State(string) State { return State{} }

func (t *Tunnel) UpdatePeers([]config.Peer) error { return ErrUnsupported }

func (t *Tunnel) UpdateLocalRecords(map[string]netip.Addr, string) error {
	return ErrUnsupported
}

func CleanupLeftovers(State, io.Writer) error { return ErrUnsupported }
