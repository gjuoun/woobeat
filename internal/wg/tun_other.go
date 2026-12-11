//go:build !darwin

package wg

import (
	"errors"
	"io"

	"wireguard-lab/internal/config"
)

// ErrUnsupported reports that this build has no TUN bring-up for the platform.
// macOS is the only platform implemented this round; see docs/rules.md.
var ErrUnsupported = errors.New("labctl: TUN bring-up is implemented for macOS only in this round")

// ErrNeedsRoot mirrors the darwin definition so callers compile everywhere.
var ErrNeedsRoot = ErrUnsupported

// Tunnel is a stub on non-darwin platforms.
type Tunnel struct{}

// BringUp always fails on non-darwin platforms.
func BringUp(*config.Config, io.Writer) (*Tunnel, error) { return nil, ErrUnsupported }

// Interface is empty on non-darwin platforms.
func (t *Tunnel) Interface() string { return "" }

// RouteCount is always zero on non-darwin platforms.
func (t *Tunnel) RouteCount() int { return 0 }

// Close does nothing on non-darwin platforms.
func (t *Tunnel) Close() error { return nil }

// State is the zero value on non-darwin platforms.
func (t *Tunnel) State(string) State { return State{} }
