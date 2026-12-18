//go:build !linux

package wg

import (
	"fmt"
	"io"

	"woobeat/internal/config"
)

// BringUpServer rejects non-server configs first, then reports that server
// mode is only implemented on Linux.
func BringUpServer(conf *config.Config, audit io.Writer) (*ServerTunnel, error) {
	if err := validateServerMode(conf); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: server bring-up is Linux-only (kernel carrier + nft NAT + ip_forward); darwin srv is unsupported — run the server on Linux, see docs/server.md", ErrUnsupportedServer)
}

// UpdatePeers is unsupported on non-Linux builds (server bring-up itself is
// Linux-only, so a ServerTunnel never exists here).
func (t *ServerTunnel) UpdatePeers(peers []config.Peer) error {
	return fmt.Errorf("%w: server peer hot-update is only implemented on Linux", ErrUnsupportedServer)
}
