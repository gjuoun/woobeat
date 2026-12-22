//go:build !linux

package wg

import (
	"fmt"
	"io"

	"woobeat/internal/config"
)

func BringUpServer(conf *config.Config, audit io.Writer) (*ServerTunnel, error) {
	if err := validateServerMode(conf); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w: server bring-up is Linux-only (kernel or userspace carrier + nft NAT + ip_forward); darwin srv is unsupported — run the server on Linux, see docs/server.md", ErrUnsupportedServer)
}

func (t *ServerTunnel) UpdatePeers(peers []config.Peer) error {
	return fmt.Errorf("%w: server peer hot-update is only implemented on Linux", ErrUnsupportedServer)
}
