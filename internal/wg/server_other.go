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
	return nil, fmt.Errorf("%w: server bring-up is only implemented on Linux", ErrUnsupportedServer)
}
