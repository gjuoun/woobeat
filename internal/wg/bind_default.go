//go:build !linux

package wg

import (
	"woobeat/internal/config"

	"golang.zx2c4.com/wireguard/conn"
)

func newBind(_ *config.Config) conn.Bind {
	return conn.NewDefaultBind()
}
