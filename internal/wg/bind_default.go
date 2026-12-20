//go:build !linux

package wg

import (
	"golang.zx2c4.com/wireguard/conn"

	"woobeat/internal/config"
)

func newBind(_ *config.Config) conn.Bind {
	return conn.NewDefaultBind()
}
