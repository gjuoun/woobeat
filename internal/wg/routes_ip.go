package wg

import (
	"errors"
	"fmt"
	"net/netip"
)

func (r *Runner) SetIPAddress(iface string, addr netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("interface address %s: invalid prefix", addr)
	}
	if addr.Addr().Is4() {
		return r.exec("ip", "address", "add", addr.String(), "dev", iface)
	}
	if addr.Addr().Is6() {
		return r.exec("ip", "-6", "addr", "add", addr.String(), "dev", iface)
	}
	return fmt.Errorf("interface address %s: unsupported address family", addr)
}

func (r *Runner) LinkUp(iface string) error {
	return r.exec("ip", "link", "set", "dev", iface, "up")
}

func (r *Runner) AddIPRoute(iface string, prefix netip.Prefix) error {
	p := prefix.Masked()
	if !p.IsValid() {
		return fmt.Errorf("route %s: invalid prefix", prefix)
	}
	if p.Addr().Is4() {
		return r.exec("ip", "route", "add", p.String(), "dev", iface)
	}
	if p.Addr().Is6() {
		return r.exec("ip", "-6", "route", "add", p.String(), "dev", iface)
	}
	return fmt.Errorf("route %s: unsupported address family", p)
}

func (r *Runner) DeleteIPRoute(iface string, prefix netip.Prefix) error {
	p := prefix.Masked()
	if !p.IsValid() {
		return fmt.Errorf("route %s: invalid prefix", prefix)
	}
	if p.Addr().Is4() {
		return r.exec("ip", "route", "del", p.String(), "dev", iface)
	}
	if p.Addr().Is6() {
		return r.exec("ip", "-6", "route", "del", p.String(), "dev", iface)
	}
	return fmt.Errorf("route %s: unsupported address family", p)
}

func (r *Runner) DeleteLink(iface string) error {
	return r.exec("ip", "link", "del", "dev", iface)
}

func (r *Runner) FlushIPRouteTable(table int) error {
	t := fmt.Sprintf("%d", table)
	v4Err := r.exec("ip", "route", "flush", "table", t)
	v6Err := r.exec("ip", "-6", "route", "flush", "table", t)
	return errors.Join(v4Err, v6Err)
}
