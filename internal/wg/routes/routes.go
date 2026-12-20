package routes

import (
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strings"
)

type Commander func(name string, args ...string) error

type CommanderStdin func(name string, stdin string, args ...string) error

type Runner struct {
	Out      io.Writer
	Run      Commander
	RunStdin CommanderStdin
}

func NewRunner(out io.Writer) *Runner {
	return &Runner{
		Out: out,
		Run: func(name string, args ...string) error {
			cmd := exec.Command(name, args...)
			cmd.Stdout = out
			cmd.Stderr = out
			return cmd.Run()
		},
		RunStdin: func(name string, stdin string, args ...string) error {
			cmd := exec.Command(name, args...)
			cmd.Stdin = strings.NewReader(stdin)
			cmd.Stdout = out
			cmd.Stderr = out
			return cmd.Run()
		},
	}
}

func (r *Runner) Exec(name string, args ...string) error {
	if r.Out != nil {
		fmt.Fprintf(r.Out, "run: %s %s\n", name, strings.Join(args, " "))
	}
	if r.Run == nil {
		return nil
	}
	if err := r.Run(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (r *Runner) ExecStdin(name string, stdin string, args ...string) error {
	if r.Out != nil {
		fmt.Fprintf(r.Out, "run: %s %s\n", name, strings.Join(args, " "))
	}
	if r.RunStdin != nil {
		if err := r.RunStdin(name, stdin, args...); err != nil {
			return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return nil
	}
	if r.Run == nil {
		return nil
	}
	if err := r.Run(name, args...); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (r *Runner) SetAddress(iface string, addr netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("interface address %s: invalid address", addr)
	}
	ip := addr.Addr()
	if ip.Is4() {
		a := ip.String()
		return r.Exec("ifconfig", iface, "inet", a, a, "netmask", netmaskHex(addr.Bits()), "up")
	}
	if ip.Is6() {
		return r.Exec("ifconfig", iface, "inet6", ifconfigIPv6Address(addr), "up")
	}
	return fmt.Errorf("interface address %s: unsupported address family", addr)
}

func ifconfigIPv6Address(addr netip.Prefix) string {
	a := addr.Addr().WithZone("").String()
	if addr.Bits() == 0 {
		return a
	}
	return fmt.Sprintf("%s/%d", a, addr.Bits())
}

func (r *Runner) AddRoute(iface string, prefix netip.Prefix) error {
	return r.Exec("route", routeArgs("add", iface, prefix)...)
}

func (r *Runner) DeleteRoute(iface string, prefix netip.Prefix) error {
	return r.Exec("route", routeArgs("delete", "", prefix)...)
}

func routeArgs(op, iface string, prefix netip.Prefix) []string {
	p := prefix.Masked()
	args := []string{"-n", op}
	if p.Addr().Is6() {
		args = append(args, "-inet6", "-net", p.String())
	} else {
		args = append(args, "-net", p.Addr().String(), "-netmask", netmaskDotted(p.Bits()))
	}
	if iface != "" {
		args = append(args, "-interface", iface)
	}
	return args
}

func netmaskHex(bits int) string {
	return fmt.Sprintf("0x%08x", mask32(bits))
}

func netmaskDotted(bits int) string {
	m := mask32(bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m))
}

func IsRouteExists(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "File exists") || strings.Contains(msg, "EEXIST")
}

func mask32(bits int) uint32 {
	if bits <= 0 {
		return 0
	}
	if bits >= 32 {
		return 0xffffffff
	}
	return ^uint32(0) << (32 - bits)
}
