// Package wg routing helpers turn a routing decision into privileged BSD/macOS
// commands. Every command is printed before it runs, so a bring-up is auditable
// from the log alone.
package wg

import (
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strings"
)

// Commander runs one external command. Tests substitute a recorder.
type Commander func(name string, args ...string) error

// CommanderStdin runs one external command with stdin fed from a string
// (e.g. an nft script via "nft -f -"). Tests substitute a recorder that
// captures the script.
type CommanderStdin func(name string, stdin string, args ...string) error

// Runner executes privileged network commands and audits them.
type Runner struct {
	Out      io.Writer
	Run      Commander
	RunStdin CommanderStdin
}

// NewRunner returns a Runner that really executes commands, echoing them to out.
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

func (r *Runner) exec(name string, args ...string) error {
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

// execStdin is exec with stdin fed from stdin (e.g. "nft -f -"). Fakes that
// only set Run still record the invocation (the script is dropped), so
// existing test doubles keep working untouched; production runners set
// RunStdin via NewRunner.
func (r *Runner) execStdin(name string, stdin string, args ...string) error {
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

// SetAddress configures the interface address, the way wg-quick does on macOS:
// for IPv4 the same address is given as the peer destination, and the CIDR
// length becomes a hex netmask, which makes the kernel add the connected
// route. IPv6 uses ifconfig's inet6 family with slash notation (or a bare
// address when no prefix length is encoded: Bits()==0).
func (r *Runner) SetAddress(iface string, addr netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("interface address %s: invalid address", addr)
	}
	ip := addr.Addr()
	if ip.Is4() {
		a := ip.String()
		return r.exec("ifconfig", iface, "inet", a, a, "netmask", netmaskHex(addr.Bits()), "up")
	}
	if ip.Is6() {
		return r.exec("ifconfig", iface, "inet6", ifconfigIPv6Address(addr), "up")
	}
	return fmt.Errorf("interface address %s: unsupported address family", addr)
}

// ifconfigIPv6Address renders the address operand for ifconfig inet6. macOS
// accepts CIDR slash notation for inet6; a prefix with Bits()==0 is treated as
// a bare address without a prefix length instead of emitting "/0".
func ifconfigIPv6Address(addr netip.Prefix) string {
	a := addr.Addr().WithZone("").String()
	if addr.Bits() == 0 {
		return a
	}
	return fmt.Sprintf("%s/%d", a, addr.Bits())
}

// AddRoute sends prefix through iface.
func (r *Runner) AddRoute(iface string, prefix netip.Prefix) error {
	return r.exec("route", routeArgs("add", iface, prefix)...)
}

// DeleteRoute removes the route for prefix. The interface is optional for
// deletion on macOS, so it is left out: a stale route is removable even when
// the interface is already gone.
func (r *Runner) DeleteRoute(iface string, prefix netip.Prefix) error {
	return r.exec("route", routeArgs("delete", "", prefix)...)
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

// netmaskHex renders a prefix length as the hex netmask ifconfig wants, e.g.
// 24 -> 0xffffff00.
func netmaskHex(bits int) string {
	return fmt.Sprintf("0x%08x", mask32(bits))
}

// netmaskDotted renders a prefix length as a dotted netmask, e.g. 24 ->
// 255.255.255.0.
func netmaskDotted(bits int) string {
	m := mask32(bits)
	return fmt.Sprintf("%d.%d.%d.%d", byte(m>>24), byte(m>>16), byte(m>>8), byte(m)) //nolint:gosec // G115: intentional byte split of a 32-bit mask
}

// isRouteExists reports the "route already installed" case, which route(8)
// signals with EEXIST. Treating it as success keeps bring-up idempotent.
func isRouteExists(err error) bool {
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
