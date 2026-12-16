//go:build linux

package wg

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"woobeat/internal/config"
	"woobeat/internal/dns"
)

const ipForwardPath = "/proc/sys/net/ipv4/ip_forward"

// BringUpServer starts a Linux kernel-carrier egress node: WireGuard interface,
// IPv4 forwarding, server nftables table, and the authoritative tunnel DNS.
func BringUpServer(conf *config.Config, audit io.Writer) (*ServerTunnel, error) {
	if err := validateServerMode(conf); err != nil {
		return nil, err
	}
	if conf.Carrier != config.CarrierKernel {
		return nil, fmt.Errorf("%w: server mode requires carrier kernel (got %q)", ErrUnsupportedCarrier, conf.Carrier)
	}
	if conf.Server == nil {
		return nil, fmt.Errorf("server mode: missing server settings")
	}
	if strings.TrimSpace(conf.Server.Egress) == "" {
		return nil, fmt.Errorf("server mode: server egress interface is required")
	}
	if len(conf.Addresses.Prefixes()) == 0 {
		return nil, fmt.Errorf("config has no [Interface] Address")
	}
	if os.Geteuid() != 0 {
		return nil, ErrNeedsRoot
	}

	kc, err := openKernelCarrier(serverInterfaceName, conf, 0, audit)
	if err != nil {
		return nil, err
	}
	t := &ServerTunnel{
		iface:      kc.Name(),
		conf:       conf,
		carrier:    kc,
		peers:      len(conf.Peers),
		egress:     conf.Server.Egress,
		listenPort: int(conf.ListenPort),
	}

	cur, err := readIPForward()
	if err != nil {
		_ = kc.Close()
		return nil, err
	}
	if cur != 0 && cur != 1 {
		_ = kc.Close()
		return nil, fmt.Errorf("unexpected %s value %d (want 0 or 1)", ipForwardPath, cur)
	}
	writeVal, record := decideIPForward(cur)
	if writeVal != nil {
		if audit != nil {
			fmt.Fprintf(audit, "sysctl: %s %d -> %d\n", ipForwardPath, cur, *writeVal)
		}
		if err := writeIPForward(*writeVal); err != nil {
			_ = kc.Close()
			return nil, err
		}
	}
	t.origIPForward = record

	if err := applyServerNFT(conf, audit); err != nil {
		return nil, errors.Join(err, restoreIPForward(record), kc.Close())
	}

	firstAddr := conf.Addresses.Prefixes()[0].Addr().Unmap()
	listen := firstAddr.String() + ":53"
	authSrv, err := dns.NewAuthoritativeServer(dns.AuthoritativeOptions{
		Listen:         listen,
		Suffix:         conf.Server.DNSSuffix,
		Records:        dns.AuthoritativeRecords(conf),
		Upstreams:      conf.Server.UpstreamDNS,
		AllowedSources: serverAllowedSources(conf),
	})
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("start authoritative dns on %s: %w", listen, err),
			deleteServerNFTTable(),
			kc.Close(),
			restoreIPForward(record),
		)
	}
	t.dnsCloser = authSrv
	t.closeFn = t.closeLinux
	return t, nil
}

func serverAllowedSources(conf *config.Config) []netip.Prefix {
	var out []netip.Prefix
	if conf == nil {
		return out
	}
	for _, p := range conf.Peers {
		for _, prefix := range p.AllowedIPs.Prefixes() {
			out = append(out, normalizeServerPrefix(prefix).Masked())
		}
	}
	return out
}

func readIPForward() (int, error) {
	b, err := os.ReadFile(ipForwardPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", ipForwardPath, err)
	}
	s := strings.TrimSpace(string(b))
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", ipForwardPath, s, err)
	}
	return v, nil
}

func restoreIPForward(record *int) error {
	if record == nil {
		return nil
	}
	return writeIPForward(*record)
}

func applyServerNFT(conf *config.Config, audit io.Writer) error {
	// Delete any stale table first so server bring-up is idempotent.
	_ = exec.Command("nft", "delete", "table", "inet", ServerNFTTableName).Run()
	script := serverNftScript(conf)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w (stderr: %s)", err, strings.TrimSpace(stderr.String()))
	}
	if audit != nil {
		fmt.Fprintf(audit, "nft: loaded table inet %s (%d rules)\n", ServerNFTTableName, countServerNFTRules(script))
	}
	return nil
}

func countServerNFTRules(script string) int {
	n := 0
	for _, line := range strings.Split(script, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || s == "}" || strings.HasSuffix(s, "{") || strings.HasPrefix(s, "type ") {
			continue
		}
		n++
	}
	return n
}

func deleteServerNFTTable() error {
	cmd := exec.Command("nft", "delete", "table", "inet", ServerNFTTableName)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "does not exist") {
			return nil
		}
		return fmt.Errorf("nft delete table inet %s: %w (stderr: %s)", ServerNFTTableName, err, msg)
	}
	return nil
}

func (t *ServerTunnel) closeLinux() error {
	var errs []error
	if err := deleteServerNFTTable(); err != nil {
		errs = append(errs, err)
	}
	if t.origIPForward != nil {
		if err := writeIPForward(*t.origIPForward); err != nil {
			errs = append(errs, err)
		}
		t.origIPForward = nil
	}
	if t.carrier != nil {
		if err := t.carrier.Close(); err != nil {
			errs = append(errs, err)
		}
		t.carrier = nil
	}
	return errors.Join(errs...)
}
