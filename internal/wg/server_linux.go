//go:build linux

package wg

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"strings"

	"woobeat/internal/config"
	"woobeat/internal/dns"
	"woobeat/internal/wg/routes"
)

const (
	ipForwardPath   = "/proc/sys/net/ipv4/ip_forward"
	ipv6ForwardPath = "/proc/sys/net/ipv6/conf/all/forwarding"
)

func BringUpServer(conf *config.Config, audit io.Writer) (*ServerTunnel, error) {
	if err := validateServerMode(conf); err != nil {
		return nil, err
	}
	switch conf.Carrier {
	case config.CarrierKernel, config.CarrierUserspace:
	default:
		return nil, fmt.Errorf("%w: server mode requires carrier kernel or userspace (got %q)", ErrUnsupportedCarrier, conf.Carrier)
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
	if err := checkServerPreflight(conf, preflightLookPath, preflightStatPath, preflightOpenTun); err != nil {
		return nil, err
	}

	var c Carrier
	switch conf.Carrier {
	case config.CarrierKernel:
		kc, err := openKernelCarrier(serverInterfaceName, conf, 0, audit)
		if err != nil {
			return nil, err
		}
		c = kc
	case config.CarrierUserspace:
		uc, err := openUserspaceLinuxNamed(serverInterfaceName, conf, routes.NewRunner(audit))
		if err != nil {
			return nil, err
		}
		c = uc
	default:
		return nil, fmt.Errorf("%w: server mode requires carrier kernel or userspace (got %q)", ErrUnsupportedCarrier, conf.Carrier)
	}
	t := &ServerTunnel{
		iface:      c.Name(),
		conf:       conf,
		carrier:    c,
		peersList:  append([]config.Peer(nil), conf.Peers...),
		egress:     conf.Server.Egress,
		listenPort: int(conf.ListenPort),
	}

	cur, err := readIPForward()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if cur != 0 && cur != 1 {
		_ = c.Close()
		return nil, fmt.Errorf("unexpected %s value %d (want 0 or 1)", ipForwardPath, cur)
	}
	writeVal, record := decideIPForward(cur)
	if writeVal != nil {
		if audit != nil {
			fmt.Fprintf(audit, "sysctl: %s %d -> %d\n", ipForwardPath, cur, *writeVal)
		}
		if err := writeIPForward(*writeVal); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	t.origIPForward = record

	var recordIPv6 *int
	if confHasIPv6Address(conf) {
		cur6, err := readIPv6Forward()
		if err != nil {
			return nil, errors.Join(err, restoreIPForward(record), c.Close())
		}
		if cur6 != 0 && cur6 != 1 {
			return nil, errors.Join(
				fmt.Errorf("unexpected %s value %d (want 0 or 1)", ipv6ForwardPath, cur6),
				restoreIPForward(record),
				c.Close(),
			)
		}
		write6, rec6 := decideIPv6Forward(cur6)
		if write6 != nil {
			if audit != nil {
				fmt.Fprintf(audit, "sysctl: %s %d -> %d\n", ipv6ForwardPath, cur6, *write6)
			}
			if err := writeIPv6Forward(*write6); err != nil {
				return nil, errors.Join(err, restoreIPForward(record), c.Close())
			}
		}
		recordIPv6 = rec6
		t.origIPv6Forward = recordIPv6
	}

	model := collectServerNFTModel(conf, conf.Peers)
	if err := applyServerNFTForModel(model, audit); err != nil {
		return nil, errors.Join(err, restoreIPForward(record), restoreIPv6Forward(recordIPv6), c.Close())
	}
	t.appliedNFTSig = serverNftSignatureForModel(model)

	listen := serverDNSListenAddr(conf)
	authSrv, err := dns.NewAuthoritativeServer(dns.AuthoritativeOptions{
		Listen:         listen,
		Suffix:         conf.Server.DNSSuffix,
		Records:        dns.AuthoritativeRecordsFromPeers(conf.Peers),
		Upstreams:      conf.Server.UpstreamDNS,
		AllowedSources: dns.SourcesFromPeers(conf.Peers),
	})
	if err != nil {
		return nil, errors.Join(
			fmt.Errorf("start authoritative dns on %s: %w", listen, err),
			deleteServerNFTTable(),
			c.Close(),
			restoreIPForward(record),
			restoreIPv6Forward(recordIPv6),
		)
	}
	t.dnsServer = authSrv
	t.dnsCloser = authSrv
	t.closeFn = t.closeLinux
	return t, nil
}

type serverPeerUpdater interface {
	UpdatePeers(peers []config.Peer) error
}

var (
	applyServerNFTForPeersFn = applyServerNFTForModelFn
	updateServerDNSPeersFn   = updateServerDNSPeers
)

func carrierUpdatePeers(c Carrier, peers []config.Peer) error {
	if c == nil {
		return errors.New("carrier not initialized")
	}
	u, ok := c.(serverPeerUpdater)
	if !ok {
		return fmt.Errorf("carrier %s does not support peer updates", c.Kind())
	}
	return u.UpdatePeers(peers)
}

func updateServerDNSPeers(s *dns.AuthoritativeServer, peers []config.Peer) {
	if s == nil {
		return
	}
	s.Update(dns.AuthoritativeRecordsFromPeers(peers), dns.SourcesFromPeers(peers))
}

func (t *ServerTunnel) UpdatePeers(peers []config.Peer) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	next := append([]config.Peer(nil), peers...)
	if t.carrier != nil && reflect.DeepEqual(t.peersList, next) {
		return nil
	}
	if err := carrierUpdatePeers(t.carrier, next); err != nil {
		return fmt.Errorf("update server peers: carrier: %w", err)
	}
	model := collectServerNFTModel(t.conf, next)
	if sig := serverNftSignatureForModel(model); sig != t.appliedNFTSig {
		if err := applyServerNFTForPeersFn(model, nil); err != nil {
			return fmt.Errorf("update server peers: nft: %w", err)
		}
		t.appliedNFTSig = sig
	}
	updateServerDNSPeersFn(t.dnsServer, next)
	t.peersList = next
	return nil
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

func serverDNSListenAddr(conf *config.Config) string {
	firstAddr := conf.Addresses.Prefixes()[0].Addr().Unmap()
	return net.JoinHostPort(firstAddr.String(), "53")
}

func readIPv6Forward() (int, error) {
	b, err := os.ReadFile(ipv6ForwardPath)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", ipv6ForwardPath, err)
	}
	s := strings.TrimSpace(string(b))
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("parse %s %q: %w", ipv6ForwardPath, s, err)
	}
	return v, nil
}

func restoreIPv6Forward(record *int) error {
	if record == nil {
		return nil
	}
	return writeIPv6Forward(*record)
}

func applyServerNFTForModelFn(model serverNFTModel, audit io.Writer) error {
	return applyServerNFTForModel(model, audit)
}

func runNFTScript(script string) (string, error) {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	return strings.TrimSpace(stderr.String()), err
}

func applyServerNFTForModel(model serverNFTModel, audit io.Writer) error {
	script := serverNftScriptForModel(model)
	combined := "delete table inet " + ServerNFTTableName + "\n" + script
	stderr, err := runNFTScript(combined)
	if err != nil && nftTableMissing(stderr) {
		stderr, err = runNFTScript(script)
	}
	if err != nil {
		return fmt.Errorf("nft apply failed: %w (stderr: %s)", err, stderr)
	}
	if audit != nil {
		fmt.Fprintf(audit, "nft: loaded table inet %s (%d rules)\n", ServerNFTTableName, countServerNFTRules(script))
	}
	return nil
}

func nftTableMissing(stderr string) bool {
	return strings.Contains(stderr, "No such file or directory") ||
		strings.Contains(stderr, "does not exist") ||
		strings.Contains(stderr, "did you mean table")
}

func countServerNFTRules(script string) int {
	n := 0
	inSet := false
	for _, line := range strings.Split(script, "\n") {
		s := strings.TrimSpace(line)
		if inSet {
			if s == "}" {
				inSet = false
			}
			continue
		}
		if strings.HasPrefix(s, "set ") && strings.HasSuffix(s, "{") {
			n++
			inSet = true
			continue
		}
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
	if t.origIPv6Forward != nil {
		if *t.origIPv6Forward == 0 {
			if err := writeIPv6Forward(*t.origIPv6Forward); err != nil {
				errs = append(errs, err)
			}
		}
		t.origIPv6Forward = nil
	}
	if t.carrier != nil {
		if err := t.carrier.Close(); err != nil {
			errs = append(errs, err)
		}
		t.carrier = nil
	}
	return errors.Join(errs...)
}
