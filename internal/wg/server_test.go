package wg

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"woobeat/internal/config"
)

func serverTestConfig(t *testing.T, egress string, peerPrefixes ...string) *config.Config {
	t.Helper()
	priv, _ := genKey(t)
	peers := make([]config.Peer, len(peerPrefixes))
	for i, cidr := range peerPrefixes {
		_, pub := genKey(t)
		peers[i] = config.Peer{
			Name:       fmt.Sprintf("peer%d", i+1),
			PublicKey:  pub,
			AllowedIPs: mustPrefixList(t, cidr),
		}
	}
	return &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.1/24"),
		PrivateKey: priv,
		MTU:        config.DefaultMTU,
		ListenPort: 51820,
		Carrier:    config.CarrierKernel,
		Mode:       config.ModeServer,
		Server: &config.ServerConfig{
			Egress:    egress,
			DNSSuffix: "woobeat",
		},
		Peers: peers,
	}
}

func TestServerNftScript(t *testing.T) {
	for _, egress := range []string{"wg-out", "eth1"} {
		conf := serverTestConfig(t, egress, "10.191.0.2/32")
		script := serverNftScript(conf)
		want := fmt.Sprintf("oifname %q masquerade", egress)
		if !strings.Contains(script, want) {
			t.Errorf("egress %q: script missing %q\n%s", egress, want, script)
		}
		other := "wg-out"
		if egress == other {
			other = "eth1"
		}
		if strings.Contains(script, fmt.Sprintf("oifname %q masquerade", other)) {
			t.Errorf("egress %q: script still contains masquerade for %q\n%s", egress, other, script)
		}
	}

	conf := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32", "10.191.0.4/32")
	script := serverNftScript(conf)
	if !strings.Contains(script, "table inet woobeat_srv {") {
		t.Errorf("script missing server table\n%s", script)
	}
	for _, line := range []string{
		`iifname "woobeat-srv" udp dport 53 accept`,
		`iifname "woobeat-srv" tcp dport 53 accept`,
		`iifname "woobeat-srv" oifname "eth0" ct state established,related accept`,
		`iifname "woobeat-srv" oifname "eth0" accept`,
		`oifname "eth0" masquerade`,
	} {
		if !strings.Contains(script, line) {
			t.Errorf("script missing line %q\n%s", line, script)
		}
	}

	dropLines := 0
	for _, line := range strings.Split(script, "\n") {
		if strings.HasSuffix(strings.TrimSpace(line), " drop") {
			dropLines++
		}
	}
	if dropLines != 6 {
		t.Errorf("isolation drop lines = %d, want 6\n%s", dropLines, script)
	}
	ips := []string{"10.191.0.2/32", "10.191.0.3/32", "10.191.0.4/32"}
	for _, a := range ips {
		for _, b := range ips {
			rule := fmt.Sprintf("ip saddr %s ip daddr %s counter drop", a, b)
			if a == b {
				if strings.Contains(script, rule) {
					t.Errorf("script contains self-isolation rule %q", rule)
				}
				continue
			}
			if !strings.Contains(script, rule) {
				t.Errorf("script missing ordered isolation rule %q\n%s", rule, script)
			}
		}
	}
}

func TestServerNftScriptForPeersDropCounts(t *testing.T) {
	confTwo := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32")
	confThree := serverTestConfig(t, "eth0", "10.191.0.2/32", "10.191.0.3/32", "10.191.0.4/32")

	countDrops := func(script string) int {
		n := 0
		for _, line := range strings.Split(script, "\n") {
			if strings.HasSuffix(strings.TrimSpace(line), " drop") {
				n++
			}
		}
		return n
	}

	twoScript := serverNftScriptForPeers(confThree, confTwo.Peers)
	if got := countDrops(twoScript); got != 2 {
		t.Errorf("2-peer drop lines = %d, want 2\n%s", got, twoScript)
	}
	threeScript := serverNftScriptForPeers(confThree, confThree.Peers)
	if got := countDrops(threeScript); got != 6 {
		t.Errorf("3-peer drop lines = %d, want 6\n%s", got, threeScript)
	}
	emptyScript := serverNftScriptForPeers(confThree, nil)
	if got := countDrops(emptyScript); got != 0 {
		t.Errorf("0-peer drop lines = %d, want 0\n%s", got, emptyScript)
	}
}

func TestServerNftScriptIPv6Isolation(t *testing.T) {
	conf := serverTestConfig(t, "eth0", "fd00::2/128", "fd00::3/128")
	script := serverNftScript(conf)
	for _, rule := range []string{
		"ip6 saddr fd00::2/128 ip6 daddr fd00::3/128 counter drop",
		"ip6 saddr fd00::3/128 ip6 daddr fd00::2/128 counter drop",
	} {
		if !strings.Contains(script, rule) {
			t.Errorf("script missing IPv6 isolation rule %q\n%s", rule, script)
		}
	}
	if strings.Contains(script, "ip6 saddr fd00::2/128 ip6 daddr fd00::2/128 drop") {
		t.Errorf("script contains IPv6 self-isolation rule\n%s", script)
	}
}

func TestServerDecideIPForward(t *testing.T) {
	cases := []struct {
		current    int
		wantWrite  *int
		wantRecord *int
	}{
		{current: 0, wantWrite: intPtr(1), wantRecord: intPtr(0)},
		{current: 1, wantWrite: nil, wantRecord: nil},
		{current: 2, wantWrite: nil, wantRecord: nil},
		{current: -1, wantWrite: nil, wantRecord: nil},
	}
	for _, tc := range cases {
		write, record := decideIPForward(tc.current)
		if !sameIntPtr(write, tc.wantWrite) || !sameIntPtr(record, tc.wantRecord) {
			t.Errorf("decideIPForward(%d) = (%v, %v), want (%v, %v)",
				tc.current, intPtrString(write), intPtrString(record), intPtrString(tc.wantWrite), intPtrString(tc.wantRecord))
		}
	}
}

func TestServerBringUpServerStubOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("server_other stub applies only on non-linux")
	}
	priv, _ := genKey(t)
	clientConf := &config.Config{
		Addresses:  mustAddressList(t, "10.191.0.2/24"),
		PrivateKey: priv,
		Carrier:    config.CarrierKernel,
	}
	_, err := BringUpServer(clientConf, nil)
	if err == nil {
		t.Fatal("BringUpServer(client config) = nil error, want mode error")
	}
	if errors.Is(err, ErrUnsupportedServer) {
		t.Errorf("client config error wraps ErrUnsupportedServer: %v", err)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "mode") {
		t.Errorf("client config error = %q, want mention of mode", err.Error())
	}

	_, err = BringUpServer(serverTestConfig(t, "eth0", "10.191.0.2/32"), nil)
	if !errors.Is(err, ErrUnsupportedServer) {
		t.Errorf("server config error = %v, want wrapping ErrUnsupportedServer", err)
	}
}

func intPtr(v int) *int { return &v }

func sameIntPtr(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func intPtrString(p *int) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprintf("%d", *p)
}
