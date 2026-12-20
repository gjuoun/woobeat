//go:build linux

package wg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"woobeat/internal/config"
	"woobeat/internal/rules"
)

func TestAppCgroupNameSanitization(t *testing.T) {
	if got := AppCgroupName(config.ProcessName("Google-Chrome")); got != "woobeat-app-google-chrome" {
		t.Errorf("got %q", got)
	}
	if got := AppCgroupName(config.ProcessName("My App")); got != "woobeat-app-my_app" {
		t.Errorf("got %q", got)
	}
}

// capturedStdinExec is one Runner.execStdin invocation recorded by a fake.
type capturedStdinExec struct {
	name  string
	stdin string
	args  []string
}

// observerTestPolicy builds a linuxPolicy whose observer decisions land in
// a fake stdin-capable Runner, with the domain-set existence cache derived
// from eng's plan exactly as startLinuxPolicy does.
func observerTestPolicy(eng *rules.Engine, captured *[]capturedStdinExec) *linuxPolicy {
	return &linuxPolicy{
		engine:     eng,
		domainSets: buildDomainSetExistence(eng.Plan()),
		runner: &Runner{
			RunStdin: func(name string, stdin string, args ...string) error {
				*captured = append(*captured, capturedStdinExec{name: name, stdin: stdin, args: append([]string(nil), args...)})
				return nil
			},
		},
	}
}

func TestOnDNSResolveIPv6FakeCommander(t *testing.T) {
	_, eng := compileIPv6Plan(t, ipv6TestSrc)
	var recorded []capturedStdinExec
	lp := observerTestPolicy(&eng, &recorded)
	lp.onDNSResolve("api.example.com", 0, rules.Route, []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("::ffff:192.0.2.9"),
	}, time.Minute)
	if len(recorded) != 1 {
		t.Fatalf("invocations = %d, want exactly 1 batched exec: %+v", len(recorded), recorded)
	}
	call := recorded[0]
	if call.name != "nft" || strings.Join(call.args, " ") != "-f -" {
		t.Errorf("invocation = %s %v, want nft -f -", call.name, call.args)
	}
	wantV6 := "add element inet woobeat domain_r0_tunnel6 { 2606:4700:4700::1111 timeout 60s }"
	wantV4 := "add element inet woobeat domain_r0_tunnel { 203.0.113.1 timeout 60s, 192.0.2.9 timeout 60s }"
	for _, want := range []string{wantV6, wantV4} {
		if !strings.Contains(call.stdin, want) {
			t.Errorf("stdin script missing %q\n--- stdin ---\n%s", want, call.stdin)
		}
	}
	if strings.Contains(call.stdin, "::ffff:") {
		t.Errorf("4in6 address reached nft un-unmapped:\n%s", call.stdin)
	}
	// Unmatched domain (ruleIdx -1 from decideRoute): observer stays silent.
	recorded = nil
	lp.onDNSResolve("unrelated.example.com", -1, rules.Route, []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
	}, time.Minute)
	if len(recorded) != 0 {
		t.Errorf("ruleIdx -1 produced invocations: %+v", recorded)
	}
}

func TestOnDNSResolveBatchingFamilies(t *testing.T) {
	_, eng := compileIPv6Plan(t, ipv6TestSrc)
	var recorded []capturedStdinExec
	lp := observerTestPolicy(&eng, &recorded)

	// v4-only answer: one exec carrying only the v4 statement.
	lp.onDNSResolve("api.example.com", 0, rules.Route, []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),
	}, time.Minute)
	if len(recorded) != 1 {
		t.Fatalf("v4-only invocations = %d, want 1", len(recorded))
	}
	if !strings.Contains(recorded[0].stdin, "add element inet woobeat domain_r0_tunnel { 203.0.113.7 timeout 60s }") {
		t.Errorf("v4-only stdin missing v4 statement:\n%s", recorded[0].stdin)
	}
	if strings.Contains(recorded[0].stdin, "domain_r0_tunnel6") {
		t.Errorf("v4-only stdin leaked a v6 statement:\n%s", recorded[0].stdin)
	}

	// Rule without a v6 twin set: the v6 statement is gated out (a missing
	// set would fail the whole single-transaction batch), v4 still emits.
	// renderNFTPolicy currently emits both twins for every domain rule, so
	// this cache shape is constructed directly to pin the gating behavior.
	recorded = nil
	lp.domainSets[domainSetKey{ruleIdx: 0, action: config.ActionTunnel}] = domainSetFamilies{v4: true, v6: false}
	lp.onDNSResolve("api.example.com", 0, rules.Route, []netip.Addr{
		netip.MustParseAddr("203.0.113.8"),
		netip.MustParseAddr("2606:4700:4700::2222"),
	}, time.Minute)
	if len(recorded) != 1 {
		t.Fatalf("no-v6-twin invocations = %d, want 1", len(recorded))
	}
	if !strings.Contains(recorded[0].stdin, "domain_r0_tunnel { 203.0.113.8 timeout 60s }") {
		t.Errorf("no-v6-twin stdin missing v4 statement:\n%s", recorded[0].stdin)
	}
	if strings.Contains(recorded[0].stdin, "domain_r0_tunnel6") {
		t.Errorf("no-v6-twin stdin emitted missing v6 set:\n%s", recorded[0].stdin)
	}

	// Direct rule (index 1 in ipv6TestSrc): action derives from the
	// decision, landing in the _direct sets in one exec.
	recorded = nil
	lp2 := observerTestPolicy(&eng, &recorded)
	lp2.onDNSResolve("corp.example.com", 1, rules.Direct, []netip.Addr{
		netip.MustParseAddr("198.51.100.4"),
		netip.MustParseAddr("2001:db8::54"),
	}, time.Minute)
	if len(recorded) != 1 {
		t.Fatalf("direct-rule invocations = %d, want 1", len(recorded))
	}
	for _, want := range []string{
		"add element inet woobeat domain_r1_direct { 198.51.100.4 timeout 60s }",
		"add element inet woobeat domain_r1_direct6 { 2001:db8::54 timeout 60s }",
	} {
		if !strings.Contains(recorded[0].stdin, want) {
			t.Errorf("direct-rule stdin missing %q:\n%s", want, recorded[0].stdin)
		}
	}
}

// fakeProc builds a minimal procfs fixture: a loadavg file whose 5th field
// is lastPID, plus one directory per pid holding a comm file.
func fakeProc(t *testing.T, lastPID int64, comms map[string]string) string {
	t.Helper()
	root := t.TempDir()
	loadavg := "0.01 0.02 0.03 1/234 " + strconv.FormatInt(lastPID, 10) + "\n"
	if err := os.WriteFile(filepath.Join(root, "loadavg"), []byte(loadavg), 0o644); err != nil {
		t.Fatal(err)
	}
	for pid, comm := range comms {
		dir := filepath.Join(root, pid)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestProcLastPID(t *testing.T) {
	root := fakeProc(t, 4242, nil)
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()
	if got := procLastPID(); got != 4242 {
		t.Fatalf("procLastPID = %d, want 4242", got)
	}
	// Missing loadavg must read as -1 so the watcher falls back to scanning.
	if err := os.Remove(filepath.Join(root, "loadavg")); err != nil {
		t.Fatal(err)
	}
	if got := procLastPID(); got != -1 {
		t.Fatalf("procLastPID(no loadavg) = %d, want -1", got)
	}
}

func TestProcWatchStateSkipsStablePID(t *testing.T) {
	root := fakeProc(t, 5000, nil)
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()

	st := procWatchState{lastPID: 5000}
	for i := 0; i < procWatcherMaxIdlePolls; i++ {
		if st.tick() {
			t.Fatalf("tick %d triggered scan with unchanged last_pid", i)
		}
	}
	// Cap reached: next tick forces a rescan even though last_pid is stable.
	if !st.tick() {
		t.Fatal("tick after idle cap did not force rescan")
	}
	if st.tick() {
		t.Fatal("idle counter was not reset after forced rescan")
	}
}

func TestProcWatchStateScansOnPIDChange(t *testing.T) {
	root := fakeProc(t, 5000, nil)
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()

	st := procWatchState{lastPID: 4999}
	if !st.tick() {
		t.Fatal("last_pid change did not trigger scan")
	}
	if st.lastPID != 5000 {
		t.Fatalf("state lastPID = %d, want 5000", st.lastPID)
	}
	// Unreadable loadavg -> scan.
	if err := os.Remove(filepath.Join(root, "loadavg")); err != nil {
		t.Fatal(err)
	}
	if !st.tick() {
		t.Fatal("unreadable loadavg did not trigger scan fallback")
	}
}

func TestScanProcCgroupsAssignsMatchingComm(t *testing.T) {
	root := fakeProc(t, 6000, map[string]string{
		"1234": "chrome",
		"2345": "other",
	})
	cgDir := t.TempDir()
	old := procRoot
	procRoot = root
	defer func() { procRoot = old }()

	lp := &linuxPolicy{appCgroups: map[string]string{"chrome": cgDir}}
	lp.scanProcCgroups()
	data, err := os.ReadFile(filepath.Join(cgDir, "cgroup.procs"))
	if err != nil {
		t.Fatalf("cgroup.procs not written: %v", err)
	}
	if strings.TrimSpace(string(data)) != "1234" {
		t.Fatalf("cgroup.procs = %q, want 1234", strings.TrimSpace(string(data)))
	}
}

func recordRunner(cmds *[]string) *Runner {
	return &Runner{Run: func(name string, args ...string) error {
		*cmds = append(*cmds, name+" "+strings.Join(args, " "))
		return nil
	}}
}

func TestStartLinuxPolicyIPv6Commands(t *testing.T) {
	origApply, origDelete := applyNFTPolicy, deleteNFTPolicyTable
	t.Cleanup(func() {
		applyNFTPolicy = origApply
		deleteNFTPolicyTable = origDelete
	})
	var script string
	applyNFTPolicy = func(s string) error { script = s; return nil }
	deleteNFTPolicyTable = func() error { return nil }

	var cmds []string
	runner := recordRunner(&cmds)
	src := "interface:\n" +
		"  addresses: [fd00::2/64]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"  carrier: kernel\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    allowed-ips: ['::/0']\n"
	cfg, eng := compileIPv6Plan(t, src)
	if !policyNeedsIPv6(cfg) {
		t.Fatal("policyNeedsIPv6(v6 config) = false")
	}
	lp, err := startLinuxPolicy("woobeat", cfg.Addresses[0].Addr(), cfg, &eng, runner, nil)
	if err != nil {
		t.Fatalf("startLinuxPolicy: %v", err)
	}
	wantAdds := []string{
		"ip route replace default dev woobeat table 51820",
		"ip -6 route replace default dev woobeat table 51820",
		"ip rule add pref 5180 fwmark 0x51820 lookup main",
		"ip rule add pref 5181 fwmark 0x51821 lookup 51820",
		"ip rule add pref 5182 fwmark 0x51822 lookup main",
		"ip rule add pref 5183 fwmark 0x51823 lookup 51820",
		"ip rule add pref 5184 lookup main suppress_prefixlength 0",
		"ip rule add pref 5185 lookup 51820",
		"ip -6 rule add pref 5180 fwmark 0x51820 lookup main",
		"ip -6 rule add pref 5181 fwmark 0x51821 lookup 51820",
		"ip -6 rule add pref 5182 fwmark 0x51822 lookup main",
		"ip -6 rule add pref 5183 fwmark 0x51823 lookup 51820",
		"ip -6 rule add pref 5184 lookup main suppress_prefixlength 0",
		"ip -6 rule add pref 5185 lookup 51820",
	}
	if strings.Join(cmds, "\n") != strings.Join(wantAdds, "\n") {
		t.Errorf("start commands =\n%s\nwant =\n%s", strings.Join(cmds, "\n"), strings.Join(wantAdds, "\n"))
	}
	if !strings.Contains(script, "oifname \"woobeat\" ip6 saddr != fd00::2 masquerade") {
		t.Errorf("nft script missing v6 SNAT for socket address\n%s", script)
	}

	if err := lp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(cmds) != len(wantAdds)+14 {
		t.Fatalf("Close produced %d commands, want %d:\n%s", len(cmds)-len(wantAdds), 14, strings.Join(cmds[len(wantAdds):], "\n"))
	}
	tail := cmds[len(wantAdds):]
	if tail[0] != "ip -6 rule del pref 5185 lookup 51820" {
		t.Errorf("first Close command = %q, want v6 pref 5185 delete", tail[0])
	}
	if tail[5] != "ip -6 rule del pref 5180 fwmark 0x51820 lookup main" {
		t.Errorf("sixth Close command = %q, want v6 pref 5180 delete", tail[5])
	}
	if tail[6] != "ip rule del pref 5185 lookup 51820" {
		t.Errorf("seventh Close command = %q, want v4 pref 5185 delete", tail[6])
	}
	if tail[11] != "ip rule del pref 5180 fwmark 0x51820 lookup main" {
		t.Errorf("twelfth Close command = %q, want v4 pref 5180 delete", tail[11])
	}
	if tail[12] != "ip route flush table 51820" || tail[13] != "ip -6 route flush table 51820" {
		t.Errorf("flush commands = %q, want v4 then v6 table 51820 flush", tail[12:])
	}
}

func TestStartLinuxPolicyV4OnlyUnchanged(t *testing.T) {
	origApply, origDelete := applyNFTPolicy, deleteNFTPolicyTable
	t.Cleanup(func() {
		applyNFTPolicy = origApply
		deleteNFTPolicyTable = origDelete
	})
	var script string
	applyNFTPolicy = func(s string) error { script = s; return nil }
	deleteNFTPolicyTable = func() error { return nil }

	var cmds []string
	runner := recordRunner(&cmds)
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n" +
		"  carrier: kernel\n" +
		"peers:\n" +
		"  - public-key: HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n" +
		"    allowed-ips: [0.0.0.0/0]\n"
	cfg, eng := compileIPv6Plan(t, src)
	if policyNeedsIPv6(cfg) {
		t.Fatal("policyNeedsIPv6(v4-only) = true")
	}
	lp, err := startLinuxPolicy("woobeat", cfg.Addresses[0].Addr(), cfg, &eng, runner, nil)
	if err != nil {
		t.Fatalf("startLinuxPolicy: %v", err)
	}
	want := []string{
		"ip route replace default dev woobeat table 51820",
		"ip rule add pref 5180 fwmark 0x51820 lookup main",
		"ip rule add pref 5181 fwmark 0x51821 lookup 51820",
		"ip rule add pref 5182 fwmark 0x51822 lookup main",
		"ip rule add pref 5183 fwmark 0x51823 lookup 51820",
		"ip rule add pref 5184 lookup main suppress_prefixlength 0",
		"ip rule add pref 5185 lookup 51820",
	}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Errorf("v4-only start commands =\n%s\nwant =\n%s", strings.Join(cmds, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range cmds {
		if strings.Contains(c, " -6 ") {
			t.Errorf("v4-only policy emitted v6 command %q", c)
		}
	}
	if strings.Contains(script, "ip6 saddr") {
		t.Errorf("v4-only nft script emitted ip6 SNAT\n%s", script)
	}
	lp.nftLoaded = false
	if err := lp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestPolicyNeedsIPv6AllowedIPs(t *testing.T) {
	v4 := &config.Config{
		Addresses: config.PrefixList{netip.MustParsePrefix("10.191.0.2/24")},
		Peers: []config.Peer{{
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}
	if policyNeedsIPv6(v4) {
		t.Error("policyNeedsIPv6(v4 tunnel + v4 allowed-ips) = true")
	}
	v4AddrV6Allowed := &config.Config{
		Addresses: config.PrefixList{netip.MustParsePrefix("10.191.0.2/24")},
		Peers: []config.Peer{{
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("fd00:191::/64")},
		}},
	}
	if !policyNeedsIPv6(v4AddrV6Allowed) {
		t.Error("policyNeedsIPv6(v6 allowed-ips) = false")
	}
	v6Addr := &config.Config{
		Addresses: config.PrefixList{netip.MustParsePrefix("fd00::2/64")},
		Peers: []config.Peer{{
			AllowedIPs: config.PrefixList{netip.MustParsePrefix("0.0.0.0/0")},
		}},
	}
	if !policyNeedsIPv6(v6Addr) {
		t.Error("policyNeedsIPv6(v6 tunnel address) = false")
	}
}

func TestCleanupPolicyLeftoversIPv6Rules(t *testing.T) {
	orig := cgroupRoot
	t.Cleanup(func() { cgroupRoot = orig })
	cgroupRoot = t.TempDir()

	var cmds []string
	cleanupPolicyLeftovers(recordRunner(&cmds), PolicyRouteTable)
	want := []string{
		"nft delete table inet woobeat",
		"ip -6 rule del pref 5185 lookup 51820",
		"ip -6 rule del pref 5184 lookup main suppress_prefixlength 0",
		"ip -6 rule del pref 5183 fwmark 0x51823 lookup 51820",
		"ip -6 rule del pref 5182 fwmark 0x51822 lookup main",
		"ip -6 rule del pref 5181 fwmark 0x51821 lookup 51820",
		"ip -6 rule del pref 5180 fwmark 0x51820 lookup main",
		"ip rule del pref 5185 lookup 51820",
		"ip rule del pref 5184 lookup main suppress_prefixlength 0",
		"ip rule del pref 5183 fwmark 0x51823 lookup 51820",
		"ip rule del pref 5182 fwmark 0x51822 lookup main",
		"ip rule del pref 5181 fwmark 0x51821 lookup 51820",
		"ip rule del pref 5180 fwmark 0x51820 lookup main",
		"ip route flush table 51820",
		"ip -6 route flush table 51820",
	}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Errorf("cleanup commands =\n%s\nwant =\n%s", strings.Join(cmds, "\n"), strings.Join(want, "\n"))
	}
}
