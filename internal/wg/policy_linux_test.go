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

func TestOnDNSResolveIPv6FakeCommander(t *testing.T) {
	_, eng := compileIPv6Plan(t, ipv6TestSrc)
	var recorded []string
	lp := &linuxPolicy{
		engine: &eng,
		runner: &Runner{Run: func(name string, args ...string) error {
			recorded = append(recorded, name+" "+strings.Join(args, " "))
			return nil
		}},
	}
	lp.onDNSResolve("api.example.com", rules.Route, []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("203.0.113.1"),
		netip.MustParseAddr("::ffff:192.0.2.9"),
	}, time.Minute)
	joined := strings.Join(recorded, "\n")
	wantV6 := "nft add element inet woobeat domain_r0_tunnel6 { 2606:4700:4700::1111 timeout 60s }"
	wantV4 := "nft add element inet woobeat domain_r0_tunnel { 203.0.113.1 timeout 60s, 192.0.2.9 timeout 60s }"
	for _, want := range []string{wantV6, wantV4} {
		if !strings.Contains(joined, want) {
			t.Errorf("recorded commands missing %q\n--- recorded ---\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "::ffff:") {
		t.Errorf("4in6 address reached nft un-unmapped:\n%s", joined)
	}
	// No matching domain rule: observer stays silent.
	recorded = nil
	lp.onDNSResolve("unrelated.example.com", rules.Route, []netip.Addr{
		netip.MustParseAddr("2606:4700:4700::1111"),
	}, time.Minute)
	if len(recorded) != 0 {
		t.Errorf("unmatched domain produced commands: %v", recorded)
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
