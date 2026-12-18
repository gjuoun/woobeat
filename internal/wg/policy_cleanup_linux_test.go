//go:build linux

package wg

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestCleanupPolicyLeftovers pins the exact leftover argv for a policy
// tunnel: nft table delete, the six IPv6 and six IPv4 fwmark ip-rule deletes
// at prefs 5185..5180 with their full creation specs, and the dual-family
// table 51820 flush. A wrong route table records no flush.
func TestCleanupPolicyLeftovers(t *testing.T) {
	rec := newRecorder()
	orig := cgroupRoot
	t.Cleanup(func() { cgroupRoot = orig })
	cgroupRoot = t.TempDir()
	cleanupPolicyLeftovers(rec.runner(), PolicyRouteTable)
	want := [][]string{
		{"nft", "delete", "table", "inet", "woobeat"},
		{"ip", "-6", "rule", "del", "pref", "5185", "lookup", "51820"},
		{"ip", "-6", "rule", "del", "pref", "5184", "lookup", "main", "suppress_prefixlength", "0"},
		{"ip", "-6", "rule", "del", "pref", "5183", "fwmark", "0x51823", "lookup", "51820"},
		{"ip", "-6", "rule", "del", "pref", "5182", "fwmark", "0x51822", "lookup", "main"},
		{"ip", "-6", "rule", "del", "pref", "5181", "fwmark", "0x51821", "lookup", "51820"},
		{"ip", "-6", "rule", "del", "pref", "5180", "fwmark", "0x51820", "lookup", "main"},
		{"ip", "rule", "del", "pref", "5185", "lookup", "51820"},
		{"ip", "rule", "del", "pref", "5184", "lookup", "main", "suppress_prefixlength", "0"},
		{"ip", "rule", "del", "pref", "5183", "fwmark", "0x51823", "lookup", "51820"},
		{"ip", "rule", "del", "pref", "5182", "fwmark", "0x51822", "lookup", "main"},
		{"ip", "rule", "del", "pref", "5181", "fwmark", "0x51821", "lookup", "51820"},
		{"ip", "rule", "del", "pref", "5180", "fwmark", "0x51820", "lookup", "main"},
		{"ip", "route", "flush", "table", "51820"},
		{"ip", "-6", "route", "flush", "table", "51820"},
	}
	if !reflect.DeepEqual(rec.cmds, want) {
		t.Errorf("commands = %v, want %v", rec.cmds, want)
	}

	recNoTable := newRecorder()
	cleanupPolicyLeftovers(recNoTable.runner(), 0)
	for _, cmd := range recNoTable.cmds {
		got := strings.Join(cmd, " ")
		if got == "ip route flush table 51820" || got == "ip -6 route flush table 51820" {
			t.Error("route table 51820 flushed without a matching state route_table")
		}
	}
}

// TestCleanupPolicyLeftoversToleratesGoneArtifacts pins idempotency: every
// delete failing with already-gone errors still completes the full argv
// sequence.
func TestCleanupPolicyLeftoversToleratesGoneArtifacts(t *testing.T) {
	rec := newRecorder()
	rec.err = errors.New("exit status 2: RTNETLINK answers: No such process")
	orig := cgroupRoot
	t.Cleanup(func() { cgroupRoot = orig })
	cgroupRoot = t.TempDir()
	cleanupPolicyLeftovers(rec.runner(), PolicyRouteTable)
	if len(rec.cmds) != 15 {
		t.Errorf("commands = %v, want 15 attempts despite failures", rec.cmds)
	}
}

// TestCleanupAppCgroupLeftovers pins that only woobeat-app-* dirs under the
// cgroup root are removed, procs are moved back to the root cgroup first,
// and foreign dirs survive.
func TestCleanupAppCgroupLeftovers(t *testing.T) {
	root := t.TempDir()
	orig := cgroupRoot
	t.Cleanup(func() { cgroupRoot = orig })
	cgroupRoot = root
	appDir := filepath.Join(root, "woobeat-app-chrome")
	if err := os.Mkdir(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "cgroup.procs"), []byte("4242\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(root, "other-app")
	if err := os.Mkdir(foreign, 0o755); err != nil {
		t.Fatal(err)
	}
	cleanupAppCgroupLeftovers()
	rootProcs, err := os.ReadFile(filepath.Join(root, "cgroup.procs"))
	if err != nil {
		t.Fatalf("read root cgroup.procs: %v", err)
	}
	if got := strings.TrimSpace(string(rootProcs)); got != "4242" {
		t.Errorf("root cgroup.procs = %q, want 4242 moved back", got)
	}
	// On a real cgroupfs rmdir removes the pseudo-files with the directory.
	// The temp-dir fixture is a regular filesystem, so its fake cgroup.procs
	// file must be removed before a second cleanup can drop the empty dir.
	// Tolerate the cgroupfs case where the file vanished with the first remove.
	if err := os.Remove(filepath.Join(appDir, "cgroup.procs")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove fixture cgroup.procs: %v", err)
	}
	cleanupAppCgroupLeftovers()
	if _, err := os.Stat(appDir); !os.IsNotExist(err) {
		t.Errorf("woobeat-app dir stat err = %v, want not exist", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Errorf("foreign cgroup dir removed: %v", err)
	}
}
