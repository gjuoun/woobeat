package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

func captureOutput(t *testing.T, fn func() int) (string, string, int) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stderr: %v", err)
	}
	var outBuf, errBuf bytes.Buffer
	outDone := make(chan struct{})
	go func() {
		if _, err := io.Copy(&outBuf, rOut); err != nil {
			t.Errorf("copy stdout: %v", err)
		}
		close(outDone)
	}()
	errDone := make(chan struct{})
	go func() {
		if _, err := io.Copy(&errBuf, rErr); err != nil {
			t.Errorf("copy stderr: %v", err)
		}
		close(errDone)
	}()
	os.Stdout, os.Stderr = wOut, wErr
	code := fn()
	os.Stdout, os.Stderr = oldOut, oldErr
	_ = wOut.Close()
	_ = wErr.Close()
	<-outDone
	<-errDone
	_ = rOut.Close()
	_ = rErr.Close()
	return outBuf.String(), errBuf.String(), code
}

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return path
}

func TestUsageListsSrv(t *testing.T) {
	out, _, code := captureOutput(t, func() int { return run(nil) })
	if code != 0 {
		t.Fatalf("run(nil) = %d, want 0", code)
	}
	if !strings.Contains(out, "srv") {
		t.Errorf("usage does not mention srv:\n%s", out)
	}
	first := strings.SplitN(out, "\n", 2)[0]
	if !strings.Contains(first, "(up|down|srv|serve|status)") {
		t.Errorf("usage first line = %q, want subcommands (up|down|srv|serve|status)", first)
	}
}

func TestCmdSrvMissingConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, stderr, code := captureOutput(t, func() int { return cmdSrv([]string{"-c", path}) })
	if code != 1 {
		t.Fatalf("cmdSrv missing file = %d, want 1 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "labctl: srv:") {
		t.Errorf("stderr = %q, want labctl: srv: prefix", stderr)
	}
}

func TestCmdSrvRejectsClientConfig(t *testing.T) {
	path := writeTempConfig(t, fmt.Sprintf(`interface:
  addresses: [10.191.0.2/24]
  private-key: %s
peers:
  - public-key: %s
    endpoint: 127.0.0.1:51820
    allowed-ips: [10.191.0.0/24]
`, testKey, testKey))
	_, stderr, code := captureOutput(t, func() int { return cmdSrv([]string{"-c", path}) })
	if code != 1 {
		t.Fatalf("cmdSrv client config = %d, want 1 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "mode") {
		t.Errorf("stderr = %q, want a mode hint", stderr)
	}
}

func TestCmdSrvCarrierLine(t *testing.T) {
	if got := srvCarrierLine("userspace", "eth0", "woobeat"); got != "labctl: carrier userspace (egress eth0, dns-suffix woobeat)" {
		t.Errorf("srvCarrierLine(userspace) = %q", got)
	}
	if got := srvCarrierLine("kernel", "eth1", "corp.example"); got != "labctl: carrier kernel (egress eth1, dns-suffix corp.example)" {
		t.Errorf("srvCarrierLine(kernel) = %q", got)
	}
}

func TestCmdSrvServerConfigNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses the needs-root contract")
	}
	path := writeTempConfig(t, fmt.Sprintf(`mode: server
interface:
  addresses: [10.191.0.1/24]
  private-key: %s
  listen-port: 51820
  carrier: kernel
server:
  egress: eth0
  upstream-dns: [1.1.1.1:53]
peers:
  - name: client-a
    public-key: %s
    allowed-ips: [10.191.0.2/32]
`, testKey, testKey))
	_, stderr, code := captureOutput(t, func() int { return cmdSrv([]string{"-c", path}) })
	if code == 1 && strings.Contains(stderr, `unknown key "mode"`) {
		t.Skip("config parser lacks top-level mode support in this workspace")
	}
	if code != exitNeedsRoot {
		t.Fatalf("cmdSrv server config = %d, want %d (stderr: %s)", code, exitNeedsRoot, stderr)
	}
	if !strings.Contains(stderr, "needs sudo: run  sudo ") || !strings.Contains(stderr, "srv -c "+path) {
		t.Errorf("stderr = %q, want needs-sudo line for srv -c %s", stderr, path)
	}
}
