package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
)

func stageBuildInfo(t *testing.T, version, commit, date string) {
	t.Helper()
	oldVersion, oldCommit, oldDate := buildVersion, buildCommit, buildDate
	buildVersion, buildCommit, buildDate = version, commit, date
	t.Cleanup(func() {
		buildVersion, buildCommit, buildDate = oldVersion, oldCommit, oldDate
	})
}

func captureRunStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	code := fn()
	if err := w.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		r.Close()
		t.Fatalf("read stdout pipe: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("close stdout reader: %v", err)
	}
	return code, string(out)
}

func TestVersionStringDefaults(t *testing.T) {
	want := fmt.Sprintf("version: dev\ncommit: unknown\nbuilt: unknown\ngo: %s\nos/arch: %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if got := versionString(); got != want {
		t.Fatalf("versionString() = %q, want %q", got, want)
	}
}

func TestVersionStringCustomBuildInfo(t *testing.T) {
	stageBuildInfo(t, "v9.9.9-test", "abc1234test", "2026-12-21T12:34:56Z")
	want := fmt.Sprintf("version: v9.9.9-test\ncommit: abc1234test\nbuilt: 2026-12-21T12:34:56Z\ngo: %s\nos/arch: %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if got := versionString(); got != want {
		t.Fatalf("versionString() = %q, want %q", got, want)
	}
}

func TestVersionWriteVersion(t *testing.T) {
	stageBuildInfo(t, "v1.2.3", "deadbeef", "2026-01-02T03:04:05Z")
	var buf bytes.Buffer
	writeVersion(&buf)
	if got, want := buf.String(), versionString(); got != want {
		t.Fatalf("writeVersion output = %q, want %q", got, want)
	}
}

func TestRunVersionSubcommands(t *testing.T) {
	t.Setenv(envPProfAddr, "")
	stageBuildInfo(t, "v9.9.9-test", "abc1234test", "2026-12-21T12:34:56Z")
	want := versionString()
	for _, arg := range []string{"version", "-v", "--version"} {
		t.Run(arg, func(t *testing.T) {
			code, out := captureRunStdout(t, func() int {
				return run([]string{arg})
			})
			if code != 0 {
				t.Fatalf("run(%q) exit = %d, want 0", arg, code)
			}
			if out != want {
				t.Fatalf("run(%q) output = %q, want %q", arg, out, want)
			}
		})
	}
}

func TestRunVersionUsage(t *testing.T) {
	t.Setenv(envPProfAddr, "")
	code, out := captureRunStdout(t, func() int {
		return run([]string{"help"})
	})
	if code != 0 {
		t.Fatalf("run(help) exit = %d, want 0", code)
	}
	for _, want := range []string{
		"wooctl version",
		"(Linux egress server, needs sudo)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("usage missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Linux kernel carrier only") {
		t.Errorf("usage still contains stale srv wording:\n%s", out)
	}
}
