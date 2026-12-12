package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const loadSrc = "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"

func writeConfig(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestLoadFile_yaml(t *testing.T) {
	cfg, err := LoadFile(writeConfig(t, "lab.yaml", loadSrc))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.PrivateKey.String() != yPriv || len(cfg.Peers) != 1 {
		t.Errorf("cfg = %+v, want the parsed config", cfg)
	}
}

func TestLoadFile_yml(t *testing.T) {
	cfg, err := LoadFile(writeConfig(t, "lab.yml", loadSrc))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.MTU != DefaultMTU {
		t.Errorf("MTU = %d, want the default", cfg.MTU)
	}
}

func TestLoadFile_acceptsYamlExampleTemplate(t *testing.T) {
	cfg, err := LoadFile(writeConfig(t, "sample.yaml.example", loadSrc))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.PrivateKey.String() != yPriv {
		t.Errorf("PrivateKey = %q, want the parsed key", cfg.PrivateKey.String())
	}
}

func TestLoadFile_rejectsConf(t *testing.T) {
	path := writeConfig(t, "old-style.conf", "[Interface]\nPrivateKey = whatever\n")
	_, err := LoadFile(path)
	if err == nil {
		t.Fatal("LoadFile succeeded, want .conf to be refused by extension")
	}
	for _, want := range []string{"use a .yaml file", "conf support was removed", "sample.yaml.example", filepath.Base(path)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err.Error(), want)
		}
	}
}

func TestLoadFile_rejectsUnknownExtension(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		wantText string
	}{
		{name: "other extension", file: "lab.json", wantText: "unsupported config format .json"},
		{name: "no extension", file: "lab", wantText: "unsupported config format (no extension)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.file, loadSrc)
			_, err := LoadFile(path)
			if err == nil {
				t.Fatal("LoadFile succeeded, want an extension rejection")
			}
			for _, want := range []string{tc.wantText, "use a .yaml file", filepath.Base(path)} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %q, want it to contain %q", err.Error(), want)
				}
			}
		})
	}
}

func TestLoadFile_warnsOnDNS(t *testing.T) {
	src := "interface:\n  addresses: [10.191.0.2/24]\n  private-key: " + yPriv + "\n  dns: 10.191.0.1\npeers:\n  - public-key: " + yPeer + "\n    allowed-ips: [10.191.0.0/24]\n"
	path := writeConfig(t, "warn.yaml", src)

	save := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	cfg, cfgErr := LoadFile(path)
	w.Close()
	os.Stderr = save

	if cfgErr != nil {
		t.Fatalf("LoadFile: %v", cfgErr)
	}
	if len(cfg.Warnings) != 1 {
		t.Fatalf("Warnings = %v, want one dns warning", cfg.Warnings)
	}
	var buf strings.Builder
	tmp := make([]byte, 4096)
	for {
		n, readErr := r.Read(tmp)
		buf.Write(tmp[:n])
		if readErr != nil {
			break
		}
	}
	out := buf.String()
	if !strings.Contains(out, "ignoring dns") {
		t.Errorf("stderr = %q, want an ignoring-dns warning", out)
	}
	if !strings.Contains(out, path) {
		t.Errorf("stderr = %q, want the config path as the prefix", out)
	}
}
