package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func LoadFile(path string) (*Config, error) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSuffix(path, ".example")))
	switch ext {
	case ".yaml", ".yml":
	case ".conf":
		return nil, fmt.Errorf("%s: unsupported config format .conf: use a .yaml file; conf support was removed; see configs/sample.yaml.example", path)
	case "":
		return nil, fmt.Errorf("%s: unsupported config format (no extension): use a .yaml file", path)
	default:
		return nil, fmt.Errorf("%s: unsupported config format %s: use a .yaml file", path, ext)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, err := ParseYAML(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	warn(path, cfg.Warnings)
	return cfg, nil
}

func warn(path string, warnings []string) {
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "%s: %s\n", path, w)
	}
}
