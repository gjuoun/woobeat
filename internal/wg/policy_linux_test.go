//go:build linux

package wg

import (
	"testing"

	"woobeat/internal/config"
)

func TestAppCgroupNameSanitization(t *testing.T) {
	if got := AppCgroupName(config.ProcessName("Google-Chrome")); got != "woobeat-app-google-chrome" {
		t.Errorf("got %q", got)
	}
	if got := AppCgroupName(config.ProcessName("My App")); got != "woobeat-app-my_app" {
		t.Errorf("got %q", got)
	}
}
