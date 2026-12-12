package config

import (
	"strings"
	"testing"
)

// BenchmarkConfigParse measures YAML config parsing. Note for the perf
// report: ParseYAML runs once at `labctl up` startup (cold path); it is not
// in any per-packet or per-request hot path.
func BenchmarkConfigParse(b *testing.B) {
	src := "interface:\n" +
		"  addresses: [10.191.0.2/24]\n" +
		"  private-key: " + yPriv + "\n" +
		"peers:\n" +
		"  - public-key: " + yPeer + "\n" +
		"    endpoint: 127.0.0.1:55120\n" +
		"    allowed-ips: [10.191.0.0/24, 198.18.77.0/24]\n" +
		"    keepalive: 25\n"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		cfg, err := ParseYAML(strings.NewReader(src))
		if err != nil {
			b.Fatal(err)
		}
		_ = cfg
	}
}
