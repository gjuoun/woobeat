import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	up: feature({
		status: "live",
		does: "wooctl up brings the client tunnel up: loads config, picks the kernel or userspace carrier, configures routes and tracks peers",
		entry: "cmd/wooctl/up.go",
		expect: "wooctl up -c configs/sample.yaml.example (non-root) → needs-sudo line, exit 77",
	}),
	down: feature({
		status: "live",
		does: "wooctl down tears down the tunnel, removes routes and clears saved state",
		entry: "cmd/wooctl/down.go",
		expect: "go test ./cmd/wooctl -run TestCmdDownNoStateIsIdempotent → ok; wooctl down with no state → \"already cleaned\", exit 0",
	}),
	reset: feature({
		status: "live",
		does: "wooctl reset performs stateless emergency client recovery (DNS, routes, nft tables, link, state) with --dry-run and --service support",
		entry: "cmd/wooctl/reset.go",
		expect: "go test ./cmd/wooctl -run TestCmdReset → ok; wooctl reset --dry-run → exit 0 without mutating host state",
	}),
	version: feature({
		status: "live",
		does: "wooctl version (-v/--version) prints injectable build metadata (version, commit, built, go, os/arch)",
		entry: "cmd/wooctl/version.go",
		expect: "go test ./cmd/wooctl -run TestVersion → ok; go run ./cmd/wooctl version → exit 0",
	}),
	status: feature({
		status: "live",
		does: "wooctl status prints tunnel sections, peers and handshake ages from saved state and the live device",
		entry: "cmd/wooctl/status.go",
		expect: "wooctl status with no state → \"no state found\", exit 1",
	}),
	direct: feature({
		status: "live",
		does: "wooctl up --direct tracks peer candidates from coordinator snapshots and promotes direct endpoints with cooldown",
		entry: "cmd/wooctl/direct.go",
		expect: "go test ./cmd/wooctl -run TestDirectTrackerNoHandshakeExpiryAndCooldown → ok",
	}),
	"carrier-kernel": feature({
		status: "live",
		does: "kernel carrier configures a WireGuard netdevice through wgctrl (Linux only)",
		entry: "internal/wg/carrier_kernel_linux.go",
		expect: "go test ./internal/wg -run 'TestKernelPeerConfigsDiff|TestDarwinRejectsKernelCarrier' → ok",
	}),
	"carrier-userspace": feature({
		status: "live",
		does: "userspace carrier runs the in-process WireGuard device behind a TUN interface and speaks its UAPI",
		entry: "internal/wg/carrier_userspace.go",
		expect: "go test ./internal/wg -run 'TestNormalizeUserspacePublicKeyMatchesConfigKey|TestUAPIFromConfigTextMatchesWireFormat' → ok",
	}),
	routes: feature({
		status: "live",
		does: "route runner installs interface addresses and adds/deletes routes via platform commands",
		entry: "internal/wg/routes/routes.go",
		expect: "go test ./internal/wg/routes → ok",
	}),
	"tun-darwin": feature({
		status: "live",
		does: "darwin TUN bring-up opens the utun device and coalesces reads",
		entry: "internal/wg/tun_darwin.go",
		expect: "go test ./internal/wg -run TestLoopbackTunnelICMPEcho → ok",
	}),
	"tun-linux": feature({
		status: "live",
		does: "linux TUN bring-up opens the tun device and coalesces reads",
		entry: "internal/wg/tun_linux.go",
		expect: "go test ./internal/wg -run TestCoalescingTUNPassthrough → ok",
	}),
	state: feature({
		status: "live",
		does: "state file persists the tunnel and server state at /tmp/woobeat-state.json for status and teardown",
		entry: "internal/wg/state.go",
		expect: "go test ./internal/wg -run TestStateJSONRoundTrip → ok",
	}),
	stats: feature({
		status: "live",
		does: "runtime measurement counters and snapshots expose TUN and bind-path statistics (pprof /stats)",
		entry: "internal/wg/stats.go",
		expect: "go test ./internal/wg -run TestStatsSnapshotJSONShape → ok",
	}),
	pprof: feature({
		status: "live",
		does: "wooctl serves loopback-only pprof and stats endpoints when WOOBEAT_PPROF_ADDR is set",
		entry: "cmd/wooctl/pprof.go",
		expect: "go test ./cmd/wooctl -run 'TestPProfListenAddr|TestPProfEnvRejectsNonLoopback' → ok",
	}),
};
