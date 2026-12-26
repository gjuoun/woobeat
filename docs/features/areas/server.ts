import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	srv: feature({
		status: "live",
		does: "wooctl srv runs the egress server — Linux-only (kernel or userspace carrier; darwin refuses explicitly; non-root exits 77): WireGuard server, upfront preflight, NAT/NFT policy, authoritative DNS and relay pairs",
		entry: "cmd/wooctl/server.go",
		expect: "wooctl srv -c configs/server.yaml.example (non-root) → needs-sudo line, exit 77",
	}),
	preflight: feature({
		status: "live",
		does: "Linux server preflight checks ip, nft, and /dev/net/tun (for userspace carrier) before touching kernel state",
		entry: "internal/wg/preflight_linux.go",
		expect: "GOOS=linux go vet ./internal/wg → exit 0",
	}),
	"egress-nat": feature({
		status: "live",
		does: "egress NAT renders the woobeat_srv nftables table and masquerade rules for server clients",
		entry: "internal/wg/policy_nft.go",
		api: "woobeat_srv",
		expect: "go test ./internal/wg -run TestRenderNFTPolicy → ok",
	}),
	isolation: feature({
		status: "live",
		does: "server isolation applies per-peer drop rules and DNS policy sets via nftables (Linux only)",
		entry: "internal/wg/policy_linux.go",
		expect: "go test ./internal/wg -run 'TestServerNftScriptForPeersDropCounts|TestServerNftIsolationSemanticsEquivalent' → ok",
	}),
	"authoritative-dns": feature({
		status: "live",
		does: "authoritative DNS serves peer names from the server snapshot and answers NXDOMAIN without leaking",
		entry: "internal/dns/authoritative.go",
		expect: "go test ./internal/dns -run 'TestAuthoritativeHitAndNoData|TestAuthoritativeNXDomainNoLeak' → ok",
	}),
	"ip-forward": feature({
		status: "live",
		does: "server bring-up decides and restores IPv4/IPv6 forwarding sysctls from config",
		entry: "internal/wg/server_linux.go",
		expect: "go test ./internal/wg -run 'TestServerDecideIPForward|TestServerDecideIPv6Forward' → ok",
	}),
	teardown: feature({
		status: "live",
		does: "server teardown cleans up leftover interface, nftables tables and saved state (non-Linux stays a stub)",
		entry: "internal/wg/server.go",
		expect: "go test ./internal/wg -run 'TestCleanupServerLeftovers|TestServerBringUpServerStubOnNonLinux' → ok",
	}),
};
