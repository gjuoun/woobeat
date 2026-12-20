import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	registration: feature({
		status: "live",
		does: "coordinator registers nodes once with a bootstrap token, allocates an IP and persists the registry",
		ui: "internal/coord/registry.go",
		expect: "go test ./internal/coord -run 'TestRegisterFirstAndIdempotent|TestBootstrapTokenOnceAndAuth' → ok",
	}),
	"snapshot-poll": feature({
		status: "live",
		does: "coordinator client registers, polls snapshots with ETag/304 and caches the last snapshot across restarts",
		ui: "internal/coord/client.go",
		expect: "go test ./internal/coord -run 'TestClientRegisterFetchCacheAndRestart|TestHandlerSnapshot304SkipsSnapshotBuild' → ok",
	}),
	endpoints: feature({
		status: "live",
		does: "endpoint candidate refresh reports changed observed endpoints on a periodic tick (cmd/labctl/coordinator.go helpers)",
		ui: "cmd/labctl/coordinator.go",
		expect: "go test ./cmd/labctl -run 'TestEndpointRefreshPeriodicTriggerCount|TestEndpointCandidateStrings' → ok",
	}),
	"relay-pairs": feature({
		status: "live",
		does: "server nftables script opens relay-pairs between hub peers bidirectionally before drop rules",
		ui: "internal/wg/server.go",
		api: "relay-pairs",
		expect: "go test ./internal/wg -run TestServerNftScriptRelayWhitelistBidirectionalAndBeforeDrops → ok",
	}),
	"admin-api": feature({
		status: "live",
		does: "coordinator admin API lists and deletes nodes behind admin authentication",
		ui: "internal/coord/http.go",
		expect: "go test ./internal/coord -run 'TestAdminEndpointsAuthAndList|TestAdminDeleteNode' → ok",
	}),
	"tls-pinning": feature({
		status: "live",
		does: "coordinator TLS files are generated and reused with a fingerprint pin the client enforces",
		ui: "internal/coord/http.go",
		expect: "go test ./internal/coord -run 'TestEnsureTLSFilesGenerateReuseAndFingerprint|TestClientTLSFingerprintPinning' → ok",
	}),
};
