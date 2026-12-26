import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	forwarder: feature({
		status: "live",
		does: "DNS forwarder serves local/peer records, falls back to TCP on truncation and forwards upstream",
		entry: "internal/dns/server.go",
		expect: "go test ./internal/dns -run 'TestServerTCFallsBackToTCP|TestServerLocalRecordsIntegration' → ok",
	}),
	cache: feature({
		status: "live",
		does: "DNS answer cache with an LRU of 4096 entries, enabled by WOOBEAT_DNS_CACHE",
		entry: "internal/dns/cache.go",
		api: "WOOBEAT_DNS_CACHE",
		expect: "go test ./internal/dns -run 'TestDNSCacheEnvOnValues|TestDNSCacheOverflowEvictsLRU' → ok",
	}),
	"rules-routing": feature({
		status: "live",
		does: "rule engine routes queries by longest-prefix match and app matcher (app matcher stub never matches)",
		entry: "internal/rules/engine.go",
		expect: "go test ./internal/rules -run 'TestLongestPrefixWins|TestAppMatcherStubNeverMatches' → ok",
	}),
	counters: feature({
		status: "live",
		does: "DNS server pool stats and counters, kept alive and written to the stats file on close",
		entry: "internal/dns/server.go",
		expect: "go test ./internal/dns -run 'TestServerStatsPoolCountersKeepAlive|TestServerStatsFileOnClose' → ok",
	}),
	transport: feature({
		status: "live",
		does: "upstream DNS transport over DoT and DoH with TLS validation",
		entry: "internal/dns/transport.go",
		expect: "go test ./internal/dns -run 'TestTransportDoTWithSelfSignedStub|TestTransportDoHWithSelfSignedStub' → ok",
	}),
	wire: feature({
		status: "live",
		does: "DNS wire-format parse and answer extraction for queries",
		entry: "internal/dns/wire.go",
		expect: "go test ./internal/dns -run TestParseQueryAndExtractAnswers → ok",
	}),
};
