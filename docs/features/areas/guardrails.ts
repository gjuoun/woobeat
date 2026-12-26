import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	check: feature({
		status: "live",
		does: "scripts/check.sh runs the local Go gate (fmt, nocomments, depguard, lint, test, build) and ends check: OK",
		entry: "scripts/check.sh",
		expect: "bash scripts/check.sh → last line check: OK, exit 0",
	}),
	fmt: feature({
		status: "live",
		does: "golangci-lint fmt is the format authority for cmd and internal",
		entry: ".golangci.yml",
		expect: "golangci-lint fmt --diff cmd internal → exit 0",
	}),
	dist: feature({
		status: "live",
		does: "scripts/build-release.sh builds static CGO_ENABLED=0 portable wooctl binaries for linux and darwin with SHA256SUMS",
		entry: "scripts/build-release.sh",
		expect: "bash scripts/build-release.sh --out-dir /tmp/woobeat-dist-check && test -f /tmp/woobeat-dist-check/SHA256SUMS → exit 0",
	}),
	nocomments: feature({
		status: "live",
		does: "woobeat/scripts/nocomments hard gate enforces zero comments in Go files",
		entry: "scripts/nocomments/main.go",
		api: "woobeat/scripts/nocomments",
		expect: "go run woobeat/scripts/nocomments → 128 files, 0 violations, exit 0",
	}),
	depguard: feature({
		status: "live",
		does: "depguard rules freeze the import DAG with 8 rules in golangci-lint",
		entry: ".golangci.yml",
		expect: "golangci-lint run → exit 0 (8 depguard rules freeze the import DAG)",
	}),
	baselines: feature({
		status: "live",
		does: "lint baselines are shrink-only per docs/style.md",
		entry: "docs/style.md",
		expect: "rg -n 'Baselines shrink-only' docs/style.md → matches section",
	}),
};
