import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	check: feature({
		status: "live",
		does: "scripts/check.sh runs the local Go gate (fmt, nocomments, depguard, lint, test, build) and ends check: OK",
		ui: "scripts/check.sh",
		expect: "bash scripts/check.sh → last line check: OK, exit 0",
	}),
	fmt: feature({
		status: "live",
		does: "golangci-lint fmt is the format authority for cmd, internal and experiments",
		ui: ".golangci.yml",
		expect: "golangci-lint fmt --diff cmd internal experiments → exit 0",
	}),
	nocomments: feature({
		status: "live",
		does: "woobeat/scripts/nocomments hard gate enforces zero comments in Go files",
		ui: "scripts/nocomments/main.go",
		api: "woobeat/scripts/nocomments",
		expect: "go run woobeat/scripts/nocomments → 128 files, 0 violations, exit 0",
	}),
	depguard: feature({
		status: "live",
		does: "depguard rules freeze the import DAG with 8 rules in golangci-lint",
		ui: ".golangci.yml",
		expect: "golangci-lint run → exit 0 (8 depguard rules freeze the import DAG)",
	}),
	baselines: feature({
		status: "live",
		does: "lint baselines are shrink-only per docs/style.md",
		ui: "docs/style.md",
		expect: "rg -n 'Baselines shrink-only' docs/style.md → matches section",
	}),
};
