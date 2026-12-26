import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	serve: feature({
		status: "live",
		does: "wooctl serve runs the control API server on the configured listen address",
		entry: "cmd/wooctl/serve.go",
		expect: "LAB_REPO=$PWD bash ~/.notebook/project/gjuoun/woobeat/plan/scripts/healthz-smoke.sh → healthz-smoke: PASS",
	}),
	healthz: feature({
		status: "stub",
		does: "control API stub serves only /healthz with {\"status\":\"ok\"}; every other path is 404",
		entry: "internal/api/server.go",
		api: "/healthz",
		expect: "go test ./internal/api -run TestHealthz → ok; serve + curl /healthz → {\"status\":\"ok\"} (only /healthz exists)",
	}),
	"nsh-frontend": feature({
		status: "gap",
		does: "NSH frontend over the control API is roadmap item 2 only (HTTP vs unix socket undecided, not built)",
		entry: "docs/control-api.md",
		expect: "rg -n 'NSH frontend' README.md → roadmap item 2 (not built)",
	}),
};
