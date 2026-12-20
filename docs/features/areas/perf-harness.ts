import { feature } from "../dsl.ts";
import type { MapNodes } from "../dsl.ts";

export const nodes: MapNodes = {
	lanes: feature({
		status: "live",
		does: "perf-race harness runs five measurement lanes L1..L5 (--help lists them)",
		ui: "experiments/perf-race-2026-12-16/scripts/perf-race.sh",
		expect: "bash experiments/perf-race-2026-12-16/scripts/perf-race.sh --help → exit 0 listing lanes L1..L5",
	}),
	gates: feature({
		status: "live",
		does: "perf gate summarizer evaluates PROTOCOL gate rows such as G-USERS-JUMBO-95",
		ui: "experiments/perf-race-2026-12-16/scripts/lib/summarize.py",
		expect: "rg -n 'G-USERS-JUMBO-95' experiments/perf-race-2026-12-16/PROTOCOL.md → gate row; python3 -c 'import ast; ast.parse(open(\"experiments/perf-race-2026-12-16/scripts/lib/summarize.py\").read())' → exit 0",
	}),
	diagnostics: feature({
		status: "live",
		does: "diagnostic suites cover m5-retrans and netem scenarios",
		ui: "experiments/perf-race-2026-12-16/scripts/lib/suites.sh",
		expect: "bash -n experiments/perf-race-2026-12-16/scripts/lib/suites.sh → exit 0; rg -n 'm5-retrans|netem' experiments/perf-race-2026-12-16/PROTOCOL.md → matches",
	}),
	"jumbo-userspace": feature({
		status: "live",
		does: "userspace jumbo-path measurement exists but is below gate: G-USERS-JUMBO-95 current baseline 67.16% = FAIL",
		ui: "experiments/m5-t2-jumbo-spike-2026-12-20.md",
		api: "G-USERS-JUMBO-95",
		expect: "rg -n 'G-USERS-JUMBO-95' experiments/perf-race-2026-12-16/PROTOCOL.md → current baseline 67.16% = FAIL; does says below gate",
	}),
	"darwin-real-utun": feature({
		status: "gap",
		does: "real utun darwin perf lane is script-ready only (dry-run keeps the route snapshot unchanged)",
		ui: "experiments/perf-race-2026-12-16/scripts/darwin-real-utun.sh",
		expect: "bash experiments/perf-race-2026-12-16/scripts/darwin-real-utun.sh --dry-run → route snapshot before==after: yes, exit 0",
	}),
	"slab-rx": feature({
		status: "gap",
		does: "per-MTU RX slab pool is blocked, recorded as SLAB-RX=blocked in PROTOCOL",
		ui: "experiments/perf-race-2026-12-16/PROTOCOL.md",
		expect: "rg -n 'SLAB-RX=blocked' experiments/perf-race-2026-12-16/PROTOCOL.md → matches",
	}),
	"physical-nic": feature({
		status: "gap",
		does: "physical-NIC measurement is a tracked gap (T13) in PROTOCOL",
		ui: "experiments/perf-race-2026-12-16/PROTOCOL.md",
		expect: "rg -n 'PHYSICAL-NIC' experiments/perf-race-2026-12-16/PROTOCOL.md → matches T13 entry",
	}),
};
