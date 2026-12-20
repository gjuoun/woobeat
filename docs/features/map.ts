import { area, defineMap } from "./dsl.ts";
export { STATUSES, LABELS } from "./dsl.ts";
export type { Status } from "./dsl.ts";
import { nodes as client } from "./areas/client.ts";
import { nodes as server } from "./areas/server.ts";
import { nodes as coordinator } from "./areas/coordinator.ts";
import { nodes as dns } from "./areas/dns.ts";
import { nodes as config } from "./areas/config.ts";
import { nodes as api } from "./areas/api.ts";
import { nodes as perfHarness } from "./areas/perf-harness.ts";
import { nodes as guardrails } from "./areas/guardrails.ts";

export const map = defineMap({
	client: area("Client", client),
	server: area("Server", server),
	coordinator: area("Coordinator", coordinator),
	dns: area("DNS", dns),
	config: area("Config", config),
	api: area("API", api),
	perf: area("Perf harness", perfHarness),
	guardrails: area("Guardrails", guardrails),
});
