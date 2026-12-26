// woobeat's feature-map vocabulary and DSL re-exports.
// Status describes whether the capability exists in the repo today — never a perf-gate
// verdict: a live feature below a perf gate stays "live" and says so in its does.
import { makeDsl } from "@gjuoun/domain-ts";
import type { Def } from "@gjuoun/domain-ts";

export const STATUSES = ["live", "stub", "gap"] as const;
export type Status = (typeof STATUSES)[number];
export const LABELS: Record<Status, string> = {
	live: "implemented",
	stub: "skeleton only",
	gap: "gap",
};

export interface WoobeatFields {
	readonly status: Status;
	readonly does: string;
	readonly api?: string;
}

export const { area, feature, defineMap } = makeDsl<WoobeatFields>(STATUSES);

export type MapNodes = Readonly<Record<string, Def<WoobeatFields>>>;
