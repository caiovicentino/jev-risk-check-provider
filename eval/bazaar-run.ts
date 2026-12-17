// What a run of eval/bazaar.ts was asked to do, and how it joins two reads of the catalog. That script
// runs when it is imported, so the two decisions that a test must hold live here (2026-12-17 review).

export type BazaarRun = { isPaying: boolean; pollMs: number };

/**
 * What `PAY` and `POLL_MINUTES` ask for. A value that is not understood throws, and the script calls
 * this before it reads or pays anything: any `PAY` other than `none` paid, a typo of it too, and a wait
 * that is not a number never ended (2026-12-16 review). An empty `POLL_MINUTES` is 0 to `Number()`, and
 * a number of minutes can be finite where its milliseconds are not (2026-12-17 review).
 */
export function bazaarRun(env: { PAY?: string | undefined; POLL_MINUTES?: string | undefined }): BazaarRun {
  if (env.PAY !== undefined && env.PAY !== "none") throw new Error(`PAY=${env.PAY} is not understood: PAY=none only reads the listing, and a run without PAY pays $0.007`);
  const isPaying = env.PAY === undefined;
  // A listing-only run paid for nothing, so the catalog has nothing new to wait for (2026-12-14).
  const minutes = env.POLL_MINUTES === undefined ? (isPaying ? 10 : 0) : env.POLL_MINUTES.trim() === "" ? Number.NaN : Number(env.POLL_MINUTES);
  const pollMs = minutes * 60_000;
  if (!Number.isFinite(pollMs) || pollMs < 0) throw new Error(`POLL_MINUTES=${env.POLL_MINUTES} is not a number of minutes`);
  return { isPaying, pollMs };
}

/**
 * The entries of the latest read, then those of the read before it that the latest one does not have.
 * The scan pages by offset over a catalog that changes, so one read can skip an entry: a route is
 * NOT LISTED when two reads in a row miss it, not when the second read alone does (2026-12-17 review).
 */
export function joinReads<T extends { resource: string }>(previous: readonly T[], latest: readonly T[]): T[] {
  return [...latest, ...previous.filter((p) => !latest.some((l) => l.resource === p.resource))];
}
