// What a run of eval/bazaar.ts was asked to do, how it reads the catalog until it can say LISTED or NOT LISTED,
// and where it writes. That script runs when it is imported, so the decisions that a test must hold live here
// (2026-12-17 review), the loop of reads included (2026-12-18 review).

export type BazaarRun = Readonly<{ isPaying: boolean; pollMs: number }>;

/** The longest wait: a day. 1e300 minutes is a number of minutes too, and no run outlives it (2026-12-18 review). */
export const MAX_POLL_MINUTES = 1440;

/** Between two reads of the catalog, counted from the end of the first. */
export const READ_PAUSE_MS = 30_000;

/**
 * What `PAY` and `POLL_MINUTES` ask for. A value that is not understood throws, and the script calls
 * this before it reads or pays anything: any `PAY` other than `none` paid, a typo of it too, and a wait
 * that is not a number never ended (2026-12-16 review). An empty `POLL_MINUTES` is 0 to `Number()`, and
 * a number of minutes can be finite where its milliseconds are not (2026-12-17 review). The answer is
 * frozen: nothing after this call makes a listing-only run a paying one.
 */
export function bazaarRun(env: { PAY?: string | undefined; POLL_MINUTES?: string | undefined }): BazaarRun {
  if (env.PAY !== undefined && env.PAY !== "none") throw new Error(`PAY=${env.PAY} is not understood: PAY=none only reads the listing, and a run without PAY pays $0.007`);
  const isPaying = env.PAY === undefined;
  // A listing-only run paid for nothing, so the catalog has nothing new to wait for (2026-12-14).
  const minutes = env.POLL_MINUTES === undefined ? (isPaying ? 10 : 0) : env.POLL_MINUTES.trim() === "" ? Number.NaN : Number(env.POLL_MINUTES);
  if (!(minutes >= 0 && minutes <= MAX_POLL_MINUTES)) throw new Error(`POLL_MINUTES=${env.POLL_MINUTES} is not a number of minutes from 0 to ${MAX_POLL_MINUTES}`);
  return Object.freeze({ isPaying, pollMs: Math.abs(minutes) * 60_000 });
}

/**
 * The entries of the latest read, then those of the read before it that the latest one does not have,
 * each resource once. The scan pages by offset over a catalog that changes, so one read can skip an
 * entry (2026-12-17 review) or return it twice (2026-12-18 review).
 */
export function joinReads<T extends { resource: string }>(previous: readonly T[], latest: readonly T[]): T[] {
  const joined: T[] = [];
  for (const entry of [...latest, ...previous]) if (!joined.some((j) => j.resource === entry.resource)) joined.push(entry);
  return joined;
}

export type CatalogRead<T> = { ours: T[]; total: number };

export type Listing<T> = {
  /** The last read joined with the one before it. `total` is the last read's alone. */
  listed: T[];
  total: number;
  isAllListed: boolean;
  /** The reads of the catalog that the run made, the first one included. */
  reads: number;
};

/**
 * Reads the catalog until every wanted route is listed or the wait is over.
 *
 * - NOT LISTED is said of a route that two reads in a row missed, never of one read (2026-12-16 and
 *   2026-12-17 reviews): a run whose wait is 0 still reads a second time, `READ_PAUSE_MS` after the first.
 * - A run that paid reads again whatever the first read said, and its answer holds only reads made after
 *   the payment. Joined with the read before it, a route that the catalog dropped after the payment was
 *   reported as listed, by its entry from before (2026-12-18 review).
 * - A listing-only run whose first read has every route reads once.
 */
export async function readUntilListed<T extends { resource: string }>(o: {
  want: readonly string[];
  first: CatalogRead<T>;
  hasPaid: boolean;
  pollMs: number;
  read: () => Promise<CatalogRead<T>>;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
}): Promise<Listing<T>> {
  let previous: readonly T[] | undefined = o.hasPaid ? undefined : o.first.ours;
  let listed = joinReads([], o.first.ours);
  let total = o.first.total;
  let reads = 1;
  const isAllListed = (): boolean => o.want.every((w) => listed.some((i) => i.resource === w));
  if (o.hasPaid || !isAllListed()) {
    const deadline = o.now() + o.pollMs;
    for (;;) {
      const read = await o.read();
      reads += 1;
      const isSecondInARow = previous !== undefined;
      listed = joinReads(previous ?? [], read.ours);
      previous = read.ours;
      total = read.total;
      if (isAllListed() || (isSecondInARow && o.now() >= deadline)) break;
      await o.sleep(READ_PAUSE_MS);
    }
  }
  return { listed, total, isAllListed: isAllListed(), reads };
}

/**
 * Where the run's report goes. A listing-only run writes a file of another name, so no `EVAL_OUT_DIR`
 * makes it write over the committed report of the paid transactions: `PAY=none EVAL_OUT_DIR=eval/evidence`
 * did (2026-12-18 review).
 */
export function reportFile(isPaying: boolean, evidenceDir: string, outDir: string | undefined): string {
  return isPaying ? `${evidenceDir}/bazaar-report.json` : `${outDir || ".cache"}/bazaar-listing.json`;
}
