// A run of eval/bazaar.ts, whole: what it was asked to do, its payments, its reads of the catalog until it can
// say LISTED or NOT LISTED, and its report. That script runs when it is imported and a test cannot hold what it
// only reads as text, so the run lives here and is given everything it touches: the network, the payer, the
// clock and the disk. The tests run it with their own (2026-12-17, 2026-12-18 and 2026-12-19 reviews).

export type BazaarRun = Readonly<{ isPaying: boolean; pollMs: number }>;

/** The longest wait: a day. 1e300 minutes is a number of minutes too, and no run outlives it (2026-12-18 review). */
export const MAX_POLL_MINUTES = 1440;

/** The pause after a read that did not end the run, before the next one. */
export const READ_PAUSE_MS = 30_000;

export const DISCOVERY = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources";
export const PAY_TO = "0xbF88b1F49B5e8Ec386289341c4a5ee00bB0E0178";
export const PAGE = 1000;

/** No catalog is this long: 53,335 resources on 2026-12-19. A scan that an API which ignores `offset` would never end stops here. */
export const MAX_PAGES = 1000;

/** The subject of the two paid checks: one per-call check, and a batch of that one item. */
export const SUBJECT = { wallet: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", chain: "base" };

/**
 * What `PAY` and `POLL_MINUTES` ask for. A value that is not understood throws, and the run calls this
 * before it reads or pays anything: any `PAY` other than `none` paid, a typo of it too, and a wait that
 * is not a number never ended (2026-12-16 review). An empty `POLL_MINUTES` is 0 to `Number()`, and a
 * number of minutes can be finite where its milliseconds are not (2026-12-17 review). `0x10` and `1e3`
 * are numbers to `Number()` as well, 16 and 1,000 minutes: a wait is written in decimal digits
 * (2026-12-19 review). The answer is frozen: nothing after this call makes a listing-only run a paying one.
 */
export function bazaarRun(env: { PAY?: string | undefined; POLL_MINUTES?: string | undefined }): BazaarRun {
  if (env.PAY !== undefined && env.PAY !== "none") throw new Error(`PAY=${env.PAY} is not understood: PAY=none only reads the listing, and a run without PAY pays $0.007`);
  const isPaying = env.PAY === undefined;
  // A listing-only run paid for nothing, so the catalog has nothing new to wait for (2026-12-14).
  const minutes = env.POLL_MINUTES === undefined ? (isPaying ? 10 : 0) : /^ *\d+(\.\d+)? *$/u.test(env.POLL_MINUTES) ? Number(env.POLL_MINUTES) : Number.NaN;
  if (!(minutes >= 0 && minutes <= MAX_POLL_MINUTES)) throw new Error(`POLL_MINUTES=${env.POLL_MINUTES} is not a number of minutes from 0 to ${MAX_POLL_MINUTES}, in decimal digits`);
  return Object.freeze({ isPaying, pollMs: minutes * 60_000 });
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
 * Reads the catalog until every wanted route is listed or the wait is over. Its caller gives it routes
 * to want and a wait that ends: `bazaar()` below is the only one.
 *
 * - NOT LISTED is said of a route that two reads in a row missed, never of one read (2026-12-16 and
 *   2026-12-17 reviews), also when the wait is 0.
 * - The first read that this makes follows at once: a listing-only run's second read has no pause before
 *   it, nor has a paying run's first read after its payments. Each later read starts `READ_PAUSE_MS`
 *   after the one before it ended (2026-12-19 review: the comments said every read had that pause).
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
 * did (2026-12-18 review). An empty `EVAL_OUT_DIR` is no folder for either run: a paying one wrote to
 * `/bazaar-report.json`, and failed at that after it had paid (2026-12-19 review).
 */
export function reportFile(isPaying: boolean, evidenceDir: string, outDir: string | undefined): string {
  return isPaying ? `${evidenceDir || "eval/evidence"}/bazaar-report.json` : `${outDir || ".cache"}/bazaar-listing.json`;
}

export type CatalogEntry = {
  resource: string;
  lastUpdated?: string;
  serviceName?: string;
  tags?: string[];
  iconUrl?: string;
  quality?: unknown;
  description?: string;
  accepts?: Array<{ network?: string; amount?: string; maxAmountRequired?: string; payTo?: string }>;
  extensions?: { bazaar?: { info?: { input?: { method?: string } } } };
};

/**
 * Our entries in the catalog: those under `base` that pay `PAY_TO`. The API has no working filter by
 * pay_to, so every page is read. A page that is not the catalog's is an error and not an empty catalog:
 * an answer without `items`, or a short page where the catalog has more, read as NOT LISTED in both
 * reads of a run (2026-12-19 review).
 */
export async function readCatalog(o: { fetch: typeof fetch; base: string }): Promise<CatalogRead<CatalogEntry>> {
  const ours: CatalogEntry[] = [];
  let total = 0;
  for (let page = 0; ; page += 1) {
    if (page === MAX_PAGES) throw new Error(`discovery: the catalog does not end in ${MAX_PAGES} pages of ${PAGE}`);
    const offset = page * PAGE;
    const res = await o.fetch(`${DISCOVERY}?limit=${PAGE}&offset=${offset}`, { signal: AbortSignal.timeout(30_000) });
    if (!res.ok) throw new Error(`discovery HTTP ${res.status}`);
    const body = (await res.json()) as { items?: unknown; pagination?: { total?: unknown } } | null;
    const items: unknown = body?.items;
    if (!Array.isArray(items)) throw new Error(`discovery: the page at offset ${offset} has no items`);
    if (typeof body?.pagination?.total === "number") total = body.pagination.total;
    for (const item of items as Array<CatalogEntry | null>) {
      if (typeof item?.resource === "string" && item.resource.startsWith(`${o.base}/`) && Array.isArray(item.accepts) && item.accepts.some((a) => a?.payTo === PAY_TO)) ours.push(item);
    }
    if (items.length >= PAGE) continue;
    if (offset + items.length < total) throw new Error(`discovery: the page at offset ${offset} has ${items.length} items of the ${PAGE} asked for, and the catalog has ${total}`);
    break;
  }
  return { ours, total };
}

export type PayFetch = (input: string, init?: RequestInit) => Promise<Response>;

export type Paid = { path: string; status: number; transaction: string | null; payment_carried_bazaar: boolean };

export type BazaarDeps = {
  env: { PAY?: string | undefined; POLL_MINUTES?: string | undefined; EVAL_OUT_DIR?: string | undefined; X402CHECK_BASE?: string | undefined };
  /** Where a paying run's report goes (eval/harness.ts). */
  evidenceDir: string;
  fetch: typeof fetch;
  /** A fetch that pays a 402 from the probe payer, over the fetch it is given (eval/paid-fetch.ts). */
  buildPayFetch: (baseFetch: typeof fetch) => Promise<PayFetch>;
  settlementReceipt: (headers: Headers) => { transaction?: string | undefined } | null;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  log: (line: string) => void;
  mkdir: (dir: string) => void;
  write: (file: string, text: string) => void;
};

/**
 * The run. It returns the exit status: 0 when every route is listed, and in a paying run when each
 * payment also has its settlement transaction.
 *
 * - Nothing is read or paid before `PAY` and `POLL_MINUTES` are understood and the report's folder is
 *   there: a paying run found that it could not write only after it had paid and waited (2026-12-19 review).
 * - Only a paying run is given a fetch that pays, and it pays for two items, $0.007.
 * - Once a signed payment was sent, the run ends with its report, whatever fails after that: a catalog
 *   read that failed after the payments left the transactions in the console only (2026-12-19 review).
 *   The report then has the `error`, the payments that came back and the reads that ended, it lists
 *   nothing, and the status is 1.
 */
export async function bazaar(o: BazaarDeps): Promise<0 | 1> {
  const run = bazaarRun(o.env);
  const base = o.env.X402CHECK_BASE ?? "https://x402check.xyz";
  const want = [`${base}/v1/risk-check`, `${base}/v1/risk-check/batch`];
  const out = reportFile(run.isPaying, o.evidenceDir, o.env.EVAL_OUT_DIR);
  o.mkdir(out.slice(0, out.lastIndexOf("/")));
  let completedReads = 0;
  const read = async (): Promise<CatalogRead<CatalogEntry>> => {
    const catalog = await readCatalog({ fetch: o.fetch, base });
    completedReads += 1;
    return catalog;
  };
  const first = await read();
  o.log(`listed before: ${first.ours.length} ${first.ours.map((i) => i.resource).join(", ")}`);

  const sent: Array<Record<string, unknown>> = [];
  const paid: Paid[] = [];
  let result: Listing<CatalogEntry>;
  let error: string | null = null;
  try {
    if (run.isPaying) {
      const observe: typeof fetch = (input, init) => {
        // The x402 fetch wrapper passes a Request (headers inside it), not an init object.
        const sig = (input instanceof Request ? input.headers : new Headers(init?.headers)).get("payment-signature");
        if (sig) sent.push(JSON.parse(Buffer.from(sig, "base64").toString("utf8")) as Record<string, unknown>);
        return o.fetch(input, init);
      };
      const pay = await o.buildPayFetch(observe);
      for (const [path, body] of [["/v1/risk-check", SUBJECT], ["/v1/risk-check/batch", { requests: [SUBJECT] }]] as const) {
        const before = sent.length;
        const res = await pay(`${base}${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(60_000) });
        const payload = sent[before] ?? {};
        const carried = (payload.extensions as CatalogEntry["extensions"])?.bazaar;
        const transaction = o.settlementReceipt(res.headers)?.transaction ?? null;
        paid.push({ path, status: res.status, transaction, payment_carried_bazaar: Boolean(carried) });
        o.log(`paid ${path}: HTTP ${res.status}, tx ${transaction ?? "none"}; payment carried bazaar: ${Boolean(carried)} (method ${carried?.info?.input?.method ?? "-"})`);
      }
    }
    result = await readUntilListed({ want, first, hasPaid: run.isPaying, pollMs: run.pollMs, read, now: o.now, sleep: o.sleep });
  } catch (err) {
    if (sent.length === 0) throw err;
    error = err instanceof Error ? err.message : String(err);
    // No answer: what was listed before the failure is not said to be listed after the payments.
    result = { listed: [], total: first.total, isAllListed: false, reads: completedReads };
  }

  for (const w of want) {
    const e = result.listed.find((i) => i.resource === w);
    o.log(
      e
        ? `LISTED ${w} · updated ${e.lastUpdated} · ${e.serviceName} · tags ${JSON.stringify(e.tags)} · icon ${e.iconUrl ? "yes" : "no"} · ${e.accepts?.length} networks · method ${e.extensions?.bazaar?.info?.input?.method ?? "-"}`
        : error === null
          ? `NOT LISTED ${w}`
          : `NOT READ ${w}: ${error}`,
    );
  }
  const report = {
    timestamp: new Date(o.now()).toISOString(),
    base,
    catalog_total: result.total,
    catalog_reads: result.reads,
    payments_sent: sent.length,
    paid,
    listed: result.listed.map((i) => ({
      resource: i.resource,
      lastUpdated: i.lastUpdated ?? null,
      serviceName: i.serviceName ?? null,
      tags: i.tags ?? [],
      iconUrl: i.iconUrl ?? null,
      quality: i.quality ?? null,
      method: i.extensions?.bazaar?.info?.input?.method ?? null,
      accepts: (i.accepts ?? []).map((a) => ({ network: a.network, amount: a.amount ?? a.maxAmountRequired })),
    })),
    all_listed: result.isAllListed,
    error,
  };
  o.write(out, JSON.stringify(report, null, 2));
  return report.all_listed && error === null && paid.every((p) => p.transaction !== null) ? 0 : 1;
}
