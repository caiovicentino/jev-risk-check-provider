import { addBlocks, authorizationKey, backfillFamilies, EOA_KINDS, indexFamilies, KIND_RANK, kindForDelegate, newActivity, ownForwarding, replacesEntry, rescanPending, sampledDelegates, scanActivity, settledDelegates, settleForwarders, WATCH_CHAINS, type DelegateVerdict, type Family, type FamilyIndex, type KitWatchCoverage, type KitWatchLookup, type PendingRead, type Registry, type ScanDeps, type ScanResult, type WatchChain, type WatchEntry } from "../src/kit-watch.js";
import { kitWatchRpc } from "../src/kit-watch-rpc.js";
import type { WorkerEnv } from "./runtime.js";

// Kit watch in production. A cron (every minute) scans the new blocks of Ethereum and
// Base with src/kit-watch.ts and keeps what it finds in KV; evaluations read it. All of
// it is private: the registry is seeded by scripts/kit-registry.ts --upload (partly
// GPL-derived), the rest is the provider's own observation.

export const KW = {
  registry: "kw:registry",
  learned: "kw:learned",
  stats: "kw:stats",
  lease: "kw:lease",
  delegates: (chain: WatchChain) => `kw:delegates:${chain}`,
  cursor: (chain: WatchChain) => `kw:cursor:${chain}`,
  pending: (chain: WatchChain) => `kw:pending:${chain}`,
  address: (address: string) => `kw:a:${address}`,
};
export const WATCH_TTL_S = 365 * 86400;
const DELEGATE_BENIGN_TTL_S = 30 * 86400;
const NO_CODE_TTL_S = 86400;
/**
 * A Worker invocation may make at most 1,000 KV operations, and the cron's one invocation also
 * retries queued credits (up to ~100) and refreshes ScamSniffer. Current watch entries are read in
 * bulk (one operation per 100 keys, at most MAX_ENTRIES_READ entries per chain per run), and each
 * chain writes at most `PLAN[chain].writes` entries per run, the most severe first: the watch
 * stays under ~760 operations, and the whole invocation under ~870, whatever a crafted transaction
 * flags. What the caps leave out is counted as a hole.
 */
const BULK_READ = 100;
const MAX_ENTRIES_READ = 2_000;
/**
 * Watch-entry writes per UTC day, both chains together. Workers Paid includes 1M KV writes a
 * month and the cron's own bookkeeping takes up to ~260k of them; a busy day writes a few thousand
 * entries. The last part of the budget is kept for the most severe kinds (kit contracts and
 * delegations to labelled poisoners and sweepers), and each run writes the most severe first.
 */
export const DAILY_WRITE_BUDGET = 25_000;
const RESERVED_WRITES = 5_000;
const RESERVED_MIN_RANK = KIND_RANK.drainer_kit_contract;
/**
 * Reads still failing after the RPC's retries, and a threat's authorizations past the run's
 * evaluation budget, wait in one KV value per chain (written at most once a run, never once per
 * address) and are evaluated before new work. A read a day old, or pushed out of a full queue, is
 * abandoned and counted as a hole in the coverage. The queue absorbs a flood of delegations to a
 * threat: at each chain's budget a run works off hundreds of them.
 */
export const PENDING_MAX = 10_000;
const PENDING_TTL_S = 86400;
/**
 * Queued items retried per chain per run, chosen by cost in queue order: any number whose delegate
 * has since settled (nothing left to do), a threat's authorizations up to the run's evaluation
 * budget, and at most READ_RETRY_PER_RUN reads (creations, delegates still to classify), so an RPC
 * outage that queued thousands of reads cannot make one run retry them all.
 */
const PENDING_RETRY_PER_RUN = 2_000;
const READ_RETRY_PER_RUN = 100;
/** /status marks a chain degraded at this many queued reads. */
export const PENDING_DEGRADED = 50;
/** The cron runs every minute: stats older than 3 minutes mean the watch has stalled. */
const KIT_WATCH_STALE_S = 180;
/**
 * A run holds the lease from its start until the stats it writes last record its release. A run
 * that finds the lease held skips; a lease never released (a run that died) lapses after this.
 * Runs take up to ~90 s when the cron is placed far from the RPC endpoints, so it is minutes, not
 * the cron's cadence.
 */
export const LEASE_MS = 5 * 60 * 1000;
/**
 * A run starts no segment once it has lasted this long: endpoints that answer slowly but validly
 * are never dropped, and a run that outlasted its lease let a second one scan the same blocks
 * (2026-12-04 review). Half the lease is left for the segment under way and the run's writes.
 */
export const RUN_BUDGET_MS = LEASE_MS / 2;
/**
 * A run fetches no block once it has lasted this long: the segment under way ends at its last
 * batch fetched, and the next run goes on from there. The budget alone left that segment
 * unbounded: 10 batches of up to 15 s each, more once a batch is split (2026-12-05 review). The
 * minute left is for the batch in flight and the run's writes. Each chain has its slice of this
 * limit (`runKitWatch`). A run's other work (the head, the queued reads, the probes) is bounded by
 * counts, not by this clock.
 */
export const RUN_LIMIT_MS = LEASE_MS - 60_000;
/**
 * The coverage accounting the stats follow (provider 0.6.4): every hole counted, and the start of
 * the current unbroken coverage kept. Stats from before it are migrated once (`scanChain`).
 */
export const COVERAGE_V = 2;
/**
 * Code reads that failed before v0.6.2 and were dropped, never re-read: `degraded_reads` froze at
 * these values at the v0.6.2 deploy (2026-10-02 15:15 UTC; no read failed after it). They are holes
 * below `complete_through`, counted once when a chain's earlier stats are migrated.
 */
export const LEGACY_DROPPED_READS: Record<WatchChain, number> = { "eip155:1": 9_884, "eip155:8453": 2_090 };

/**
 * `writes`: watch entries a run may write for the chain. `evaluations`: authorizations to threats it
 * may evaluate (each a signature recovery, a code read and at most one entry), a little under
 * `writes` so that the entries a run's other findings add still fit. Ethereum carries the floods of
 * delegations (address-poisoning look-alikes), so it gets the larger share.
 */
type ChainPlan = { confirmations: number; perRun: number; start: number; maxLag: number; writes: number; evaluations: number; segment: number };
const PLAN: Record<WatchChain, ChainPlan> = {
  // ~5 blocks a minute; a run catches up to 15, in segments of 10.
  "eip155:1": { confirmations: 2, perRun: 15, start: 5, maxLag: 1800, writes: 450, evaluations: 400, segment: 10 },
  // ~300 blocks a minute since the Denim upgrade (2026-11-05 18:00 UTC, 200 ms blocks; 2 s before it):
  // a run catches up to 900. The same times as before: 20 s of confirmations, at most 6 h behind
  // before the watch skips ahead, and segments of 20 s (100 blocks), so each scan's bounds (probes,
  // authorizations kept) still cover the same stretch of chain time.
  "eip155:8453": { confirmations: 100, perRun: 900, start: 300, maxLag: 108000, writes: 250, evaluations: 200, segment: 100 },
};

export type ChainStats = {
  cursor: number;
  head: number;
  last_run: string;
  scanned_blocks: number;
  flagged: Partial<Record<WatchEntry["k"], number>>;
  delegates: number;
  /** The last 10 ranges skipped after outages. */
  gaps: Array<{ from: number; to: number; at: string }>;
  /**
   * Every hole ever recorded: each range skipped (the list above keeps the last 10), each read
   * abandoned, each activity dropped past a bound, each watch entry the write caps left out, and
   * (from the migration) the reads dropped before v0.6.2.
   */
  gaps_total?: number;
  /** The first block of the current unbroken coverage: every hole moves it past itself (since 0.6.4). */
  unbroken_since?: number;
  /** The coverage accounting these stats follow (COVERAGE_V); absent before 0.6.4. */
  coverage_v?: number;
  /** The block batch the scan last measured for this chain, so a run starts where the last one left off. */
  block_batch?: number;
  /** Code reads that failed after the RPC's retries, each queued for a later run. */
  degraded?: number;
  /** Authorizations to a delegate with a settled, harmless verdict: counted, with nothing to evaluate (since 0.6.6). */
  settled?: number;
  /** Reads queued now, recovered from the queue, and abandoned (a day old, or the queue full). */
  pending?: number;
  recovered?: number;
  abandoned?: number;
  /** Entries not written: over the per-run cap or the daily write budget. */
  dropped?: number;
  /** The UTC day `writes_today` and `dropped_today` count. */
  day?: string;
  writes_today?: number;
  dropped_today?: number;
  error?: string;
};
/** `lease_released`: the lease (its start time) the run that wrote these stats held and released. */
export type KitWatchStats = { updated_at: string; chains: Partial<Record<WatchChain, ChainStats>>; lease_released?: number };

/** Every hole in a chain's coverage (stats from before 0.6.2 have only the list). */
export function gapCount(c: Pick<ChainStats, "gaps" | "gaps_total">): number {
  return Math.max(c.gaps_total ?? 0, c.gaps?.length ?? 0);
}

async function readJson<T>(env: WorkerEnv, key: string, fallback: T): Promise<T> {
  const raw = env.RATE ? await env.RATE.get(key) : null;
  return raw ? (JSON.parse(raw) as T) : fallback;
}

/** One queue entry per read: a creation by its address, an authorization by its whole signed tuple. */
const pendingKey = (p: PendingRead) => (p.creation ? `c:${p.creation.address}` : p.authorization ? `a:${authorizationKey(p.authorization.raw)}` : "");
const blockOf = (p: PendingRead) => (p.creation ?? p.authorization)?.block ?? -1;

/** What a run reads for a chain before scanning it, in the run's one round of KV reads. */
type ChainInputs = { delegatesRaw: string | null; queueRaw: string | null };
/** A chain's part of the run's time: `spent` once no segment may start (after `shareMs`), `over` once no block may be fetched (`limitMs` into the run). */
type ChainTime = { spent: () => boolean; over: () => boolean; shareMs: number; limitMs: number };

/** One chain: queued reads, then cursor → scan → watchlist, delegates, learned families. Returns those families and the chain's verdicts. */
async function scanChain(env: WorkerEnv, chain: WatchChain, families: FamilyIndex, stats: KitWatchStats, inputs: ChainInputs, opts: { fetchImpl?: typeof fetch | undefined; now: number; time?: ChainTime }): Promise<{ learned: Family[]; verdicts: Iterable<DelegateVerdict> }> {
  const kv = env.RATE;
  if (!kv) return { learned: [], verdicts: [] };
  const plan = PLAN[chain];
  const prev: ChainStats = stats.chains[chain] ?? { cursor: 0, head: 0, last_run: "", scanned_blocks: 0, flagged: {}, delegates: 0, gaps: [] };
  // The block batch starts where the last run's measurement left it.
  const rpc = kitWatchRpc(chain, { timeoutMs: 15000, blockBatch: prev.block_batch, turn: Math.floor(opts.now / 60_000), ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}) });
  const nowS = Math.floor(opts.now / 1000);
  const today = new Date(opts.now).toISOString().slice(0, 10);
  const head = (await rpc.head()) - plan.confirmations;
  // The cursor lives in the stats (one write per run); kw:cursor:<chain> only seeds it (backfill upload).
  const stored = prev.cursor > 0 ? prev.cursor : Number((await kv.get(KW.cursor(chain))) ?? Number.NaN);
  let from = Number.isFinite(stored) ? stored + 1 : head - plan.start + 1;

  // Coverage is reported, never implied: every hole is counted, and the start of the current
  // unbroken coverage moves past it. Stats from before this accounting are migrated once: the reads
  // dropped before v0.6.2 become holes, and unbroken coverage starts with this run's first block.
  const migrating = prev.coverage_v !== COVERAGE_V;
  let holes = gapCount(prev) + (migrating && prev.scanned_blocks > 0 ? LEGACY_DROPPED_READS[chain] : 0);
  let unbrokenSince = migrating ? from : (prev.unbroken_since ?? from);
  const hole = (count: number, block: number) => {
    if (count <= 0) return;
    holes += count;
    unbrokenSince = Math.max(unbrokenSince, block + 1);
  };
  let gaps = prev.gaps;
  // Too far behind (an outage): skip ahead and record the gap, but only to a head whose block an
  // endpoint other than the head's serves. One endpoint answering a head past the chain would
  // otherwise move the cursor past blocks that do not exist yet, and every later run would scan
  // nothing while its lag read 0 (2026-11-09 review); one serving another chain answers its blocks
  // too (2026-11-10 review), unless it names that chain (`eth_chainId`, since 2026-11-11). An
  // unconfirmed head throws: the run records the error, moves nothing.
  if (head - from > plan.maxLag) {
    await rpc.confirm(head).catch((err: unknown) => {
      throw new Error(`not skipping ahead to an unconfirmed head: ${err instanceof Error ? err.message : String(err)}`);
    });
    gaps = [...gaps, { from, to: head - plan.maxLag, at: new Date(opts.now).toISOString() }].slice(-10);
    hole(1, head - plan.maxLag);
    from = head - plan.maxLag + 1;
  }
  const to = Math.min(head, from + plan.perRun - 1);
  const delegates = new Map(Object.entries(inputs.delegatesRaw ? (JSON.parse(inputs.delegatesRaw) as Record<string, DelegateVerdict>) : {}));
  const delegatesBefore = JSON.stringify([...delegates]);
  const deps: ScanDeps = { chain, call: rpc.call, simulate: rpc.simulate, families, delegates, maxProbes: 6, now: () => nowS, budget: { evaluations: plan.evaluations } };
  // Forwarding verdicts that do not generalize by what they record (before v0.6.0 no code was recorded) are settled a few a run.
  await settleForwarders(delegates, rpc.call, nowS);
  // Authorizations to a delegate with a settled, harmless verdict are counted, never kept; of one
  // whose re-probe can flag only the probed account, only the probe's candidates are kept.
  const settled = settledDelegates(delegates, nowS);
  const sampled = sampledDelegates(delegates, nowS);
  const learned: Family[] = [];
  const entries: ScanResult["entries"] = [];

  // Reads that failed on earlier runs come first: a day-old one is abandoned, the rest are retried.
  const queueBefore = inputs.queueRaw ?? "[]";
  const queued = JSON.parse(queueBefore) as PendingRead[];
  let queue = queued.filter((p) => nowS - p.q <= PENDING_TTL_S);
  const expired = queued.filter((p) => nowS - p.q > PENDING_TTL_S);
  for (const p of expired) hole(1, blockOf(p));
  let abandoned = expired.length;
  let recovered = 0;
  if (queue.length) {
    const retry: PendingRead[] = [];
    const rest: PendingRead[] = [];
    let threats = 0;
    let reads = 0;
    for (const p of queue) {
      const d = p.authorization?.delegate;
      const cls = d ? delegates.get(d)?.class : undefined;
      const cost = d && settled(d) ? "none" : cls === "poisoner" || cls === "sweeper" || cls === "forwarder" ? "evaluation" : "read";
      const take = retry.length < PENDING_RETRY_PER_RUN && (cost === "none" || (cost === "evaluation" ? threats++ < plan.evaluations : reads++ < READ_RETRY_PER_RUN));
      (take ? retry : rest).push(p);
    }
    const res = await rescanPending(retry, deps);
    entries.push(...res.entries);
    learned.push(...res.learned);
    // Recovered: only what this run evaluated; anything it could not is back in the queue.
    recovered = Math.max(0, retry.length - new Set(res.pending.map(pendingKey)).size);
    queue = [...rest, ...res.pending];
    hole(res.holes.count, res.holes.block);
  }

  let scanned = 0;
  let degraded = 0;
  let skipped = 0;
  // A segment whose blocks no endpoint serves ends this run's scan: the segments before it are kept,
  // and the next run starts with it (never skipped). The reason is recorded as the chain's error.
  let scannedTo = from - 1;
  let blockError: string | null = null;
  for (let n = from; n <= to; n += plan.segment) {
    if (opts.time?.spent()) {
      blockError = `this chain's share of the run's time budget (${Math.round(opts.time.shareMs / 1000)} s) was spent before block ${n}`;
      break;
    }
    let end = Math.min(to, n + plan.segment - 1);
    const act = newActivity();
    try {
      // Each batch's block bodies are dropped once its activity is taken: full blocks are large.
      const reached = await rpc.eachBlocks(n, end, (blocks) => void addBlocks(act, blocks, chain, settled, sampled), opts.time?.over);
      if (reached < end) {
        // The limit came with the segment under way: the blocks fetched are scanned as a shorter
        // segment. Giving them up would leave a chain whose endpoints are slow at the same block,
        // run after run (2026-12-05 review of this fix).
        blockError = `blocks ${reached + 1}-${end} not fetched: the run had lasted ${Math.round((opts.time?.limitMs ?? 0) / 1000)} s, this chain's limit`;
        if (reached < n) break;
        end = reached;
      }
    } catch (err) {
      blockError = String(err).slice(0, 700);
      break;
    }
    const res = await scanActivity(act, deps);
    entries.push(...res.entries);
    learned.push(...res.learned);
    scanned += act.blocks;
    skipped += act.settled;
    degraded += res.stats.degraded;
    queue.push(...res.pending);
    hole(res.holes.count, res.holes.block);
    scannedTo = end;
    if (blockError) break;
  }
  // One entry per read; a full queue gives way at its oldest reads.
  const seen = new Set<string>();
  queue = queue.filter((p) => {
    const key = pendingKey(p);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  if (queue.length > PENDING_MAX) {
    const oldest = new Set([...queue].sort((a, b) => a.q - b.q).slice(0, queue.length - PENDING_MAX));
    abandoned += oldest.size;
    for (const p of oldest) hole(1, blockOf(p));
    queue = queue.filter((p) => !oldest.has(p));
  }

  // First sighting wins; a stronger kind replaces a weaker one.
  const merged = new Map<string, WatchEntry>();
  for (const { address, entry } of entries) {
    const m = merged.get(address);
    if (!m || KIND_RANK[entry.k] > KIND_RANK[m.k]) merged.set(address, entry);
  }
  const ordered = [...merged].sort(([, a], [, b]) => KIND_RANK[b.k] - KIND_RANK[a.k]);
  // The daily budget is shared: what the other chain wrote today counts too.
  const otherWrites = WATCH_CHAINS.reduce((n, c) => n + (c !== chain && stats.chains[c]?.day === today ? (stats.chains[c]?.writes_today ?? 0) : 0), 0);
  let writes = prev.day === today ? (prev.writes_today ?? 0) : 0;
  let runWrites = 0;
  let dropped = 0;
  // An entry the caps leave out is a hole too: a verdict on that address would not see it.
  const drop = (entry: WatchEntry) => {
    dropped++;
    hole(1, entry.b ?? to);
  };
  // Most severe first. The current entries come in bulk reads; only a new or stronger entry is
  // written, within the run's cap and the daily budget (the last part of it kept for the most
  // severe kinds). An entry past MAX_ENTRIES_READ is not read, and counts as a hole.
  for (let i = 0; i < ordered.length; i += BULK_READ) {
    const chunk = ordered.slice(i, i + BULK_READ);
    if (i >= MAX_ENTRIES_READ) {
      for (const [, entry] of chunk) drop(entry);
      continue;
    }
    const olds = await kv.get(
      chunk.map(([address]) => KW.address(address)),
      { type: "text" },
    );
    const puts: Array<Promise<void>> = [];
    for (const [address, entry] of chunk) {
      const raw = olds.get(KW.address(address)) ?? null;
      const old = raw ? (JSON.parse(raw) as WatchEntry) : null;
      if (old && !replacesEntry(old, entry)) continue;
      const left = DAILY_WRITE_BUDGET - otherWrites - writes;
      if (runWrites >= plan.writes || left <= 0 || (left <= RESERVED_WRITES && KIND_RANK[entry.k] < RESERVED_MIN_RANK)) {
        drop(entry);
        continue;
      }
      // First seen carries over, except from another delegate's entry (another delegation).
      const carried = old && !(old.k === entry.k && old.d !== entry.d);
      puts.push(kv.put(KW.address(address), JSON.stringify(carried ? { ...entry, t: Math.min(old.t, entry.t) } : entry), { expirationTtl: WATCH_TTL_S }));
      writes++;
      runWrites++;
      prev.flagged[entry.k] = (prev.flagged[entry.k] ?? 0) + 1;
    }
    await Promise.all(puts);
  }
  // Benign verdicts expire (a delegate seen again is simply re-probed); malicious ones never do. A
  // delegate that had no code expires after a day: code can still be deployed at its address
  // (CREATE2), and its authorizations would then run it.
  const cutoff = nowS - DELEGATE_BENIGN_TTL_S;
  for (const [d, v] of delegates) if (((v.class === "not_forwarding" || v.class === "unprobed") && v.at < cutoff) || (v.code_kind === "none" && v.at < nowS - NO_CODE_TTL_S)) delegates.delete(d);
  const queueAfter = JSON.stringify(queue);
  await Promise.all([
    JSON.stringify([...delegates]) !== delegatesBefore ? kv.put(KW.delegates(chain), JSON.stringify(Object.fromEntries(delegates))) : undefined,
    queueAfter !== queueBefore ? kv.put(KW.pending(chain), queueAfter) : undefined,
  ]);
  stats.chains[chain] = {
    ...prev,
    cursor: Math.max(scannedTo, prev.cursor, from - 1),
    head,
    last_run: new Date().toISOString(),
    scanned_blocks: prev.scanned_blocks + scanned,
    delegates: delegates.size,
    gaps,
    gaps_total: holes,
    unbroken_since: unbrokenSince,
    coverage_v: COVERAGE_V,
    block_batch: rpc.blockBatchSize(),
    degraded: (prev.degraded ?? 0) + degraded,
    settled: (prev.settled ?? 0) + skipped,
    pending: queue.length,
    recovered: (prev.recovered ?? 0) + recovered,
    abandoned: (prev.abandoned ?? 0) + abandoned,
    dropped: (prev.dropped ?? 0) + dropped,
    day: today,
    writes_today: writes,
    dropped_today: (prev.day === today ? (prev.dropped_today ?? 0) : 0) + dropped,
  };
  if (degraded || abandoned || dropped || holes > gapCount(prev)) console.warn(`kit watch ${chain}: ${degraded} code reads queued, ${queue.length} pending, ${abandoned} abandoned, ${dropped} entries not written (caps), ${holes} holes in all`);
  const done = stats.chains[chain] as ChainStats;
  if (blockError) {
    console.error(`kit watch ${chain}: scanned to ${done.cursor} of ${to}; ${blockError}`);
    done.error = blockError;
  } else delete done.error;
  return { learned, verdicts: delegates.values() };
}

/** The cron: both chains, bounded work per run; a lease held for the whole run keeps runs apart. */
export async function runKitWatch(env: WorkerEnv, opts: { fetchImpl?: typeof fetch; now?: number; clock?: () => number } = {}): Promise<KitWatchStats | null> {
  const kv = env.RATE;
  if (!kv || env.KIT_WATCH === "off") return null;
  const now = opts.now ?? Date.now();
  // The time budget follows the real clock, whatever `now` the caller gave the run.
  const clock = opts.clock ?? (() => Date.now());
  const started = clock();
  // Each chain gets an equal share of what is left of the budget when its turn comes, and never
  // less than an equal share of the whole: with one budget for the run, a slow chain scanned first
  // left the other no segment at all, run after run (2026-12-05 review). Its segment under way
  // ends at the end of its slice of the run's limit (of two chains, the first at half of it, the
  // last at the limit itself), so the chains after it keep theirs.
  const timeFor = (i: number): ChainTime => {
    const at = clock();
    const shareMs = Math.max(RUN_BUDGET_MS / WATCH_CHAINS.length, (started + RUN_BUDGET_MS - at) / (WATCH_CHAINS.length - i));
    const limitMs = (RUN_LIMIT_MS * (i + 1)) / WATCH_CHAINS.length;
    return { spent: () => clock() >= at + shareMs, over: () => clock() >= started + limitMs, shareMs, limitMs };
  };
  // One round of KV reads for the whole run (a cron placed far away pays ~0.3 s per round): the
  // lease, the stats, the families, and each chain's delegates and queue.
  const [leaseRaw, statsRaw, registryRaw, learnedRaw, ...chainRaw] = await Promise.all([
    kv.get(KW.lease),
    kv.get(KW.stats),
    kv.get(KW.registry),
    kv.get(KW.learned),
    ...WATCH_CHAINS.flatMap((c) => [kv.get(KW.delegates(c)), kv.get(KW.pending(c))]),
  ]);
  const stats: KitWatchStats = statsRaw ? (JSON.parse(statsRaw) as KitWatchStats) : { updated_at: "", chains: {} };
  const lease = Number(leaseRaw ?? 0);
  // Another run holds the lease until the stats it writes last record its release.
  if (now - lease < LEASE_MS && stats.lease_released !== lease) return null;
  await kv.put(KW.lease, String(now), { expirationTtl: LEASE_MS / 1000 });
  // From here on the lease is released whatever happens (the stats write in `finally`).
  try {
    const registry: Registry = registryRaw ? (JSON.parse(registryRaw) as Registry) : { updated_at: "", families: [] };
    const learned: Family[] = learnedRaw ? (JSON.parse(learnedRaw) as Family[]) : [];
    const families = indexFamilies({ updated_at: registry.updated_at, families: [...registry.families, ...learned] });
    const newlyLearned: Family[] = [];
    const verdicts: DelegateVerdict[] = [];
    for (const [i, chain] of WATCH_CHAINS.entries()) {
      try {
        const inputs = { delegatesRaw: chainRaw[2 * i] ?? null, queueRaw: chainRaw[2 * i + 1] ?? null };
        const scanned = await scanChain(env, chain, families, stats, inputs, { fetchImpl: opts.fetchImpl, now, time: timeFor(i) });
        newlyLearned.push(...scanned.learned);
        verdicts.push(...scanned.verdicts);
      } catch (err) {
        console.error(`kit watch ${chain} failed: ${String(err).slice(0, 200)}`);
        const prev = stats.chains[chain];
        if (prev) prev.error = String(err).slice(0, 200);
        else stats.chains[chain] = { cursor: 0, head: 0, last_run: new Date(now).toISOString(), scanned_blocks: 0, flagged: {}, delegates: 0, gaps: [], error: String(err).slice(0, 200) };
      }
    }
    const fresh = newlyLearned.filter((f, i) => !learned.some((l) => l.id === f.id) && newlyLearned.findIndex((x) => x.id === f.id) === i);
    // Learned forwarder families from before v0.6.21 take their code from a verdict that recorded it.
    const backfilled = backfillFamilies(learned, verdicts);
    if (fresh.length || backfilled) await kv.put(KW.learned, JSON.stringify([...learned, ...fresh]));
  } finally {
    // The run is always recorded, so /status can tell a stalled watch from a quiet one, and the
    // lease is released with it (no extra write): the next run may start at once.
    stats.updated_at = new Date().toISOString();
    stats.lease_released = now;
    await kv.put(KW.stats, JSON.stringify(stats));
  }
  return stats;
}

const FAMILY_TTL_MS = 5 * 60 * 1000;
/** How old a cached copy of the verdicts may be when one an entry names is missing from it. */
const FRESH_DELEGATES_MS = 60 * 1000;
/** Addresses one evaluation may look up in the watch (a bulk read takes at most 100 keys). */
const LOOKUP_MAX = 100;
let familyCache: { at: number; value: Promise<{ index: FamilyIndex; asOf: string; coverage: KitWatchCoverage }> } | null = null;
const delegateCache = new Map<WatchChain, { at: number; value: Promise<Record<string, DelegateVerdict>> }>();

/**
 * The coverage clock from the cron's stats: the cursor is the last block a run read; every hole
 * ever recorded and every read still queued is stated next to it, so it never implies unbroken
 * coverage that the watch does not have.
 */
export function coverageOf(stats: KitWatchStats): KitWatchCoverage {
  const complete_through: Record<string, number> = {};
  const gaps: Record<string, number> = {};
  const pending: Record<string, number> = {};
  const unbroken_since: Record<string, number> = {};
  for (const chain of WATCH_CHAINS) {
    const c = stats.chains[chain];
    if (!c || !(c.cursor > 0)) continue;
    complete_through[chain] = c.cursor;
    const holes = gapCount(c);
    if (holes) gaps[chain] = holes;
    if (c.pending) pending[chain] = c.pending;
    // Only stats that follow the full accounting state where unbroken coverage starts.
    if (c.coverage_v === COVERAGE_V && typeof c.unbroken_since === "number" && c.unbroken_since > 0) unbroken_since[chain] = c.unbroken_since;
  }
  return {
    complete_through,
    ...(Object.keys(gaps).length ? { gaps } : {}),
    ...(Object.keys(pending).length ? { pending } : {}),
    ...(Object.keys(unbroken_since).length ? { unbroken_since } : {}),
  };
}

/** The watch in /status: coverage and counts per chain, never an address. */
export function kitWatchStatus(st: KitWatchStats, nowMs: number): Record<string, unknown> {
  // Stats older than the cron's cadence allows mean the watch has stalled, whatever lag they last recorded.
  const age = Math.max(0, Math.round((nowMs - Date.parse(st.updated_at)) / 1000));
  const stale = !Number.isFinite(age) || age > KIT_WATCH_STALE_S;
  const today = new Date(nowMs).toISOString().slice(0, 10);
  const chains: Record<string, Record<string, unknown> & { status: string }> = {};
  for (const [chain, c] of Object.entries(st.chains)) {
    if (!c) continue;
    const pending = c.pending ?? 0;
    const sameDay = c.day === today;
    chains[chain] = {
      // Many reads waiting means the scan is not seeing everything it reads past.
      status: c.error ? "error" : pending >= PENDING_DEGRADED ? "degraded" : "ok",
      lag_blocks: Math.max(0, c.head - c.cursor),
      scanned_blocks: c.scanned_blocks,
      flagged: c.flagged,
      delegates_classified: c.delegates,
      gaps: gapCount(c),
      ...(c.coverage_v === COVERAGE_V && typeof c.unbroken_since === "number" ? { unbroken_since: c.unbroken_since } : {}),
      pending_reads: pending,
      ...(c.degraded ? { degraded_reads: c.degraded } : {}),
      ...(c.settled ? { settled_authorizations: c.settled } : {}),
      ...(c.recovered ? { recovered_reads: c.recovered } : {}),
      ...(c.abandoned ? { abandoned_reads: c.abandoned } : {}),
      writes_today: sameDay ? (c.writes_today ?? 0) : 0,
      dropped_today: sameDay ? (c.dropped_today ?? 0) : 0,
      ...(c.dropped ? { dropped_entries: c.dropped } : {}),
      ...(c.error ? { error: c.error } : {}),
    };
  }
  return {
    status: stale ? "stale" : Object.values(chains).some((c) => c.status !== "ok") ? "degraded" : "ok",
    updated_at: st.updated_at,
    age_s: Number.isFinite(age) ? age : null,
    chains,
    note: "EIP-7702 delegations to poisoners and sweepers, and new drainer-kit deployments, observed block by block; the list itself is private",
  };
}

async function loadFamilies(env: WorkerEnv): Promise<{ index: FamilyIndex; asOf: string; coverage: KitWatchCoverage }> {
  const [registry, learned, stats] = await Promise.all([
    readJson<Registry>(env, KW.registry, { updated_at: "", families: [] }),
    readJson<Family[]>(env, KW.learned, []),
    readJson<KitWatchStats>(env, KW.stats, { updated_at: "", chains: {} }),
  ]);
  if (!registry.families.length) throw new Error("kit watch registry not seeded");
  return { index: indexFamilies({ updated_at: registry.updated_at, families: [...registry.families, ...learned] }), asOf: stats.updated_at || registry.updated_at, coverage: coverageOf(stats) };
}

/** Evaluation-time lookups: watchlist entries per address (KV), families (cached 5 min). */
export function kitWatchLookup(env: WorkerEnv): KitWatchLookup | null {
  const kv = env.RATE;
  if (!kv || env.KIT_WATCH === "off") return null;
  const families = () => {
    if (!familyCache || Date.now() - familyCache.at > FAMILY_TTL_MS) familyCache = { at: Date.now(), value: loadFamilies(env) };
    const value = familyCache.value;
    value.catch(() => (familyCache = null));
    return value;
  };
  const delegates = (chain: WatchChain, maxAgeMs = FAMILY_TTL_MS) => {
    const hit = delegateCache.get(chain);
    if (hit && Date.now() - hit.at < maxAgeMs) return hit.value;
    const value = readJson<Record<string, DelegateVerdict>>(env, KW.delegates(chain), {});
    value.catch(() => delegateCache.delete(chain));
    delegateCache.set(chain, { at: Date.now(), value });
    return value;
  };
  return {
    families: async () => (await families()).index,
    asOf: async () => (await families()).asOf,
    coverage: async () => (await families()).coverage,
    delegate: async (network, delegate) => ((WATCH_CHAINS as readonly string[]).includes(network) ? (await delegates(network as WatchChain))[delegate] : undefined),
    addresses: async (addresses, network) => {
      const out = new Map<string, WatchEntry>();
      const unique = [...new Set(addresses.map((a) => a.toLowerCase()))];
      // One bulk read covers 100 addresses. More cannot all be read, and an unread one must not be
      // signed as clear: the lookup fails, and the verdict says the watch was unavailable.
      if (unique.length > LOOKUP_MAX) throw new Error(`kit watch: ${unique.length} addresses to look up, at most ${LOOKUP_MAX}`);
      const keys = unique.map((a) => KW.address(a));
      // A bulk read is one KV operation; should it fail, the keys are read one by one (at most 100).
      const read = keys.length
        ? await kv.get(keys, { type: "text", cacheTtl: 60 }).catch(async () => new Map<string, string | null>(await Promise.all(keys.map(async (k) => [k, await kv.get(k, { type: "text", cacheTtl: 60 })] as const))))
        : new Map<string, string | null>();
      const raws = unique.map((a) => read.get(KW.address(a)) ?? null);
      unique.forEach((a, i) => {
        const raw = raws[i];
        if (!raw) return;
        const entry = JSON.parse(raw) as WatchEntry;
        // Who controls an EOA holds on every chain; a contract is only itself where it was seen.
        if (EOA_KINDS.has(entry.k) || entry.c === network) out.set(a, entry);
      });
      // A forwarding entry recorded for every account on a delegate holds only while that delegate's
      // verdict generalizes: entries from a verdict reached before v0.6.0's rule, or settled since as
      // not forwarding, flag no one. The probed account's own entry (`fwd-acct-`) always holds.
      // A verdict missing from a cached copy may be newer than it (learned in the same run as the
      // entry): the verdicts are read again once, if the copy is older than a minute. A failed read
      // keeps the entries (as before v0.6.21) rather than failing the whole lookup.
      const shared = [...out].filter(([, e]) => e.k === "forwarding_delegation" && e.d && !ownForwarding(e));
      for (const c of new Set(shared.map(([, e]) => e.c))) {
        const onChain = shared.filter(([, e]) => e.c === c);
        let verdicts = await delegates(c).catch(() => null);
        if (verdicts && onChain.some(([, e]) => !verdicts?.[e.d as string])) verdicts = await delegates(c, FRESH_DELEGATES_MS).catch(() => verdicts);
        if (!verdicts) continue;
        for (const [a, e] of onChain) if (kindForDelegate(verdicts[e.d as string]) !== "forwarding_delegation") out.delete(a);
      }
      return out;
    },
  };
}
