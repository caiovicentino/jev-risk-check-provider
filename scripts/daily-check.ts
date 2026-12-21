// Daily maintenance check (docs/MAINTENANCE.md). Read-only and free: it pays nothing, deploys
// nothing and writes only under .cache/maintenance/. It compares production with the last run:
//
// - production: /healthz, /status (facilitators, offered routes and their margins, attestation,
//   model canary, feeds, kit-watch coverage against the last run) and the unpaid black box (the
//   402 challenge against the offered routes and the price table, 405/422 paths, HTTPS, security
//   headers, identity and discovery documents);
// - the two sources of contract verification, asked from here about a contract both hold;
// - GitHub: CI on main, the feeds workflow, CodeQL and Dependabot alerts, open PRs, the release of
//   the deployed version, and new comments in the upstream threads AGENTS.md §2.6 follows;
// - money: new settlement records (KV `st:*`) with the payer read on-chain, outside payments with
//   the caller's user agent (Cloudflare analytics), and what the paid probes have left to spend;
// - packages: the npm versions against the repository's.
//
//   npx tsx scripts/daily-check.ts [--no-github] [--no-cloudflare]
//
// Exit status 1 when a check fails. Secrets never reach the output or the files: Cloudflare's OAuth
// token and the probe credit token are only sent as request headers. Thread comments are quoted
// as untrusted data, never as instructions. Kit-watch data stays aggregate, as /status serves it.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { NETWORK_PRICES } from "../deploy/pricing.js";
import { RPC_ENDPOINTS } from "../src/rpc.js";
import { SOLANA_MAINNET } from "../src/chains.js";
import { artifactDigest } from "../src/sanctions.js";
import { BLOCKSCOUT_HOSTS, SOURCIFY_HOST, createContractIntel } from "../src/contract-intel.js";
import { bearerToken } from "./bearer.js";

const PRODUCTION = "https://x402check.xyz";
const BASE = process.env.X402CHECK_BASE ?? PRODUCTION;
const REPO = "caiovicentino/jev-risk-check-provider";
const OUT_DIR = ".cache/maintenance";
const STATE_FILE = `${OUT_DIR}/state.json`;
const PAY_TO_EVM = "0xbf88b1f49b5e8ec386289341c4a5ee00bb0e0178";
const PAY_TO_SOL = "Bofhoe2ye2adNQwZJtLepeKrBZq8CtHzRwPJXgWDH69X";
/** Our own probe wallets (eval/paid-fetch.ts): what they pay is not revenue. */
const PROBE_PAYER = "0xb48057e647b2572f5eae241b515fbc58b7ce249e";
const PROBE_PAYERS: ReadonlySet<string> = new Set([PROBE_PAYER, "FxV8erYgrfrHnTvgc7ZWN565ATATZe8LSxoWb7xw2mAX"]);
const USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const WALLET = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
/** Our own GitHub account: its comments are not news. */
const OWN_LOGIN = "caiovicentino";
/**
 * The upstream threads AGENTS.md §2.6 follows. `readThrough`: the newest comment from others that
 * the lead agent has read and recorded in §2.6. A later one that is also newer than our own last
 * comment is reported every day until it is answered or read (move `readThrough` past it), so a
 * reply cannot hide behind the first run's baseline (kora#682 waited 17 days that way). `pull`: a
 * pull request, whose reviews and line comments count too. `bots`: a bot's word counts (a review
 * bot on our own pull request; elsewhere bots are noise).
 */
export const THREADS: ReadonlyArray<{ repo: string; number: number; label: string; readThrough: string; pull?: true; bots?: true }> = [
  { repo: "x402-foundation/x402", number: 2300, label: "x402#2300 (trust provider)", readThrough: "2026-11-06T16:50:30Z", pull: true },
  { repo: "x402-foundation/x402", number: 3597, label: "x402#3597 (our issue)", readThrough: "2026-09-29T07:31:38Z" },
  { repo: "x402-foundation/x402", number: 2422, label: "x402#2422 (risk-check spec)", readThrough: "2026-05-25T16:31:12Z", pull: true },
  { repo: "PayAINetwork/docs", number: 98, label: "PayAI docs#98 (shadow proposal)", readThrough: "2026-09-29T00:00:00Z" },
  { repo: "solana-foundation/kora", number: 682, label: "kora#682 (fee-payer gate)", readThrough: "2026-11-06T15:55:07Z" },
  { repo: "solana-foundation/kora", number: 765, label: "kora#765 (our external_decision draft PR)", readThrough: "2026-12-08T20:25:23Z", pull: true, bots: true },
  { repo: "romudille-bit/agentpay", number: 9, label: "agentpay#9 (pay_to screen)", readThrough: "2026-10-02T16:04:36Z" },
  { repo: "romudille-bit/awesome-x402", number: 1, label: "awesome-x402#1 (our listing PR)", readThrough: "2026-10-01T00:00:00Z", pull: true },
  { repo: "coinbase/agentkit", number: 1613, label: "agentkit#1613 (an \"x402check\" provider for x402check.dev, not ours)", readThrough: "2026-10-31T20:18:43Z", pull: true },
  { repo: "coinbase/agentkit", number: 1402, label: "agentkit#1402 (a neutral beforePayment hook, not ours)", readThrough: "2026-11-04T03:32:02Z" },
];
/** EVM RPCs for networks the evaluation tables do not cover (settlement payers only). */
const EXTRA_RPC: Record<string, readonly string[]> = {
  "eip155:143": ["https://rpc.monad.xyz"],
  "eip155:1329": ["https://evm-rpc.sei-apis.com"],
};

export type Level = "ok" | "info" | "warn" | "fail";
export type Check = { id: string; level: Level; detail: string };

type Route = { network: string; facilitator: string | null; transfer_method: string | null; margin_usd: number | null; margin_pct: number | null; offered?: boolean; reason?: string };
type ChainView = { status: string; lag_blocks: number; gaps: number; unbroken_since?: number; pending_reads: number; error?: string };
export type Status = {
  version: string;
  data: {
    ofac_sdn: { as_of: string; age_days: number; origin: string; digest?: string };
    metamask_phishing: { as_of: string; age_days: number; origin: string };
    scamsniffer: { status?: string; stale?: boolean; refreshed_at?: string };
    kit_watch: { status: string; age_s?: number | null; chains: Record<string, ChainView> };
  };
  refresh: { checked_at: string | null; published_at: string | null; error: string | null };
  payments: Route[] | { status: string };
  facilitators: Array<{ name: string; ok: boolean; error?: string }> | { status: string };
  attestation: { ok: boolean; kid: string; thumbprint: string | null; reason?: string };
  model: { canary: { ok: boolean; stale: boolean; at: string } | null };
};
export type OutsidePayment = { key: string; at: string; network: string; path: string; payer: string; micro: number; ua?: string; country?: string; worker?: boolean; undelivered?: boolean };
export type State = {
  at: string;
  kit_watch?: Record<string, { gaps: number; unbroken_since?: number }>;
  settlements_seen?: string[];
  outside?: OutsidePayment[];
  threads?: Record<string, { comments: number; updated_at: string }>;
  /** Kept for the agent (the session cron's renewal); the check never changes it. */
  cron?: Record<string, unknown>;
};

/** How far behind each chain may be, in blocks: a warning past 5 minutes, a failure past an hour. */
const LAG: Record<string, { warn: number; fail: number }> = { "eip155:1": { warn: 25, fail: 300 }, "eip155:8453": { warn: 1500, fail: 18000 } };

/**
 * `/status` calls the watch stale once its stats are older than 180 s. A run holds its lease for up
 * to 5 minutes and the next one starts within the cron's minute, so stats up to 360 s old are a
 * slow run, not a stalled watch (AGENTS.md §3.8). On 2026-12-09 one run of 122 s made the two-hourly
 * watch fail while the chain's lag was 0, and the next minute's run recorded no new hole. From
 * 2026-12-09 15:00 to 2026-12-10 12:45 UTC, 13 runs took more than 30 s, the longest 57 s, and no
 * invocation failed (Cloudflare's analytics, by the minute); the two days before had runs of up to 155 s.
 */
const KIT_WATCH_STALLED_S = 360;

/** The published feeds release: each list's date, and the OFAC list's SDN.XML digest ("sha256:…"). */
export type Published = { metamask?: string; ofac?: string; ofacDigest?: string };

/**
 * Whether the OFAC list an isolate serves is behind the published one: an earlier date, or, since
 * 0.6.33 says which list it serves, the published date with another list (OFAC published twice that day).
 */
export function ofacBehind(served: Status["data"]["ofac_sdn"], published: Published | undefined): boolean {
  if (!published?.ofac) return false;
  if (served.as_of !== published.ofac) return served.as_of < published.ofac;
  return !!served.digest && !!published.ofacDigest && served.digest !== published.ofacDigest;
}

/** The published lists, from the feeds manifest (pure). The digest is taken only when it is one. */
export function publishedFrom(m: { metamask?: { as_of?: string }; ofac?: { publish_date?: string; xml_sha256?: unknown } } | null): Published {
  const ofacDigest = artifactDigest(m?.ofac?.xml_sha256);
  return { ...(m?.metamask?.as_of ? { metamask: m.metamask.as_of } : {}), ...(m?.ofac?.publish_date ? { ofac: m.ofac.publish_date } : {}), ...(ofacDigest ? { ofacDigest } : {}) };
}

/** Of two isolates' OFAC lists, the one to report: the second when its date is later, or when it is not behind and the first is (pure). */
export function fresherOfac(first: Status["data"]["ofac_sdn"], again: Status["data"]["ofac_sdn"], published: Published): Status["data"]["ofac_sdn"] {
  return again.as_of > first.as_of || (ofacBehind(first, published) && !ofacBehind(again, published)) ? again : first;
}

/** The checks on /status alone, against the last run's state (pure: tested in test/daily-check.test.ts). */
export function statusChecks(status: Status, prev: State | null, published?: Published): Check[] {
  const out: Check[] = [];
  const add = (id: string, level: Level, detail: string) => out.push({ id, level, detail });

  // Facilitators and routes: every offered route must clear its cost.
  if (Array.isArray(status.facilitators)) {
    const down = status.facilitators.filter((f) => !f.ok);
    add("facilitators", down.length ? "fail" : "ok", down.length ? `down: ${down.map((f) => `${f.name} (${f.error ?? "?"})`).join(", ")}` : status.facilitators.map((f) => f.name).join(", "));
  } else add("facilitators", "fail", `unavailable (${status.facilitators.status})`);
  if (Array.isArray(status.payments)) {
    const offered = status.payments.filter((r) => r.offered !== false);
    const losing = offered.filter((r) => r.margin_usd !== null && r.margin_usd <= 0);
    const unknown = offered.filter((r) => r.margin_usd === null);
    const base = offered.find((r) => r.network === "eip155:8453");
    const level: Level = losing.length || !base ? "fail" : unknown.length ? "warn" : "ok";
    add("payments", level, `${offered.length} networks offered${base ? "" : ", Base NOT offered"}; margins ${offered.map((r) => `${short(r.network)} ${r.margin_pct ?? "?"}%`).join(", ")}${losing.length ? `; LOSING: ${losing.map((r) => short(r.network)).join(", ")}` : ""}`);
    const notOffered = status.payments.filter((r) => r.offered === false);
    if (notOffered.length) add("payments.not_offered", "info", notOffered.map((r) => `${short(r.network)} (${r.reason}: ${r.facilitator ?? "none"} ${r.margin_pct ?? "?"}%)`).join(", "));
  } else add("payments", "fail", `unavailable (${status.payments.status})`);

  add("attestation", status.attestation.ok ? "ok" : "fail", status.attestation.ok ? `${status.attestation.kid} ${status.attestation.thumbprint}` : `misconfigured: ${status.attestation.reason ?? "?"}`);
  const canary = status.model.canary;
  add("model_canary", !canary ? "warn" : !canary.ok ? "fail" : canary.stale ? "warn" : "ok", canary ? `ok=${canary.ok} stale=${canary.stale} at ${canary.at}` : "no canary yet");

  // Feeds. /status describes the isolate that answered: a new one serves its embedded lists until
  // its first refresh, so the comparison is with what the feeds branch publishes.
  const d = status.data;
  add("feeds.scamsniffer", d.scamsniffer.stale || d.scamsniffer.status === "unavailable" ? "warn" : "ok", `refreshed ${d.scamsniffer.refreshed_at ?? "?"}${d.scamsniffer.stale ? " (STALE)" : ""}`);
  add("feeds.ofac", ofacBehind(d.ofac_sdn, published) ? "warn" : "ok", `served ${d.ofac_sdn.as_of} (${d.ofac_sdn.origin}), published ${published?.ofac ?? "?"}${ofacBehind(d.ofac_sdn, published) && d.ofac_sdn.as_of === published?.ofac ? ": the same date, another list" : ""}`);
  const mmBehindDays = published?.metamask ? Math.round((Date.parse(published.metamask) - Date.parse(d.metamask_phishing.as_of)) / 86_400_000) : 0;
  add("feeds.metamask", mmBehindDays > 2 ? "warn" : "ok", `served ${d.metamask_phishing.as_of} (${d.metamask_phishing.origin}), published ${published?.metamask ?? "?"}${mmBehindDays > 2 ? `: this isolate is ${mmBehindDays} days behind` : ""}`);
  if (status.refresh.error) add("feeds.refresh", "warn", status.refresh.error);

  // Kit watch: lag, errors, queued work, and whether coverage gained a hole since the last run.
  const kw = d.kit_watch;
  const stalled = kw.status === "stale" && !(typeof kw.age_s === "number" && kw.age_s <= KIT_WATCH_STALLED_S);
  add("kit_watch", stalled ? "fail" : kw.status === "ok" ? "ok" : "warn", `status ${kw.status}, stats ${kw.age_s ?? "?"} s old${kw.status === "stale" && !stalled ? `: a run under way may explain up to ${KIT_WATCH_STALLED_S} s` : ""}`);
  for (const [chain, c] of Object.entries(kw.chains ?? {})) {
    const lag = LAG[chain] ?? { warn: 100, fail: 1000 };
    const was = prev?.kit_watch?.[chain];
    const newGaps = was ? c.gaps - was.gaps : 0;
    const moved = !!was && was.unbroken_since !== undefined && c.unbroken_since !== was.unbroken_since;
    let level: Level = "ok";
    if (c.lag_blocks > lag.warn || c.error || c.pending_reads >= 50 || newGaps > 0 || moved) level = "warn";
    if (c.lag_blocks > lag.fail || newGaps > 1000) level = "fail";
    const parts = [`lag ${c.lag_blocks}`, `gaps ${c.gaps}${was ? ` (${newGaps >= 0 ? "+" : ""}${newGaps} since last run)` : ""}`, `unbroken_since ${c.unbroken_since ?? "?"}${moved ? ` (moved from ${was?.unbroken_since})` : ""}`, `pending ${c.pending_reads}`];
    if (c.error) parts.push(`error: ${clean(c.error, 160)}`);
    add(`kit_watch.${short(chain)}`, level, parts.join(", "));
  }
  return out;
}

/** Uniswap's Permit2: one address on the five chains, verified on each chain's Blockscout and held by Sourcify (read 2026-12-21). */
const VERIFIED_EVERYWHERE = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
export type VerificationSources = Record<string, { blockscout: boolean; sourcify: boolean }>;

/**
 * Contract verification's two sources (src/contract-intel.ts), each asked alone about a contract
 * both hold (pure, given the answers). /status only says the lookups are on. On 2026-12-20
 * Blockscout began to answer programs with a Cloudflare challenge on four chains: every grant to a
 * contract came back "review", no check said so, and it was found a day later by an evaluation
 * that read nothing. With Blockscout closed, Sourcify's "verified" is what is left: a warning. A
 * chain where neither answers fails, in the watch too.
 *
 * Asked from this machine, not from the Worker: a source closed to one and open to the other is
 * not seen (on 2026-12-21 a Worker in the same account got the same answers).
 */
export function verificationCheck(sources: VerificationSources): Check {
  const id = "contract_verification";
  const chains = Object.keys(sources);
  const names = (list: string[]) => list.map(short).join(", ");
  const neither = chains.filter((c) => !sources[c]?.blockscout && !sources[c]?.sourcify);
  const sourcifyOnly = chains.filter((c) => !sources[c]?.blockscout && sources[c]?.sourcify);
  const blockscoutOnly = chains.filter((c) => sources[c]?.blockscout && !sources[c]?.sourcify);
  if (!chains.length) return { id, level: "fail", detail: "no chain was asked" };
  const parts: string[] = [];
  if (neither.length) parts.push(`neither Blockscout nor Sourcify answers for ${names(neither)}: every grant to a contract there is reviewed`);
  if (sourcifyOnly.length) parts.push(`Blockscout gives no answer for ${names(sourcifyOnly)}, Sourcify does: a verified contract that Sourcify does not hold is reviewed there, and so is a proxy known only by its implementation`);
  if (blockscoutOnly.length) parts.push(`Sourcify gives no answer for ${names(blockscoutOnly)}: nothing stands in for Blockscout there`);
  if (!parts.length) return { id, level: "ok", detail: `Blockscout and Sourcify answer for ${names(chains)}` };
  return { id, level: neither.length ? "fail" : "warn", detail: parts.join("; ") };
}

/** Each source alone, through the Worker's own lookup: Blockscout with Sourcify off, then Sourcify with Blockscout's answer refused. */
async function verificationSources(): Promise<VerificationSources> {
  const blockscout = createContractIntel({ sourcifyHost: null, timeoutMs: 8000 });
  const sourcify = createContractIntel({ timeoutMs: 8000, fetchImpl: ((input: string | URL | Request, init?: RequestInit) => (new URL(String(input)).hostname === SOURCIFY_HOST ? fetch(input, init) : Promise.resolve(new Response(null, { status: 503 })))) as typeof fetch });
  const entries = await Promise.all(Object.keys(BLOCKSCOUT_HOSTS).map(async (chain) => {
    const [a, b] = await Promise.all([blockscout(VERIFIED_EVERYWHERE, chain), sourcify(VERIFIED_EVERYWHERE, chain)]);
    return [chain, { blockscout: a.verified === true, sourcify: b.verified === true }] as const;
  }));
  return Object.fromEntries(entries);
}

type Accept = { network: string; amount: string; extra?: Record<string, unknown> };

/** The unpaid 402 challenge must list exactly the offered networks, at the table's prices (pure). */
export function challengeCheck(accepts: Accept[], routes: Route[]): Check {
  const offered = routes.filter((r) => r.offered !== false);
  const want = new Set(offered.map((r) => r.network));
  const got = new Set(accepts.map((a) => a.network));
  const problems: string[] = [];
  for (const n of want) if (!got.has(n)) problems.push(`${short(n)} missing`);
  for (const n of got) if (!want.has(n)) problems.push(`${short(n)} offered but not routed`);
  for (const a of accepts) {
    const price = NETWORK_PRICES[a.network];
    if (price !== undefined && a.amount !== String(Math.round(price * 1e6))) problems.push(`${short(a.network)} amount ${a.amount} ≠ ${Math.round(price * 1e6)}`);
    const permit2 = a.extra?.assetTransferMethod === "permit2";
    const route = offered.find((r) => r.network === a.network);
    if (route && permit2 !== (route.transfer_method === "permit2")) problems.push(`${short(a.network)} transfer method ≠ route`);
  }
  return { id: "blackbox.challenge", level: problems.length ? "fail" : "ok", detail: problems.length ? problems.join("; ") : `${accepts.length} options, prices and transfer methods match` };
}

export type WorkerDay = { date: string; cpu_ms: number; errors: number };
/** A day's CPU past this many times the median of the days before it is reported. */
const CPU_RATIO_WARN = 1.5;

/**
 * The Worker's CPU on the last whole day against the median of the days before it (pure). v0.6.31
 * tripled the kit watch's CPU and no check said so: nothing failed, and the lag stayed 0.
 */
export function cpuCheck(days: readonly WorkerDay[], today: string): Check {
  const whole = days.filter((d) => d.date < today).sort((a, b) => a.date.localeCompare(b.date));
  const last = whole[whole.length - 1];
  const before = whole.slice(0, -1).map((d) => d.cpu_ms).sort((a, b) => a - b);
  if (!last || before.length < 3) return { id: "worker.cpu", level: "info", detail: `${whole.length} whole day(s) of analytics: too few to compare` };
  const mid = Math.floor(before.length / 2);
  const median = before.length % 2 ? (before[mid] as number) : ((before[mid - 1] as number) + (before[mid] as number)) / 2;
  const ratio = median > 0 ? last.cpu_ms / median : Number.POSITIVE_INFINITY;
  const seconds = (ms: number) => `${Math.round(ms / 1000)} s`;
  const detail = `${last.date}: ${seconds(last.cpu_ms)} of CPU, ${ratio.toFixed(2)} times the median of the ${before.length} days before (${seconds(median)}); ${last.errors} failed invocation(s)`;
  return { id: "worker.cpu", level: ratio >= CPU_RATIO_WARN || last.errors > 0 ? "warn" : "ok", detail: ratio >= CPU_RATIO_WARN ? `${detail}. Compare the hours with the deploys (Cloudflare analytics, workersInvocationsAdaptive)` : detail };
}

export type WorkflowRun = { conclusion: string; status: string; createdAt: string; updatedAt?: string };
/** The feeds workflow runs daily: its last run older than this many hours is reported. */
const FEEDS_RUN_MAX_AGE_H = 36;

/**
 * The feeds workflow's last finished run, from its latest runs, newest first (pure). One that did
 * not succeed published nothing, and the lists in use stay as they were (AGENTS.md §3.13): a
 * failure, and a cancelled or timed-out run just as much. A run still under way does not hide the
 * one before it. The watch reports it too: the run of 2026-12-07 failed at 16:58 UTC, after the
 * daily check, and nothing said so for 19 hours.
 *
 * Two false alarms are left out (2026-12-09 review). A waiting run that a newer one replaced is
 * cancelled by the workflow's concurrency group while that newer one is still queued or running: it
 * says nothing, and the newer run will. A run that was run again keeps its first date: its age is
 * counted from when it last changed.
 *
 * What that rule hides (2026-12-10 review): a run that was cancelled for another reason, such as a
 * job that reached its timeout, is passed over as well while a newer run is unfinished. GitHub's run
 * list does not tell the two apart. It lasts until the newer run ends, at most its jobs' timeouts,
 * and that run then says whether the lists were published.
 */
export function feedsRunCheck(runs: readonly WorkflowRun[], now: number): Check {
  const id = "github.feeds";
  const replaced = (r: WorkflowRun, i: number) => r.conclusion === "cancelled" && runs.slice(0, i).some((newer) => newer.status !== "completed");
  const last = runs.find((r, i) => r.status === "completed" && !replaced(r, i));
  if (!last) return { id, level: "fail", detail: runs.length ? `none of the last ${runs.length} run(s) has finished, or each that has was cancelled for a newer one` : "no run" };
  const at = String(last.updatedAt || last.createdAt);
  const age = (now - Date.parse(at)) / 3_600_000;
  const detail = `${clean(at, 40)} ${clean(last.status, 40)}/${clean(String(last.conclusion || "-"), 40)} (${age.toFixed(0)} h ago)`;
  if (last.conclusion !== "success") return { id, level: "fail", detail: `${detail}: nothing was published` };
  // An age that is not a number (a date that cannot be read) is reported too.
  return { id, level: age <= FEEDS_RUN_MAX_AGE_H ? "ok" : "warn", detail };
}

/** What the watch says about the feeds workflow (pure, given how the runs are read): its failure, or that it could not be read. */
export function feedsWatch(read: () => readonly WorkflowRun[], now: number): { fail?: string; warn?: string } {
  try {
    const feeds = feedsRunCheck(read(), now);
    return feeds.level === "fail" ? { fail: `${feeds.id} — ${feeds.detail}` } : {};
  } catch (err) {
    return { warn: `github.feeds — check could not run: ${errorText(err)}` };
  }
}

/**
 * `feeds.embedded` from how `sync-embedded-feeds.ts --check` ended: the check's own line, which names the one case
 * where syncing is not the first step (a snapshot rebuilt by hand that may be the newer list; 2026-12-12 review).
 */
export function embeddedDetail(status: unknown, stderr: unknown): string {
  if (status !== 1) return "could not compare the embedded OFAC snapshot";
  const mark = "sync-embedded-feeds: ";
  const said = (typeof stderr === "string" ? stderr : "").split("\n").filter((line) => line.startsWith(mark)).pop();
  return said ? `${clean(said.slice(mark.length), 600)} (before the next deploy)` : "the embedded OFAC snapshot is not the published release, or records no release: sync it before the next deploy";
}

/** An error for a report line: a failed command's message carries its stderr on lines of its own, so it is cleaned like any text from others. */
export function errorText(err: unknown): string {
  let text: string;
  try {
    text = String(err instanceof Error ? err.message : err);
  } catch {
    text = "an error that has no text";
  }
  return clean(text, 200);
}

/** Text from others (comments, titles, errors) for a terminal and a file: control characters and every invisible one (bidi, zero-width, tags) are blanked. */
export function clean(text: string, max = 240): string {
  const blank = text.replace(/[\u0000-\u001f\u007f-\u009f\p{Default_Ignorable_Code_Point}]/gu, " ").replace(/\s+/g, " ").trim();
  const cut = blank.slice(0, max);
  // An emoji at the cut is dropped whole, not left half (a lone surrogate).
  return /[\uD800-\uDBFF]$/.test(cut) ? cut.slice(0, -1) : cut;
}

function short(network: string): string {
  return ({ "eip155:1": "ethereum", "eip155:8453": "base", "eip155:137": "polygon", "eip155:10": "optimism", "eip155:42161": "arbitrum", "eip155:43114": "avalanche", "eip155:143": "monad", "eip155:1329": "sei", [SOLANA_MAINNET]: "solana" } as Record<string, string>)[network] ?? network;
}

// --- I/O ----------------------------------------------------------------------------------

async function http(path: string, init: RequestInit = {}): Promise<{ status: number; headers: Headers; text: string }> {
  const res = await fetch(path.startsWith("http") ? path : `${BASE}${path}`, { redirect: "manual", ...init, signal: AbortSignal.timeout(30_000) });
  return { status: res.status, headers: res.headers, text: init.method === "HEAD" ? "" : await res.text() };
}
const parse = <T>(text: string): T | null => {
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
};

/** A command's stdout. One that fails throws with its exit `status` and its `stderr`, which `feeds.embedded` reads its line from. */
export function run(cmd: string, args: string[], timeoutMs = 120_000): string {
  return execFileSync(cmd, args, { encoding: "utf8", timeout: timeoutMs, stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024 });
}
function gh<T>(args: string[]): T {
  return JSON.parse(run("gh", args)) as T;
}

function feedsRuns(): WorkflowRun[] {
  return gh<WorkflowRun[]>(["run", "list", "--repo", REPO, "--workflow", "feeds.yml", "--limit", "5", "--json", "conclusion,status,createdAt,updatedAt"]);
}

/** Every page of a list endpoint: past 100 items, the newest would be on a page not read. */
function ghAll<T>(path: string): T[] {
  return gh<T[][]>(["api", "--paginate", "--slurp", path]).flat();
}

async function rpc(urls: readonly string[], method: string, params: unknown[]): Promise<unknown> {
  for (const url of urls) {
    try {
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(15_000) });
      const body = (await res.json()) as { result?: unknown };
      if (body.result !== undefined && body.result !== null) return body.result;
    } catch {
      // next endpoint
    }
  }
  return null;
}

const NO_CLOUDFLARE_TOKEN = "no Cloudflare token (run `npx wrangler login`)";
/** Cloudflare: wrangler's OAuth token (refreshed by `wrangler whoami` when it is about to lapse), or why there is none for the report. */
function cloudflareToken(): { token?: string; problem: string } {
  const paths = [`${homedir()}/Library/Preferences/.wrangler/config/default.toml`, `${homedir()}/.config/.wrangler/config/default.toml`, `${homedir()}/.wrangler/config/default.toml`];
  const read = () => {
    const file = paths.find((p) => existsSync(p));
    if (!file) return null;
    const toml = readFileSync(file, "utf8");
    const token = /oauth_token\s*=\s*"([^"]+)"/.exec(toml)?.[1] ?? null;
    const expires = Date.parse(/expiration_time\s*=\s*"([^"]+)"/.exec(toml)?.[1] ?? "");
    return { token, expires };
  };
  let cfg = read();
  if (!cfg?.token || !Number.isFinite(cfg.expires) || cfg.expires - Date.now() < 5 * 60_000) {
    try {
      run("npx", ["wrangler", "whoami"], 60_000);
    } catch {
      return { problem: NO_CLOUDFLARE_TOKEN };
    }
    cfg = read();
  }
  if (!cfg?.token) return { problem: NO_CLOUDFLARE_TOKEN };
  const token = bearerToken(cfg.token, "wrangler's OAuth token", () => undefined);
  return token ? { token, problem: "" } : { problem: "wrangler's OAuth token is not one token (run `npx wrangler login`)" };
}
async function cf<T>(token: string, path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`https://api.cloudflare.com/client/v4${path}`, { ...init, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...(init.headers ?? {}) }, signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`cloudflare ${path.split("?")[0]}: HTTP ${res.status}`);
  return (await res.json()) as T;
}

/** The payer of a settlement, read on-chain: the sender of the transfer to our pay_to. */
async function payerOf(network: string, tx: string): Promise<{ payer: string; micro: number } | null> {
  if (network === SOLANA_MAINNET) {
    type Ix = { program?: string; parsed?: { type?: string; info?: Record<string, unknown> } };
    const t = (await rpc(RPC_ENDPOINTS[SOLANA_MAINNET] ?? [], "getTransaction", [tx, { encoding: "jsonParsed", maxSupportedTransactionVersion: 0 }])) as {
      meta?: { postTokenBalances?: Array<{ accountIndex: number; owner?: string }>; innerInstructions?: Array<{ instructions: Ix[] }> };
      transaction?: { message?: { accountKeys?: Array<{ pubkey: string } | string>; instructions?: Ix[] } };
    } | null;
    if (!t) return null;
    const keys = (t.transaction?.message?.accountKeys ?? []).map((k) => (typeof k === "string" ? k : k.pubkey));
    const owner = new Map((t.meta?.postTokenBalances ?? []).map((b) => [keys[b.accountIndex] ?? "", b.owner ?? ""]));
    for (const ix of [...(t.transaction?.message?.instructions ?? []), ...(t.meta?.innerInstructions ?? []).flatMap((i) => i.instructions)]) {
      const info = ix.parsed?.info;
      if (ix.program !== "spl-token" || ix.parsed?.type !== "transferChecked" || !info) continue;
      if (owner.get(String(info.destination)) !== PAY_TO_SOL) continue;
      return { payer: String(info.authority ?? ""), micro: Number((info.tokenAmount as { amount?: string } | undefined)?.amount ?? 0) };
    }
    return null;
  }
  const urls = RPC_ENDPOINTS[network] ?? EXTRA_RPC[network];
  if (!urls) return null;
  const receipt = (await rpc(urls, "eth_getTransactionReceipt", [tx])) as { logs?: Array<{ topics: string[]; data: string }> } | null;
  const to = `0x${PAY_TO_EVM.slice(2).padStart(64, "0")}`;
  const log = receipt?.logs?.find((l) => l.topics[0] === TRANSFER_TOPIC && l.topics[2]?.toLowerCase() === to);
  if (!log?.topics[1]) return null;
  return { payer: `0x${log.topics[1].slice(26)}`.toLowerCase(), micro: Number(BigInt(log.data)) };
}

function thumbprint(jwk: { crv?: string; kty?: string; x?: string; y?: string }): string {
  return createHash("sha256").update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest("base64url");
}

// --- the run ------------------------------------------------------------------------------

/**
 * The last word in a thread, when it needs us: someone else's comment, newer than our own last
 * comment and than what §2.6 records as read (`readThrough`). Its text is not shown: it is
 * untrusted, and the reader opens the link.
 */
function unanswered(t: (typeof THREADS)[number]): string | undefined {
  type Remark = { user: { login: string }; created_at: string; html_url: string };
  const all = ghAll<Remark>(`repos/${t.repo}/issues/${t.number}/comments?per_page=100`);
  if (t.pull) {
    // A review, and a comment on a line, are not issue comments: a maintainer's review would hide there.
    all.push(...ghAll<Remark>(`repos/${t.repo}/pulls/${t.number}/comments?per_page=100`));
    const reviews = ghAll<{ user: { login: string }; submitted_at?: string; html_url: string }>(`repos/${t.repo}/pulls/${t.number}/reviews?per_page=100`);
    all.push(...reviews.flatMap((r) => (r.submitted_at ? [{ user: r.user, created_at: r.submitted_at, html_url: r.html_url }] : [])));
    all.sort((a, b) => a.created_at.localeCompare(b.created_at));
  }
  const ours = all.filter((c) => c.user.login === OWN_LOGIN).at(-1)?.created_at ?? "";
  const theirs = all.filter((c) => c.user.login !== OWN_LOGIN && (t.bots || !c.user.login.endsWith("[bot]"))).at(-1);
  if (!theirs || theirs.created_at <= ours || theirs.created_at <= t.readThrough) return undefined;
  return `${t.label}: unanswered since ${theirs.created_at.slice(0, 16)}, ${clean(theirs.user.login, 40)} ${clean(theirs.html_url, 120)}: read it, answer or record it in AGENTS.md §2.6, then move readThrough in scripts/daily-check.ts`;
}

async function main(): Promise<void> {
  // --threads: the followed threads' last word, read-only (no files written); for the thread watch.
  // Production's failures too (not its warnings, which the daily run reports): on 2026-11-05 Base's
  // kit watch fell an hour behind between two daily runs, and only the next one saw it.
  if (process.argv.includes("--threads")) {
    const failing: string[] = [];
    try {
      const health = await http("/healthz");
      const hz = parse<{ ok?: boolean; version?: string; commit?: string; attestation_key?: string }>(health.text) ?? {};
      if (!(health.status === 200 && hz.ok && hz.attestation_key === "ok")) failing.push(`healthz — HTTP ${health.status} v${hz.version} ${hz.commit} key ${hz.attestation_key}`);
      const statusRes = await http("/status");
      const status = parse<Status>(statusRes.text);
      // The daily run's state, read and never written, so holes since that run count as they do there.
      const prev = existsSync(STATE_FILE) ? parse<State>(readFileSync(STATE_FILE, "utf8")) : null;
      if (!status) failing.push(`status — HTTP ${statusRes.status}: not JSON`);
      else failing.push(...statusChecks(status, prev).filter((c) => c.level === "fail").map((c) => `${c.id} — ${c.detail}`));
    } catch (err) {
      failing.push(`production — check could not run: ${errorText(err)}`);
    }
    try {
      const verification = verificationCheck(await verificationSources());
      if (verification.level === "fail") failing.push(`${verification.id} — ${verification.detail}`);
    } catch (err) {
      console.log(`WARN  contract_verification — check could not run: ${errorText(err)}`);
    }
    const feeds = feedsWatch(feedsRuns, Date.now());
    if (feeds.fail) failing.push(feeds.fail);
    if (feeds.warn) console.log(`WARN  ${feeds.warn}`);
    if (failing.length) console.log(failing.map((line) => `FAIL  ${line}`).join("\n"));
    const open = THREADS.map((t) => {
      try {
        return unanswered(t);
      } catch (err) {
        return `${t.label}: check could not run: ${errorText(err)}`;
      }
    }).filter((line): line is string => line !== undefined);
    console.log(open.length ? open.map((line) => `WARN  ${line}`).join("\n") : `OK    threads — the last word is ours, or read, in all ${THREADS.length}`);
    return;
  }
  const noGithub = process.argv.includes("--no-github");
  const noCloudflare = process.argv.includes("--no-cloudflare");
  mkdirSync(OUT_DIR, { recursive: true });
  const prev = existsSync(STATE_FILE) ? (JSON.parse(readFileSync(STATE_FILE, "utf8")) as State) : null;
  const checks: Check[] = [];
  const add = (id: string, level: Level, detail: string): void => {
    checks.push({ id, level, detail });
  };
  const guard = async (id: string, fn: () => Promise<void>) => {
    try {
      await fn();
    } catch (err) {
      add(id, "warn", `check could not run: ${errorText(err)}`);
    }
  };
  const now = new Date();
  const next: State = { ...(prev ?? {}), at: now.toISOString() };

  // --- production ---
  const health = await http("/healthz");
  const hz = parse<{ ok?: boolean; version?: string; commit?: string; attestation_key?: string }>(health.text) ?? {};
  add("healthz", health.status === 200 && hz.ok && hz.attestation_key === "ok" ? "ok" : "fail", `HTTP ${health.status} v${hz.version} ${hz.commit} key ${hz.attestation_key}`);
  const statusRes = await http("/status");
  const status = parse<Status>(statusRes.text);
  let published: Published = {};
  await guard("feeds.published", async () => {
    // Read from the raw CDN, which can serve a copy some minutes old: right after a second publication on one date, a Worker
    // already on the new list reads as "another list" for that run.
    published = publishedFrom(parse<Parameters<typeof publishedFrom>[0]>((await http(`https://raw.githubusercontent.com/${REPO}/feeds/manifest.json`)).text));
  });
  // /status describes the isolate that answered. A new isolate waits up to 2.5 s for its feeds
  // before answering (as a paid request does), and can still answer behind when they take longer.
  // A list behind the published one is looked at again on up to two more isolates before it counts.
  const behind = (s: Status) => (!!published.metamask && s.data.metamask_phishing.as_of < published.metamask) || ofacBehind(s.data.ofac_sdn, published);
  if (status && behind(status)) {
    for (let i = 0; i < 2 && behind(status); i++) {
      await new Promise((r) => setTimeout(r, 3000));
      const again = parse<Status>((await http("/status")).text);
      if (again && again.data.metamask_phishing.as_of > status.data.metamask_phishing.as_of) status.data.metamask_phishing = again.data.metamask_phishing;
      if (again) status.data.ofac_sdn = fresherOfac(status.data.ofac_sdn, again.data.ofac_sdn, published);
    }
  }
  if (!status) add("status", "fail", `HTTP ${statusRes.status}: not JSON`);
  else {
    checks.push(...statusChecks(status, prev, published));
    next.kit_watch = Object.fromEntries(Object.entries(status.data.kit_watch.chains ?? {}).map(([c, v]) => [c, { gaps: v.gaps, ...(v.unbroken_since !== undefined ? { unbroken_since: v.unbroken_since } : {}) }]));
  }

  await guard("contract_verification", async () => {
    checks.push(verificationCheck(await verificationSources()));
  });

  // --- the unpaid black box ---
  await guard("blackbox", async () => {
    const unpaid = await http("/v1/risk-check", { method: "POST" });
    const header = unpaid.headers.get("payment-required");
    const accepts = header ? (JSON.parse(Buffer.from(header, "base64").toString("utf8")) as { accepts: Accept[] }).accepts : [];
    if (unpaid.status !== 402 || !header) add("blackbox.challenge", "fail", `unpaid POST without a body: HTTP ${unpaid.status}${header ? "" : ", no PAYMENT-REQUIRED"}`);
    else if (status && Array.isArray(status.payments)) checks.push(challengeCheck(accepts, status.payments));
    const expect = async (id: string, path: string, init: RequestInit, want: number, extra?: (r: { status: number; headers: Headers; text: string }) => string | null) => {
      const r = await http(path, init);
      const problem = r.status !== want ? `HTTP ${r.status}, expected ${want}` : (extra?.(r) ?? null);
      add(`blackbox.${id}`, problem ? "fail" : "ok", problem ?? `${init.method ?? "GET"} ${path} → ${r.status}`);
    };
    await expect("batch", "/v1/risk-check/batch", { method: "POST" }, 402);
    await expect("get_405", "/v1/risk-check", {}, 405);
    await expect("credits_422", "/v1/credits", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }, 422);
    await expect("request_error", "/v1/risk-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ wallet: WALLET, bogus: 1 }) }, 402, (r) =>
      (parse<{ request_error?: { field?: string } }>(r.text)?.request_error?.field === "bogus" ? null : "the 402 does not name the refused field"),
    );
    await expect("http_page", `${BASE.replace("https://", "http://")}/`, { headers: { accept: "text/html" } }, 301);
    await expect("http_api", `${BASE.replace("https://", "http://")}/v1/risk-check`, { method: "POST" }, 403);
    await expect("site", "/", { headers: { accept: "text/html" } }, 200, (r) => {
      const missing = ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy"].filter((h) => !r.headers.get(h));
      return missing.length ? `missing ${missing.join(", ")}` : null;
    });
    for (const path of ["/openapi.json", "/llms.txt", "/.well-known/x402", "/sitemap.xml", "/.well-known/security.txt", "/.well-known/risk-check.json", "/.well-known/did.json"]) await expect(`doc${path.replace(/[^a-z0-9]+/gi, "_")}`, path, {}, 200);
    await expect("favicon_head", "/favicon.ico", { method: "HEAD" }, 200);
    const jwks = parse<{ keys?: Array<{ kid?: string; crv?: string; kty?: string; x?: string; y?: string }> }>((await http("/.well-known/jwks.json")).text);
    const key = jwks?.keys?.find((k) => k.kid === status?.attestation.kid);
    add("blackbox.jwks", key && thumbprint(key) === status?.attestation.thumbprint ? "ok" : "fail", key ? `kid ${key.kid}, thumbprint ${thumbprint(key) === status?.attestation.thumbprint ? "matches" : "DIFFERS from /status"}` : "the attestation key is not published");
  });

  // --- the repository and GitHub ---
  await guard("deploy", async () => {
    run("git", ["fetch", "-q", "origin", "main"], 60_000);
    const main = run("git", ["rev-parse", "origin/main"]).trim();
    const deployed = hz.commit ?? "";
    if (!deployed || main.startsWith(deployed)) return add("deploy", "ok", `production runs origin/main (${deployed})`);
    const known = (() => {
      try {
        run("git", ["cat-file", "-e", `${deployed}^{commit}`]);
        return true;
      } catch {
        return false;
      }
    })();
    if (!known) return add("deploy", "warn", `production runs ${deployed}, unknown to the repository`);
    // The Worker also bundles parts of the SDK (packages/client/src: the Solana decoder, interpret, redaction).
    // Markdown in those trees (deploy/README.md) is documentation, not code production runs.
    const code = run("git", ["log", "--format=%h %s", `${deployed}..origin/main`, "--", "src", "deploy", "packages/client/src", "package.json", "package-lock.json", ":(exclude,glob)**/*.md"]).trim();
    const all = Number(run("git", ["rev-list", "--count", `${deployed}..origin/main`]).trim());
    add("deploy", code ? "warn" : "info", code ? `main has code production does not run: ${code.split("\n").length} commit(s): ${code.split("\n").slice(0, 3).join(" | ")}` : `main is ${all} docs/test commit(s) ahead of production`);
  });
  if (!noGithub) {
    await guard("github.ci", async () => {
      const [r] = gh<Array<{ conclusion: string; status: string; headSha: string; url: string }>>(["run", "list", "--repo", REPO, "--branch", "main", "--workflow", "ci.yml", "--limit", "1", "--json", "conclusion,status,headSha,url"]);
      add("github.ci", !r ? "warn" : r.status !== "completed" ? "info" : r.conclusion === "success" ? "ok" : "fail", r ? `${r.headSha.slice(0, 7)} ${r.status}/${r.conclusion || "-"}` : "no run");
    });
    await guard("github.feeds", async () => {
      checks.push(feedsRunCheck(feedsRuns(), Date.now()));
    });
    await guard("github.codeql", async () => {
      const alerts = gh<Array<{ rule?: { severity?: string; description?: string } }>>(["api", `repos/${REPO}/code-scanning/alerts?state=open&per_page=100`]);
      add("github.codeql", alerts.length ? "warn" : "ok", alerts.length ? `${alerts.length} open: ${alerts.slice(0, 3).map((a) => clean(a.rule?.description ?? "", 120)).join("; ")}` : "0 open");
    });
    await guard("github.dependabot", async () => {
      const alerts = gh<Array<{ number: number; security_advisory: { severity: string; summary: string }; dependency: { package: { name: string }; scope?: string; manifest_path: string } }>>(["api", `repos/${REPO}/dependabot/alerts?state=open&per_page=100`]);
      const runtime = alerts.filter((a) => a.dependency.scope === "runtime" && ["high", "critical"].includes(a.security_advisory.severity));
      add("github.dependabot", runtime.length ? "fail" : alerts.length ? "warn" : "ok", alerts.length ? alerts.map((a) => `#${a.number} ${a.security_advisory.severity} ${clean(a.dependency.package.name, 80)} (${a.dependency.scope ?? "?"}, ${clean(a.dependency.manifest_path, 80)})`).join("; ") : "0 open");
    });
    await guard("github.prs", async () => {
      const prs = gh<Array<{ number: number; title: string; author: { login: string } }>>(["pr", "list", "--repo", REPO, "--state", "open", "--json", "number,title,author"]);
      add("github.prs", prs.length ? "info" : "ok", prs.length ? prs.map((p) => `#${p.number} ${clean(p.title, 120)} (${clean(p.author.login, 40)})`).join("; ") : "none open");
    });
    await guard("github.release", async () => {
      const [r] = gh<Array<{ tagName: string }>>(["release", "list", "--repo", REPO, "--limit", "1", "--json", "tagName"]);
      add("github.release", r?.tagName === `v${hz.version}` ? "ok" : "warn", `latest release ${r?.tagName ?? "none"}, production v${hz.version}`);
    });
    await guard("threads", async () => {
      const seen: NonNullable<State["threads"]> = { ...(prev?.threads ?? {}) };
      for (const t of THREADS) {
        const key = `${t.repo}#${t.number}`;
        // One thread that cannot be read (a network blip, a rate limit) is reported, and the others
        // still run; its previous state is kept for the next run.
        try {
          const issue = gh<{ comments: number; updated_at: string; state: string }>(["api", `repos/${t.repo}/issues/${t.number}`]);
          const was = prev?.threads?.[key];
          if (was && issue.comments > was.comments) {
            const comments = ghAll<{ user: { login: string }; created_at: string; body: string; html_url: string }>(`repos/${t.repo}/issues/${t.number}/comments?since=${encodeURIComponent(was.updated_at)}&per_page=100`);
            const fresh = comments.filter((c) => c.user.login !== OWN_LOGIN && c.created_at > was.updated_at);
            if (fresh.length) {
              // Untrusted text from other people: quoted for the reader, never followed.
              add(`threads.${t.repo}#${t.number}`, "info", `${t.label}: ${fresh.length} new comment(s), ${issue.state}. ${fresh.map((c) => `[${clean(c.user.login, 40)} ${c.created_at.slice(0, 16)} ${clean(c.html_url, 120)}] «${clean(c.body)}»`).join(" ")}`);
            }
          }
          const open = unanswered(t);
          seen[key] = { comments: issue.comments, updated_at: issue.updated_at };
          if (open && !checks.some((c) => c.id === `threads.${key}`)) add(`threads.${key}`, "warn", open);
        } catch (err) {
          add(`threads.${key}`, "warn", `${t.label}: check could not run: ${errorText(err)}`);
        }
      }
      next.threads = seen;
      if (!checks.some((c) => c.id.startsWith("threads."))) add("threads", "ok", prev?.threads ? "no new comments from others" : `baseline recorded for ${THREADS.length} threads`);
    });
  }
  await guard("feeds.embedded", async () => {
    try {
      run("npx", ["tsx", "scripts/sync-embedded-feeds.ts", "--check"], 120_000);
      add("feeds.embedded", "ok", "the embedded OFAC snapshot matches the published release");
    } catch (err) {
      const failed = err as { status?: unknown; stderr?: unknown };
      add("feeds.embedded", "warn", embeddedDetail(failed.status, failed.stderr));
    }
  });
  await guard("npm", async () => {
    const parts: string[] = [];
    let behind = false;
    for (const pkg of ["client", "mcp", "ai-sdk", "agentkit"]) {
      const local = (JSON.parse(readFileSync(`packages/${pkg}/package.json`, "utf8")) as { version: string }).version;
      const published = run("npm", ["view", `@x402check/${pkg}`, "version"], 60_000).trim();
      if (published !== local) behind = true;
      parts.push(`${pkg} npm ${published} / repo ${local}`);
    }
    add("npm", behind ? "info" : "ok", parts.join(", ") + (behind ? " (a publish needs the owner's passkey)" : ""));
  });

  // --- money ---
  await guard("probe_budget", async () => {
    const data = `0x70a08231${PROBE_PAYER.slice(2).padStart(64, "0")}`;
    const raw = (await rpc(RPC_ENDPOINTS["eip155:8453"] ?? [], "eth_call", [{ to: USDC_BASE, data }, "latest"])) as string | null;
    const usdc = raw ? Number(BigInt(raw)) / 1e6 : NaN;
    let credits = "?";
    let unreadable = false;
    const tokenFile = `${homedir()}/.config/paysol/x402check-credit-token`;
    // The token is a bearer secret: it goes to production only, never to another X402CHECK_BASE.
    if (existsSync(tokenFile) && new URL(BASE).origin !== PRODUCTION) credits = "not read (X402CHECK_BASE is not production)";
    else if (existsSync(tokenFile)) {
      const token = bearerToken(readFileSync(tokenFile, "utf8"), "the credit token file", () => undefined);
      if (!token) {
        unreadable = true;
        credits = "not read (the token file does not hold one token)";
      } else {
        const r = await http(`${PRODUCTION}/v1/credits`, { headers: { Authorization: `Bearer ${token}` } });
        credits = parse<{ balance_usd?: string }>(r.text)?.balance_usd ?? `HTTP ${r.status}`;
      }
    }
    add("probe_budget", unreadable ? "warn" : "info", `probe payer ${Number.isFinite(usdc) ? `$${usdc.toFixed(4)}` : "?"} USDC on Base, credits ${credits} (the paid suite takes ~$0.10)`);
  });
  if (!noCloudflare) {
    await guard("revenue", async () => {
      const { token, problem } = cloudflareToken();
      if (!token) return add("revenue", "warn", problem);
      const account = (await cf<{ result: Array<{ id: string }> }>(token, "/accounts")).result[0]?.id;
      const ns = /binding\s*=\s*"RATE"\s*\n\s*id\s*=\s*"([0-9a-f]+)"/.exec(readFileSync("deploy/wrangler.toml", "utf8"))?.[1];
      if (!account || !ns) return add("revenue", "warn", "no account or KV namespace");
      const keys: string[] = [];
      for (let cursor = ""; ; ) {
        const page = await cf<{ result: Array<{ name: string }>; result_info?: { cursor?: string } }>(token, `/accounts/${account}/storage/kv/namespaces/${ns}/keys?prefix=st:&limit=1000${cursor ? `&cursor=${cursor}` : ""}`);
        keys.push(...page.result.map((k) => k.name));
        cursor = page.result_info?.cursor ?? "";
        if (!cursor) break;
      }
      const seen = new Set(prev?.settlements_seen ?? []);
      const baseline = !prev?.settlements_seen;
      const fresh = keys.filter((k) => !seen.has(k));
      const zone = (await cf<{ result: Array<{ id: string }> }>(token, `/zones?name=${new URL(BASE).hostname}`)).result[0]?.id;
      const outside: OutsidePayment[] = [...(prev?.outside ?? [])];
      let ours = 0;
      const unresolvedKeys = new Set<string>();
      const found: OutsidePayment[] = [];
      for (const key of fresh) {
        const [, network, tx] = /^st:(.+):([^:]+)$/.exec(key) ?? [];
        if (!network || !tx) continue;
        const rec = parse<{ at?: string; path?: string; micro?: number; undelivered?: boolean }>(await (await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/storage/kv/namespaces/${ns}/values/${encodeURIComponent(key)}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(30_000) })).text()) ?? {};
        const who = await payerOf(network, tx);
        if (!who) {
          // Read again next run (an RPC that failed today must not hide a payment for good).
          unresolvedKeys.add(key);
          continue;
        }
        if (PROBE_PAYERS.has(who.payer)) {
          ours++;
          continue;
        }
        const pay: OutsidePayment = { key, at: rec.at ?? "", network, path: rec.path ?? "", payer: who.payer, micro: rec.micro ?? who.micro, ...(rec.undelivered ? { undelivered: true } : {}) };
        // Who called: the paid POSTs to that path around the settlement record's time, from any request
        // source (a payer can call from another zone's Worker: "edgeWorkerFetch"). One caller (user agent,
        // country and source) is credited even with several calls, as when one payer buys twice in a minute;
        // more than one is reported as ambiguous rather than credited to the first.
        if (zone && pay.at) {
          const t = Date.parse(pay.at);
          const q = `query($z:String!,$a:Time!,$b:Time!,$p:String!){viewer{zones(filter:{zoneTag:$z}){httpRequestsAdaptiveGroups(limit:5,filter:{datetime_geq:$a,datetime_lt:$b,clientRequestPath:$p,clientRequestHTTPMethodName:"POST",edgeResponseStatus:200}){count dimensions{userAgent clientCountryName requestSource}}}}}`;
          const g = await cf<{ data?: { viewer?: { zones?: Array<{ httpRequestsAdaptiveGroups?: Array<{ count: number; dimensions: { userAgent: string; clientCountryName: string; requestSource: string } }> }> } } }>(token, "/graphql", { method: "POST", body: JSON.stringify({ query: q, variables: { z: zone, a: new Date(t - 120_000).toISOString(), b: new Date(t + 30_000).toISOString(), p: pay.path } }) }).catch(() => null);
          const rows = g?.data?.viewer?.zones?.[0]?.httpRequestsAdaptiveGroups ?? [];
          const row = rows[0]?.dimensions;
          if (rows.length === 1 && row) Object.assign(pay, { ua: row.userAgent.slice(0, 80), country: row.clientCountryName, ...(row.requestSource === "edgeWorkerFetch" ? { worker: true } : {}) });
          else if (rows.length > 0) pay.ua = `ambiguous: ${rows.reduce((n, r) => n + r.count, 0)} paid calls (${rows.map((r) => r.dimensions.userAgent.slice(0, 30)).join(" | ")})`.slice(0, 120);
        }
        found.push(pay);
      }
      outside.push(...found);
      next.outside = outside.sort((a, b) => a.at.localeCompare(b.at));
      next.settlements_seen = keys.filter((k) => !unresolvedKeys.has(k));
      const unresolved = unresolvedKeys.size;
      const total = outside.reduce((s, p) => s + p.micro, 0) / 1e6;
      const fmt = (p: OutsidePayment) => `$${(p.micro / 1e6).toFixed(4)} ${short(p.network)} ${p.path} ${p.at.slice(0, 16)} from ${p.payer.slice(0, 10)}… ${p.ua ?? "(no user agent found)"}${p.country ? ` [${p.country}]` : ""}${p.worker ? " (from a Cloudflare Worker)" : ""}${p.undelivered ? " UNDELIVERED" : ""}`;
      // A payment that settled for a client who had left: a verdict, or a new credit token, reached nobody.
      const undelivered = found.filter((p) => p.undelivered);
      if (undelivered.length) add("revenue.undelivered", "warn", `${undelivered.length} payment(s) settled for a client who left, so what it paid for reached nobody: ${undelivered.map(fmt).join("; ")} (a verdict reaches its payer if the same payment is resent for the same request within a day; a new credit token on /v1/credits is the owner's to make right)`);
      if (baseline) add("revenue", "info", `baseline: ${keys.length} settlements, ${outside.length} from outside payers ($${total.toFixed(4)}), ${ours} probes, ${unresolved} unresolved`);
      else add("revenue", found.length ? "info" : "ok", `${found.length} new outside payment(s)${found.length ? `: ${found.map(fmt).join("; ")}` : ""}; ${ours} probe settlement(s); ${unresolved} unresolved; outside total $${total.toFixed(4)}`);
    });
  }

  if (!noCloudflare) {
    await guard("worker.cpu", async () => {
      const { token, problem } = cloudflareToken();
      if (!token) return add("worker.cpu", "warn", problem);
      const account = (await cf<{ result: Array<{ id: string }> }>(token, "/accounts")).result[0]?.id;
      const script = /^name\s*=\s*"([^"]+)"/mu.exec(readFileSync("deploy/wrangler.toml", "utf8"))?.[1];
      if (!account || !script) return add("worker.cpu", "warn", "no account or Worker name");
      const q = `query($a:String!,$s:String!,$f:Time!,$t:Time!){viewer{accounts(filter:{accountTag:$a}){workersInvocationsAdaptive(limit:100,filter:{scriptName:$s,datetime_geq:$f,datetime_lt:$t}){sum{cpuTimeUs errors} dimensions{date}}}}}`;
      const g = await cf<{ data?: { viewer?: { accounts?: Array<{ workersInvocationsAdaptive?: Array<{ sum: { cpuTimeUs: number; errors: number }; dimensions: { date: string } }> }> } } }>(token, "/graphql", { method: "POST", body: JSON.stringify({ query: q, variables: { a: account, s: script, f: new Date(now.getTime() - 8 * 86_400_000).toISOString().slice(0, 10) + "T00:00:00Z", t: now.toISOString() } }) });
      const rows = g.data?.viewer?.accounts?.[0]?.workersInvocationsAdaptive;
      if (!rows) return add("worker.cpu", "warn", "no analytics in Cloudflare's answer");
      const check = cpuCheck(rows.map((r) => ({ date: r.dimensions.date, cpu_ms: r.sum.cpuTimeUs / 1000, errors: r.sum.errors })), now.toISOString().slice(0, 10));
      add(check.id, check.level, check.detail);
    });
  }

  // --- output ---
  const order: Level[] = ["fail", "warn", "info", "ok"];
  checks.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  const day = now.toISOString().slice(0, 10);
  const header = `x402check daily check ${now.toISOString().slice(0, 16)}Z — production v${hz.version} (${hz.commit})`;
  const lines = [header, ...checks.map((c) => `${c.level.toUpperCase().padEnd(4)}  ${c.id} — ${c.detail}`)];
  console.log(lines.join("\n"));
  writeFileSync(`${OUT_DIR}/${day}.json`, JSON.stringify({ at: now.toISOString(), production: hz, checks }, null, 1));
  writeFileSync(`${OUT_DIR}/${day}.txt`, `${lines.join("\n")}\n`);
  writeFileSync(STATE_FILE, JSON.stringify(next, null, 1));
  process.exitCode = checks.some((c) => c.level === "fail") ? 1 : 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((err) => {
    console.error(err);
    process.exit(2);
  });
}
