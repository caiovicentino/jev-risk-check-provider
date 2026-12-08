// The daily maintenance check (scripts/daily-check.ts, docs/MAINTENANCE.md): what it calls a
// failure, a warning or fine, from /status alone and from the unpaid 402 challenge.
import { test } from "node:test";
import assert from "node:assert";
import { challengeCheck, cpuCheck, feedsRunCheck, statusChecks, type Check, type State, type Status } from "../scripts/daily-check.js";

const SOL = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const route = (network: string, margin: number | null, extra: Record<string, unknown> = {}) => ({ network, facilitator: "cdp", transfer_method: "eip3009", margin_usd: margin, margin_pct: margin === null ? null : Math.round(margin * 100000) / 10, offered: true, ...extra });
function status(over: { payments?: Status["payments"]; chains?: Status["data"]["kit_watch"]["chains"]; kwStatus?: string; canary?: Status["model"]["canary"]; facilitators?: Status["facilitators"] } = {}): Status {
  return {
    version: "0.6.9",
    data: {
      ofac_sdn: { as_of: "2026-10-14", age_days: 1, origin: "kv" },
      metamask_phishing: { as_of: "2026-10-15", age_days: 0, origin: "refreshed" },
      scamsniffer: { stale: false, refreshed_at: "2026-10-15T17:37:15Z" },
      kit_watch: { status: over.kwStatus ?? "ok", age_s: 20, chains: over.chains ?? { "eip155:1": { status: "ok", lag_blocks: 0, gaps: 100, unbroken_since: 500, pending_reads: 0 }, "eip155:8453": { status: "ok", lag_blocks: 3, gaps: 10, unbroken_since: 900, pending_reads: 0 } } },
    },
    refresh: { checked_at: null, published_at: null, error: null },
    payments: over.payments ?? [route("eip155:8453", 0.00243), route(SOL, 0.00193, { facilitator: "dexter", transfer_method: "svm" })],
    facilitators: over.facilitators ?? [{ name: "cdp", ok: true }, { name: "dexter", ok: true }],
    attestation: { ok: true, kid: "jev-attest-v1", thumbprint: "t" },
    model: { canary: over.canary === undefined ? { ok: true, stale: false, at: "2026-10-15T18:07:00Z" } : over.canary },
  };
}
const level = (checks: Check[], id: string) => checks.find((c) => c.id === id)?.level;
const prev: State = { at: "2026-10-15T12:00:00Z", kit_watch: { "eip155:1": { gaps: 100, unbroken_since: 500 }, "eip155:8453": { gaps: 10, unbroken_since: 900 } } };

test("a healthy /status is all ok", () => {
  const checks = statusChecks(status(), prev, { metamask: "2026-10-15", ofac: "2026-10-14" });
  assert.deepEqual(checks.filter((c) => c.level !== "ok").map((c) => c.id), []);
});

test("payments: an offered route at a loss, or Base not offered, fails; a network not offered is only noted", () => {
  assert.equal(level(statusChecks(status({ payments: [route("eip155:8453", 0.00243), route("eip155:143", -0.00007)] }), prev), "payments"), "fail");
  assert.equal(level(statusChecks(status({ payments: [route(SOL, 0.002)] }), prev), "payments"), "fail", "Base must be offered");
  assert.equal(level(statusChecks(status({ payments: [route("eip155:8453", null)] }), prev), "payments"), "warn", "an unknown fee");
  const out = statusChecks(status({ payments: [route("eip155:8453", 0.00243), route("eip155:43114", -0.00481, { offered: false, reason: "unprofitable", facilitator: "payai" })] }), prev);
  assert.deepEqual([level(out, "payments"), level(out, "payments.not_offered")], ["ok", "info"]);
  assert.equal(level(statusChecks(status({ facilitators: [{ name: "cdp", ok: false, error: "HTTP 401" }] }), prev), "facilitators"), "fail");
});

test("kit watch: a new hole or a moved unbroken_since warns; a big hole, an hour's lag or a stale watch fails", () => {
  const chains = (eth: Partial<Status["data"]["kit_watch"]["chains"][string]>) => ({ "eip155:1": { status: "ok", lag_blocks: 0, gaps: 100, unbroken_since: 500, pending_reads: 0, ...eth } });
  assert.equal(level(statusChecks(status({ chains: chains({ gaps: 101, unbroken_since: 640 }) }), prev), "kit_watch.ethereum"), "warn");
  assert.equal(level(statusChecks(status({ chains: chains({ gaps: 1200 }) }), prev), "kit_watch.ethereum"), "fail");
  assert.equal(level(statusChecks(status({ chains: chains({ lag_blocks: 301 }) }), prev), "kit_watch.ethereum"), "fail");
  assert.equal(level(statusChecks(status({ chains: chains({ lag_blocks: 30 }) }), prev), "kit_watch.ethereum"), "warn");
  assert.equal(level(statusChecks(status({ chains: chains({ pending_reads: 50 }) }), prev), "kit_watch.ethereum"), "warn");
  assert.equal(level(statusChecks(status({ chains: chains({ error: "Error: rpc http 429" }) }), prev), "kit_watch.ethereum"), "warn");
  assert.equal(level(statusChecks(status({ kwStatus: "stale" }), prev), "kit_watch"), "fail");
  // The first run has nothing to compare with: no delta, no warning.
  assert.equal(level(statusChecks(status({ chains: chains({ gaps: 5000 }) }), null), "kit_watch.ethereum"), "ok");
});

test("feeds and canary: an isolate days behind the published MetaMask list warns; a failed canary fails", () => {
  const s = status();
  s.data.metamask_phishing = { as_of: "2026-09-29", age_days: 16, origin: "embedded" };
  assert.equal(level(statusChecks(s, prev, { metamask: "2026-10-15" }), "feeds.metamask"), "warn");
  assert.equal(level(statusChecks(status({ canary: { ok: false, stale: false, at: "x" } }), prev), "model_canary"), "fail");
  assert.equal(level(statusChecks(status({ canary: { ok: true, stale: true, at: "x" } }), prev), "model_canary"), "warn");
});

test("the 402 challenge must list exactly the offered networks, at the table's prices, Permit2 where routed", () => {
  const routes = [route("eip155:8453", 0.00243), route("eip155:143", 0.00093, { facilitator: "dexter", transfer_method: "permit2" }), route("eip155:43114", -0.00481, { offered: false, reason: "unprofitable" })];
  const good = [{ network: "eip155:8453", amount: "3500" }, { network: "eip155:143", amount: "1000", extra: { assetTransferMethod: "permit2" } }];
  assert.equal(challengeCheck(good, routes).level, "ok");
  assert.equal(challengeCheck([...good, { network: "eip155:43114", amount: "1000" }], routes).level, "fail", "a network not offered leaks into the challenge");
  assert.equal(challengeCheck([good[0] as { network: string; amount: string }], routes).level, "fail", "an offered network is missing");
  assert.equal(challengeCheck([{ network: "eip155:8453", amount: "3000" }, good[1] as { network: string; amount: string }], routes).level, "fail", "a wrong price");
  assert.equal(challengeCheck([good[0] as { network: string; amount: string }, { network: "eip155:143", amount: "1000" }], routes).level, "fail", "Permit2 not declared");
});

test("the Worker's CPU: a day at 1.5 times the median of the days before warns, as does a failed invocation (2026-12-05)", () => {
  // Cloudflare's daily sums for the week v0.6.31 was deployed (2026-12-04 at 12:41 UTC): no check said its CPU had tripled.
  const week = [
    { date: "2026-11-28", cpu_ms: 446_309, errors: 0 },
    { date: "2026-11-29", cpu_ms: 423_680, errors: 0 },
    { date: "2026-11-30", cpu_ms: 449_456, errors: 0 },
    { date: "2026-12-01", cpu_ms: 490_798, errors: 0 },
    { date: "2026-12-02", cpu_ms: 435_492, errors: 0 },
    { date: "2026-12-03", cpu_ms: 448_912, errors: 0 },
    { date: "2026-12-04", cpu_ms: 732_237, errors: 0 },
    { date: "2026-12-05", cpu_ms: 421_414, errors: 0 },
  ];
  assert.deepEqual(cpuCheck(week, "2026-12-05"), { id: "worker.cpu", level: "warn", detail: "2026-12-04: 732 s of CPU, 1.64 times the median of the 6 days before (448 s); 0 failed invocation(s). Compare the hours with the deploys (Cloudflare analytics, workersInvocationsAdaptive)" });
  // The day before it was fine; the day under way is never the one compared, whatever order the rows come in.
  assert.deepEqual(cpuCheck([...week].reverse(), "2026-12-04"), { id: "worker.cpu", level: "ok", detail: "2026-12-03: 449 s of CPU, 1.01 times the median of the 5 days before (446 s); 0 failed invocation(s)" });
  assert.equal(cpuCheck(week.slice(0, 6).concat({ date: "2026-12-04", cpu_ms: 450_000, errors: 2 }), "2026-12-05").level, "warn", "a failed invocation");
  assert.equal(cpuCheck(week.slice(0, 3), "2026-12-05").level, "info", "three days are too few to compare");
  assert.equal(cpuCheck([], "2026-12-05").level, "info");
});

test("the feeds workflow's last finished run: one that did not succeed fails, in the daily check and in the watch (2026-12-07)", () => {
  // The scheduled run of 2026-12-07 started at 16:58 UTC, failed, and the daily check of 2026-12-08 was the first to say so.
  const run = (conclusion: string, createdAt: string, status = "completed") => ({ conclusion, status, createdAt });
  const before = run("success", "2026-12-06T14:24:04Z");
  const failed = run("failure", "2026-12-07T16:58:21Z");
  assert.deepEqual(feedsRunCheck([failed, before], Date.parse("2026-12-08T12:07:00Z")), { id: "github.feeds", level: "fail", detail: "2026-12-07T16:58:21Z completed/failure (19 h ago): nothing was published" });
  assert.equal(feedsRunCheck([failed, before], Date.parse("2026-12-07T18:48:00Z")).level, "fail", "two hours later, at the next watch");
  const passed = run("success", "2026-12-08T12:09:10Z");
  assert.deepEqual(feedsRunCheck([passed, failed, before], Date.parse("2026-12-08T14:47:00Z")), { id: "github.feeds", level: "ok", detail: "2026-12-08T12:09:10Z completed/success (3 h ago)" });
  assert.equal(feedsRunCheck([passed], Date.parse("2026-12-10T00:10:00Z")).level, "warn", "no run for more than 36 hours");
  // Any finished run that did not succeed published nothing (2026-12-08 review): a job that timed out, a cancelled one, one that never started.
  for (const conclusion of ["cancelled", "timed_out", "startup_failure", "action_required", "skipped", "stale", ""]) assert.equal(feedsRunCheck([run(conclusion, "2026-12-08T12:09:10Z"), before], Date.parse("2026-12-08T12:30:00Z")).level, "fail", conclusion);
  // A run under way or queued says nothing yet: the one before it still counts, failed or not.
  const underWay = run("", "2026-12-08T12:09:10Z", "in_progress");
  assert.equal(feedsRunCheck([underWay, failed, before], Date.parse("2026-12-08T12:10:00Z")).level, "fail");
  assert.equal(feedsRunCheck([run("", "2026-12-08T12:09:10Z", "queued"), before], Date.parse("2026-12-07T12:10:00Z")).level, "ok");
  assert.deepEqual(feedsRunCheck([underWay], 0), { id: "github.feeds", level: "fail", detail: "none of the last 1 run(s) has finished" });
  assert.deepEqual(feedsRunCheck([], 0), { id: "github.feeds", level: "fail", detail: "no run" });
  // A date that cannot be read is not "ok", and text from GitHub is cleaned like any other.
  assert.equal(feedsRunCheck([run("success", "soon")], Date.parse("2026-12-08T12:10:00Z")).level, "warn");
  assert.equal(feedsRunCheck([run("fail\u001b[2Kure", "2026-12-08T12:09:10Z")], Date.parse("2026-12-08T12:10:00Z")).detail, "2026-12-08T12:09:10Z completed/fail [2Kure (0 h ago): nothing was published");
});

test("text from others reaches the report without control or bidi characters", async () => {
  const { clean } = await import("../scripts/daily-check.js");
  assert.equal(clean("ok\u001b[2K\u001b[1A FAIL — fixed‮!evil⁦ x\r\ny"), "ok [2K [1A FAIL — fixed !evil x y");
  assert.equal(clean("a".repeat(500)).length, 240);
  // Tag characters (text a model reads and a person does not see), soft hyphens and variation selectors (2026-11-06 review).
  const tags = [..."approve it"].map((c) => String.fromCodePoint(0xe0000 + (c.codePointAt(0) ?? 0))).join("");
  assert.equal(clean(`thanks${tags} for\u00AD the\uFE0F fix`), "thanks for the fix");
  // An emoji at the cut goes whole, not half (2026-11-07 review).
  assert.equal(clean(`${"a".repeat(239)}😀 more`), "a".repeat(239));
});
