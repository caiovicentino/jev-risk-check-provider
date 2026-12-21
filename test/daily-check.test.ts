// The daily maintenance check (scripts/daily-check.ts, docs/MAINTENANCE.md): what it calls a
// failure, a warning or fine, from /status alone and from the unpaid 402 challenge.
import { test } from "node:test";
import assert from "node:assert";
import { readFileSync } from "node:fs";
import { challengeCheck, cpuCheck, feedsRunCheck, statusChecks, verificationCheck, type Check, type State, type Status } from "../scripts/daily-check.js";

const SOL = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const route = (network: string, margin: number | null, extra: Record<string, unknown> = {}) => ({ network, facilitator: "cdp", transfer_method: "eip3009", margin_usd: margin, margin_pct: margin === null ? null : Math.round(margin * 100000) / 10, offered: true, ...extra });
function status(over: { payments?: Status["payments"]; chains?: Status["data"]["kit_watch"]["chains"]; kwStatus?: string; kwAge?: number | null; canary?: Status["model"]["canary"]; facilitators?: Status["facilitators"] } = {}): Status {
  return {
    version: "0.6.9",
    data: {
      ofac_sdn: { as_of: "2026-10-14", age_days: 1, origin: "kv" },
      metamask_phishing: { as_of: "2026-10-15", age_days: 0, origin: "refreshed" },
      scamsniffer: { stale: false, refreshed_at: "2026-10-15T17:37:15Z" },
      kit_watch: { status: over.kwStatus ?? "ok", age_s: over.kwAge === undefined ? 20 : over.kwAge, chains: over.chains ?? { "eip155:1": { status: "ok", lag_blocks: 0, gaps: 100, unbroken_since: 500, pending_reads: 0 }, "eip155:8453": { status: "ok", lag_blocks: 3, gaps: 10, unbroken_since: 900, pending_reads: 0 } } },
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
  // Stats up to 360 s old are a slow run (2026-12-09: one of 122 s, stats 216 s old, lag 0); older, or of no known age, the watch has stalled.
  assert.deepEqual(statusChecks(status({ kwStatus: "stale", kwAge: 216 }), prev).find((c) => c.id === "kit_watch"), { id: "kit_watch", level: "warn", detail: "status stale, stats 216 s old: a run under way may explain up to 360 s" });
  assert.equal(level(statusChecks(status({ kwStatus: "stale", kwAge: 360 }), prev), "kit_watch"), "warn");
  assert.equal(level(statusChecks(status({ kwStatus: "stale", kwAge: 361 }), prev), "kit_watch"), "fail");
  assert.equal(level(statusChecks(status({ kwStatus: "stale", kwAge: null }), prev), "kit_watch"), "fail");
  assert.equal(level(statusChecks(status({ kwStatus: "stale", kwAge: Number.NaN }), prev), "kit_watch"), "fail");
  assert.deepEqual(statusChecks(status({ kwStatus: "stale", kwAge: 4000 }), prev).find((c) => c.id === "kit_watch"), { id: "kit_watch", level: "fail", detail: "status stale, stats 4000 s old" });
  assert.equal(level(statusChecks(status({ kwStatus: "degraded", kwAge: 20 }), prev), "kit_watch"), "warn");
  // The first run has nothing to compare with: no delta, no warning.
  assert.equal(level(statusChecks(status({ chains: chains({ gaps: 5000 }) }), null), "kit_watch.ethereum"), "ok");
});

test("the OFAC list served: an earlier date than the published one warns, and so does another list of the same date", async () => {
  const { ofacBehind } = await import("../scripts/daily-check.js");
  const digest = (c: string) => `sha256:${c.repeat(64)}`;
  const served = (as_of: string, d?: string) => {
    const s = status();
    s.data.ofac_sdn = { as_of, age_days: 1, origin: "refreshed", ...(d ? { digest: d } : {}) };
    return s;
  };
  const published = { ofac: "2026-10-14", ofacDigest: digest("a") };
  const ofac = (s: Status) => statusChecks(s, prev, published).find((c) => c.id === "feeds.ofac");
  assert.deepEqual(ofac(served("2026-10-14", digest("a"))), { id: "feeds.ofac", level: "ok", detail: "served 2026-10-14 (refreshed), published 2026-10-14" });
  assert.deepEqual(ofac(served("2026-10-12", digest("b"))), { id: "feeds.ofac", level: "warn", detail: "served 2026-10-12 (refreshed), published 2026-10-14" });
  // OFAC published twice on one date and the isolate serves the first list (before 0.6.33 every Worker did).
  assert.deepEqual(ofac(served("2026-10-14", digest("b"))), { id: "feeds.ofac", level: "warn", detail: "served 2026-10-14 (refreshed), published 2026-10-14: the same date, another list" });
  // A Worker that does not say which list it serves (before 0.6.33), or a manifest without the digest: the date alone.
  assert.equal(ofac(served("2026-10-14"))?.level, "ok");
  assert.equal(ofacBehind(served("2026-10-14", digest("b")).data.ofac_sdn, { ofac: "2026-10-14" }), false);
  assert.equal(ofacBehind(served("2026-10-15", digest("b")).data.ofac_sdn, published), false, "a list dated after the published one");
  assert.equal(ofacBehind(served("2026-10-12").data.ofac_sdn, {}), false);
  assert.equal(ofacBehind(served("2026-10-12").data.ofac_sdn, undefined), false);
  // What is published is read from the manifest, and the digest is taken only when it is one.
  const { publishedFrom, fresherOfac } = await import("../scripts/daily-check.js");
  assert.deepEqual(publishedFrom({ metamask: { as_of: "2026-10-15" }, ofac: { publish_date: "2026-10-14", xml_sha256: "a".repeat(64) } }), { metamask: "2026-10-15", ofac: "2026-10-14", ofacDigest: digest("a") });
  for (const xml_sha256 of [undefined, 7, "A".repeat(64), "a".repeat(63), `sha256:${"a".repeat(64)}`]) assert.deepEqual(publishedFrom({ ofac: { publish_date: "2026-10-14", xml_sha256 } }), { ofac: "2026-10-14" }, String(xml_sha256));
  assert.deepEqual(publishedFrom(null), {});
  // A list behind is looked at again on more isolates, and the one that is not behind is the one reported.
  const list = (as_of: string, d: string) => served(as_of, d).data.ofac_sdn;
  assert.equal(fresherOfac(list("2026-10-12", digest("z")), list("2026-10-14", digest("a")), published).as_of, "2026-10-14");
  assert.equal(fresherOfac(list("2026-10-14", digest("b")), list("2026-10-14", digest("a")), published).digest, digest("a"), "the published list of the same date");
  assert.equal(fresherOfac(list("2026-10-14", digest("a")), list("2026-10-14", digest("b")), published).digest, digest("a"), "never back to the other list");
  assert.equal(fresherOfac(list("2026-10-14", digest("a")), list("2026-10-12", digest("z")), published).as_of, "2026-10-14");
  const source = readFileSync(new URL("../scripts/daily-check.ts", import.meta.url), "utf8");
  assert.match(source, /published = publishedFrom\(parse<Parameters<typeof publishedFrom>\[0\]>\(\(await http\(`https:\/\/raw\.githubusercontent\.com\/\$\{REPO\}\/feeds\/manifest\.json`\)\)\.text\)\);/u);
  assert.match(source, /const behind = \(s: Status\) => .* \|\| ofacBehind\(s\.data\.ofac_sdn, published\);/u);
  assert.match(source, /if \(again\) status\.data\.ofac_sdn = fresherOfac\(status\.data\.ofac_sdn, again\.data\.ofac_sdn, published\);/u);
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
  assert.deepEqual(feedsRunCheck([underWay], 0), { id: "github.feeds", level: "fail", detail: "none of the last 1 run(s) has finished, or each that has was cancelled for a newer one" });
  assert.deepEqual(feedsRunCheck([], 0), { id: "github.feeds", level: "fail", detail: "no run" });
  // A date that cannot be read is not "ok", and text from GitHub is cleaned like any other.
  assert.equal(feedsRunCheck([run("success", "soon")], Date.parse("2026-12-08T12:10:00Z")).level, "warn");
  assert.equal(feedsRunCheck([run("fail\u001b[2Kure", "2026-12-08T12:09:10Z")], Date.parse("2026-12-08T12:10:00Z")).detail, "2026-12-08T12:09:10Z completed/fail [2Kure (0 h ago): nothing was published");
  assert.equal(feedsRunCheck([run("success", "2026-12-08\u001b[2K\nFAIL  healthz")], Date.parse("2026-12-08T12:10:00Z")).detail, "2026-12-08 [2K FAIL healthz completed/success (NaN h ago)");
  // A waiting run that a newer one replaced is cancelled while the newer one is queued or under way: the run before it counts (2026-12-09 review).
  const replaced = run("cancelled", "2026-12-08T12:05:00Z");
  assert.equal(feedsRunCheck([underWay, replaced, before], Date.parse("2026-12-07T12:10:00Z")).level, "ok");
  assert.equal(feedsRunCheck([underWay, replaced, failed, before], Date.parse("2026-12-08T12:10:00Z")).level, "fail");
  assert.equal(feedsRunCheck([passed, replaced, before], Date.parse("2026-12-08T12:30:00Z")).level, "ok");
  assert.equal(feedsRunCheck([replaced, underWay, before], Date.parse("2026-12-08T12:30:00Z")).level, "fail", "a cancelled run with none newer under way");
  // The rule's limit (2026-12-10 review): a run cancelled at its timeout is passed over too while a newer one is under way, and fails once none is.
  const timedOut = { ...run("cancelled", "2026-12-07T16:58:21Z"), updatedAt: "2026-12-07T17:18:30Z" };
  assert.equal(feedsRunCheck([underWay, timedOut, before], Date.parse("2026-12-07T12:10:00Z")).level, "ok");
  assert.equal(feedsRunCheck([timedOut, before], Date.parse("2026-12-07T18:48:00Z")).level, "fail");
  assert.equal(feedsRunCheck([underWay, replaced, timedOut], 0).detail, "none of the last 3 run(s) has finished, or each that has was cancelled for a newer one");
  // A run that was run again keeps its first date: its age is counted from when it last changed.
  assert.deepEqual(feedsRunCheck([{ ...before, updatedAt: "2026-12-08T12:09:10Z" }], Date.parse("2026-12-08T14:47:00Z")), { id: "github.feeds", level: "ok", detail: "2026-12-08T12:09:10Z completed/success (3 h ago)" });
});

test("the watch's line for the feeds workflow: a failure, nothing for a run that passed, and an error on one line", async () => {
  const { feedsWatch, errorText } = await import("../scripts/daily-check.js");
  const run = (conclusion: string, createdAt: string) => ({ conclusion, status: "completed", createdAt });
  const now = Date.parse("2026-12-07T18:48:00Z");
  assert.deepEqual(feedsWatch(() => [run("failure", "2026-12-07T16:58:21Z")], now), { fail: "github.feeds — 2026-12-07T16:58:21Z completed/failure (2 h ago): nothing was published" });
  assert.deepEqual(feedsWatch(() => [run("success", "2026-12-07T16:58:21Z")], now), {});
  assert.deepEqual(feedsWatch(() => [run("success", "2026-12-01T16:58:21Z")], now), {}, "an old run is the daily check's warning, not the watch's");
  // A failed command's message carries its stderr on lines of its own (2026-12-09 review).
  const failed = () => {
    throw new Error("Command failed: gh run list\nGet \"https://api.github.com/\": EOF\n\u001b[2KFAIL  healthz");
  };
  assert.deepEqual(feedsWatch(failed, now), { warn: 'github.feeds — check could not run: Command failed: gh run list Get "https://api.github.com/": EOF [2KFAIL healthz' });
  assert.equal(errorText("a\nb"), "a b");
  assert.equal(errorText(new Error("x".repeat(300))).length, 200);
  // What was thrown may have no text to give (2026-12-10 review): the line is still written.
  const mute = new Error("x");
  Object.defineProperty(mute, "message", {
    get() {
      throw new Error("no");
    },
  });
  for (const thrown of [Object.create(null), mute]) {
    assert.equal(errorText(thrown), "an error that has no text");
    assert.deepEqual(
      feedsWatch(() => {
        throw thrown;
      }, now),
      { warn: "github.feeds — check could not run: an error that has no text" },
    );
  }
  // Both runs read the last five runs through it, and no report line carries an error as it came.
  const source = readFileSync(new URL("../scripts/daily-check.ts", import.meta.url), "utf8");
  assert.match(source, /"--limit", "5", "--json", "conclusion,status,createdAt,updatedAt"/u);
  assert.match(source, /const feeds = feedsWatch\(feedsRuns, Date\.now\(\)\);\n\s*if \(feeds\.fail\) failing\.push\(feeds\.fail\);\n\s*if \(feeds\.warn\) console\.log\(`WARN {2}\$\{feeds\.warn\}`\);/u);
  assert.match(source, /await guard\("github\.feeds", async \(\) => \{\n\s*checks\.push\(feedsRunCheck\(feedsRuns\(\), Date\.now\(\)\)\);/u);
  assert.equal(source.match(/err instanceof Error \? err\.message : err/gu)?.length, 1, "errors reach a report line through errorText");
  // Every place that writes a caught error into text does it through errorText, whatever the spelling (2026-12-10 review).
  const written = [...(source.match(/\$\{[^}]*\berr\b[^}]*\}/gu) ?? []), ...(source.match(/String\([^)]*\berr\b[^)]*\)/gu) ?? [])];
  assert.deepEqual(written, [...new Array(6).fill("${errorText(err)}"), "String(err instanceof Error ? err.message : err)"]);
});

test("feeds.embedded says what the check said: the case where syncing is not the first step is not told to sync (2026-12-12 review)", async () => {
  const { embeddedDetail } = await import("../scripts/daily-check.js");
  const { checkLine, syncPlan } = await import("../scripts/sync-embedded-feeds.js");
  const now = Date.parse("2026-10-04T00:00:00Z");
  const published = { publish_date: "2026-10-02", digest: `sha256:${"a".repeat(64)}`, released_at: "2026-10-02T18:00:00.000Z" };
  const older = checkLine("2026-09-29", syncPlan({ publish_date: "2026-09-29" }, published, now));
  assert.equal(embeddedDetail(1, `sync-embedded-feeds: ${older}\n`), "the embedded OFAC snapshot (2026-09-29) is older than the published release (2026-10-02): run npx tsx scripts/sync-embedded-feeds.ts and commit (before the next deploy)");
  // A snapshot rebuilt by hand that may be the newer list: the line that says to publish it first reaches the report whole.
  const rebuilt = checkLine("2026-10-02", syncPlan({ publish_date: "2026-10-02", digest: `sha256:${"c".repeat(64)}` }, published, now));
  assert.match(rebuilt, /publish that list first \(gh workflow run feeds\.yml\).* run it with --overwrite$/u);
  assert.ok(rebuilt.length < 600, "the report's cut takes nothing from it");
  assert.equal(embeddedDetail(1, `sync-embedded-feeds: ${rebuilt}\n`), `${rebuilt} (before the next deploy)`);
  // The script's last line of its own is the verdict: a warning of its own before it and another program's line after it are not.
  const noisy = `sync-embedded-feeds: GH_TOKEN is not a token: ignored\nnpm warn something else\nsync-embedded-feeds: ${older}\n(node:1) Warning: written at exit\n`;
  assert.equal(embeddedDetail(1, noisy), `${older} (before the next deploy)`);
  // What the script wrote is cleaned like any text; with nothing from it, the line is the general one.
  assert.equal(embeddedDetail(1, "sync-embedded-feeds: a\u001b[2Kb\n"), "a [2Kb (before the next deploy)");
  assert.equal(embeddedDetail(1, `sync-embedded-feeds: ${"a".repeat(700)}\n`), `${"a".repeat(600)} (before the next deploy)`);
  assert.equal(embeddedDetail(1, "npm warn something else\n"), "the embedded OFAC snapshot is not the published release, or records no release: sync it before the next deploy");
  assert.equal(embeddedDetail(1, undefined), "the embedded OFAC snapshot is not the published release, or records no release: sync it before the next deploy");
  for (const status of [2, null, undefined, "1"]) assert.equal(embeddedDetail(status, `sync-embedded-feeds: ${older}\n`), "could not compare the embedded OFAC snapshot");
  // A command that fails carries what it wrote to stderr: without it, the line above would fall back to "sync it" (2026-12-13 review).
  const { run } = await import("../scripts/daily-check.js");
  assert.equal(run(process.execPath, ["-e", 'console.log("out"); console.error("not this")']), "out\n");
  let ended: { status?: unknown; stderr?: unknown } = {};
  try {
    run(process.execPath, ["-e", `console.log("sync-embedded-feeds: not the verdict"); console.error(${JSON.stringify(`sync-embedded-feeds: ${rebuilt}`)}); process.exit(1)`]);
  } catch (err) {
    ended = err as typeof ended;
  }
  assert.equal(embeddedDetail(ended.status, ended.stderr), `${rebuilt} (before the next deploy)`);
  try {
    run(process.execPath, ["-e", `console.error(${JSON.stringify(`sync-embedded-feeds: ${older}`)}); process.exit(2)`]);
  } catch (err) {
    ended = err as typeof ended;
  }
  assert.equal(embeddedDetail(ended.status, ended.stderr), "could not compare the embedded OFAC snapshot");
  const source = readFileSync(new URL("../scripts/daily-check.ts", import.meta.url), "utf8");
  assert.match(source, /const failed = err as \{ status\?: unknown; stderr\?: unknown \};\n\s*add\("feeds\.embedded", "warn", embeddedDetail\(failed\.status, failed\.stderr\)\);/u);
  // The check writes that line under the mark the report looks for.
  const script = readFileSync(new URL("../scripts/sync-embedded-feeds.ts", import.meta.url), "utf8");
  assert.ok(script.includes("console.error(`sync-embedded-feeds: ${checkLine(embedded, plan)}`);"));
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

test("contract verification's sources: Blockscout closed warns while Sourcify answers, and a chain with neither fails (2026-12-20)", () => {
  const both = { blockscout: true, sourcify: true };
  const closed = { blockscout: false, sourcify: true };
  const open = { "eip155:1": both, "eip155:8453": both, "eip155:137": both, "eip155:10": both, "eip155:42161": both };
  assert.deepEqual(verificationCheck(open), { id: "contract_verification", level: "ok", detail: "Blockscout and Sourcify answer for ethereum, base, polygon, optimism, arbitrum" });
  // 2026-12-21: the four hosts behind a Cloudflare challenge, Optimism's open.
  assert.deepEqual(verificationCheck({ ...open, "eip155:1": closed, "eip155:8453": closed, "eip155:137": closed, "eip155:42161": closed }), {
    id: "contract_verification",
    level: "warn",
    detail: "Blockscout gives no answer for ethereum, base, polygon, arbitrum, Sourcify does: a verified contract that Sourcify does not hold is reviewed there, and so is a proxy known only by its implementation",
  });
  assert.deepEqual(verificationCheck({ ...open, "eip155:10": { blockscout: true, sourcify: false } }), { id: "contract_verification", level: "warn", detail: "Sourcify gives no answer for optimism: nothing stands in for Blockscout there" });
  assert.deepEqual(verificationCheck({ ...open, "eip155:1": closed, "eip155:8453": { blockscout: false, sourcify: false }, "eip155:10": { blockscout: true, sourcify: false } }), {
    id: "contract_verification",
    level: "fail",
    detail: "neither Blockscout nor Sourcify answers for base: every grant to a contract there is reviewed; Blockscout gives no answer for ethereum, Sourcify does: a verified contract that Sourcify does not hold is reviewed there, and so is a proxy known only by its implementation; Sourcify gives no answer for optimism: nothing stands in for Blockscout there",
  });
  assert.equal(verificationCheck({ "eip155:1": { blockscout: false, sourcify: false } }).level, "fail");
  assert.deepEqual(verificationCheck({}), { id: "contract_verification", level: "fail", detail: "no chain was asked" });
});
