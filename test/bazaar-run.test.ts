// eval/bazaar.ts pays only when it was asked to, waits only for a time that ends, and says NOT LISTED
// only of a route that two reads in a row missed (eval/bazaar-run.ts; 2026-12-17 and 2026-12-18 reviews).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bazaarRun, joinReads, readUntilListed, reportFile, MAX_POLL_MINUTES, READ_PAUSE_MS } from "../eval/bazaar-run.js";

const CHECK = "https://x402check.xyz/v1/risk-check";
const BATCH = "https://x402check.xyz/v1/risk-check/batch";
const WANT = [CHECK, BATCH];

type Entry = { resource: string; read: number };

/**
 * A catalog that answers each read with the next list of routes (the last list again after that). A read
 * takes a second of its clock and a sleep takes what it was asked: no test waits.
 */
function catalog(first: string[], later: Array<string[] | Error>) {
  let clock = 0;
  let calls = 0;
  const sleeps: number[] = [];
  const entries = (routes: string[], read: number): Entry[] => routes.map((resource) => ({ resource, read }));
  return {
    sleeps,
    calls: () => calls,
    first: { ours: entries(first, 1), total: 1001 },
    read: async (): Promise<{ ours: Entry[]; total: number }> => {
      const answer = later[Math.min(calls, later.length - 1)];
      calls += 1;
      clock += 1000;
      if (answer === undefined) throw new Error("the test's catalog has no read left");
      if (answer instanceof Error) throw answer;
      return { ours: entries(answer, calls + 1), total: 1001 + calls };
    },
    now: () => clock,
    sleep: async (ms: number): Promise<void> => {
      sleeps.push(ms);
      clock += ms;
    },
  };
}

async function run(c: ReturnType<typeof catalog>, hasPaid: boolean, pollMs: number) {
  const result = await readUntilListed({ want: WANT, first: c.first, hasPaid, pollMs, read: c.read, now: c.now, sleep: c.sleep });
  return { ...result, listed: result.listed.map((e) => `${e.resource.slice(CHECK.length) || "/"}@${e.read}`), calls: c.calls(), sleeps: c.sleeps };
}

test("bazaar run: only a run without PAY pays, and only PAY=none reads the listing", () => {
  assert.deepEqual(bazaarRun({}), { isPaying: true, pollMs: 600_000 });
  assert.deepEqual(bazaarRun({ PAY: "none" }), { isPaying: false, pollMs: 0 });
  for (const PAY of ["", " ", "None", "NONE", "none ", " none", "nope", "no", "0", "false", "undefined"]) {
    // A wait that is understood does not make that PAY understood.
    for (const POLL_MINUTES of [undefined, "10"]) {
      assert.throws(() => bazaarRun({ PAY, POLL_MINUTES }), { message: `PAY=${PAY} is not understood: PAY=none only reads the listing, and a run without PAY pays $0.007` }, `PAY=${JSON.stringify(PAY)} POLL_MINUTES=${POLL_MINUTES}`);
    }
  }
  // The answer cannot be changed after it was given: a listing-only run stays one.
  const listing = bazaarRun({ PAY: "none" });
  assert.ok(Object.isFrozen(listing));
  assert.throws(() => Object.assign(listing, { isPaying: true }), TypeError);
  assert.equal(listing.isPaying, false);
});

test("bazaar run: the wait is a number of minutes that ends", () => {
  assert.equal(MAX_POLL_MINUTES, 1440);
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "0" }), { isPaying: true, pollMs: 0 });
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "-0" }), { isPaying: true, pollMs: 0 });
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "2.5" }), { isPaying: true, pollMs: 150_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: "10" }), { isPaying: false, pollMs: 600_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: " 1 " }), { isPaying: false, pollMs: 60_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: "1440" }), { isPaying: false, pollMs: 86_400_000 });
  // An empty value is 0 to Number(): a paying run would have paid and read once, where it was meant to wait 10 minutes.
  // 1e308 minutes is a finite number whose milliseconds are not, and 1e300 minutes has finite milliseconds that no
  // run outlives: a wait is a day at most.
  for (const POLL_MINUTES of ["", " ", "\t", "abc", "10m", "1,5", "NaN", "Infinity", "-Infinity", "-1", "-0.001", "1e308", "1e300", "2.99e303", "1e15", "1441", "1440.001"]) {
    for (const PAY of [undefined, "none"]) {
      assert.throws(() => bazaarRun({ PAY, POLL_MINUTES }), { message: `POLL_MINUTES=${POLL_MINUTES} is not a number of minutes from 0 to 1440` }, `POLL_MINUTES=${JSON.stringify(POLL_MINUTES)} PAY=${PAY}`);
    }
  }
});

test("bazaar run: a route that the read before had is not lost to a read that skipped it, and each route is there once", () => {
  const check = { resource: CHECK, lastUpdated: "old" };
  const batch = { resource: BATCH, lastUpdated: "old" };
  const newer = { ...check, lastUpdated: "new" };
  assert.deepEqual(joinReads([check], [batch]), [batch, check]);
  assert.deepEqual(joinReads([check, batch], []), [check, batch]);
  assert.deepEqual(joinReads([], [check]), [check]);
  assert.deepEqual(joinReads([], []), []);
  // The latest read's entry is the one kept.
  assert.deepEqual(joinReads([check, batch], [newer]), [newer, batch]);
  // A read that returned a route twice (the scan pages by offset) lists it once, from either read.
  assert.deepEqual(joinReads([batch], [newer, check]), [newer, batch]);
  assert.deepEqual(joinReads([batch, check, batch], []), [batch, check]);
  assert.deepEqual(joinReads([check], [batch, batch]), [batch, check]);
});

test("bazaar run: a listing-only run reads once when both routes are listed, and twice before it says NOT LISTED", async () => {
  assert.equal(READ_PAUSE_MS, 30_000);
  // Both in the first read: nothing more is read. A route that this read returned twice is listed once.
  assert.deepEqual(await run(catalog([CHECK, BATCH, CHECK], [[]]), false, 0), { listed: ["/@1", "/batch@1"], total: 1001, isAllListed: true, reads: 1, calls: 0, sleeps: [] });
  // One read skipped a route that the other has: both are listed, each from the read that had it.
  assert.deepEqual(await run(catalog([CHECK], [[BATCH]]), false, 0), { listed: ["/batch@2", "/@1"], total: 1002, isAllListed: true, reads: 2, calls: 1, sleeps: [] });
  assert.deepEqual(await run(catalog([BATCH], [[CHECK]]), false, 0), { listed: ["/@2", "/batch@1"], total: 1002, isAllListed: true, reads: 2, calls: 1, sleeps: [] });
  // Two reads in a row miss it: NOT LISTED, with no wait, and one route listed is not all of them.
  assert.deepEqual(await run(catalog([CHECK], [[CHECK]]), false, 0), { listed: ["/@2"], total: 1002, isAllListed: false, reads: 2, calls: 1, sleeps: [] });
  assert.deepEqual(await run(catalog([CHECK], [[]]), false, 0), { listed: ["/@1"], total: 1002, isAllListed: false, reads: 2, calls: 1, sleeps: [] });
  assert.deepEqual(await run(catalog([], [[]]), false, 0), { listed: [], total: 1002, isAllListed: false, reads: 2, calls: 1, sleeps: [] });
});

test("bazaar run: a run that waits reads again 30 s after each read, joins each read with the one before only, and stops at its deadline", async () => {
  // A minute's wait, a second for each read: the reads end at 1 s, 32 s and 63 s, and the third is past the deadline.
  assert.deepEqual(await run(catalog([CHECK], [[CHECK]]), false, 60_000), { listed: ["/@4"], total: 1004, isAllListed: false, reads: 4, calls: 3, sleeps: [30_000, 30_000] });
  // A read that ends at the deadline is the last one.
  assert.deepEqual(await run(catalog([CHECK], [[CHECK]]), false, 1000), { listed: ["/@2"], total: 1002, isAllListed: false, reads: 2, calls: 1, sleeps: [] });
  // It stops as soon as both are listed.
  assert.deepEqual(await run(catalog([CHECK], [[CHECK], [CHECK, BATCH], []]), false, 600_000), { listed: ["/@3", "/batch@3"], total: 1003, isAllListed: true, reads: 3, calls: 2, sleeps: [30_000] });
  // The per-call route of the first read is not carried to the fourth: the second and the third missed it.
  assert.deepEqual(await run(catalog([CHECK], [[], [], [BATCH]]), false, 60_000), { listed: ["/batch@4"], total: 1004, isAllListed: false, reads: 4, calls: 3, sleeps: [30_000, 30_000] });
  // Nor is the batch route of the second read: the third and the fourth missed it.
  assert.deepEqual(await run(catalog([], [[BATCH], [], [CHECK]]), false, 60_000), { listed: ["/@4"], total: 1004, isAllListed: false, reads: 4, calls: 3, sleeps: [30_000, 30_000] });
});

test("bazaar run: a run that paid answers with reads made after the payment only", async () => {
  // It reads again whatever the first read said, and the entries it reports are the new read's.
  assert.deepEqual(await run(catalog([CHECK, BATCH], [[CHECK, BATCH]]), true, 600_000), { listed: ["/@2", "/batch@2"], total: 1002, isAllListed: true, reads: 2, calls: 1, sleeps: [] });
  // Both were listed before the payment and the catalog has neither after it: NOT LISTED, and not after one read.
  assert.deepEqual(await run(catalog([CHECK, BATCH], [[]]), true, 0), { listed: [], total: 1003, isAllListed: false, reads: 3, calls: 2, sleeps: [30_000] });
  assert.deepEqual(await run(catalog([CHECK, BATCH], [[CHECK]]), true, 0), { listed: ["/@3"], total: 1003, isAllListed: false, reads: 3, calls: 2, sleeps: [30_000] });
  // Two reads after the payment that each skipped one route list both.
  assert.deepEqual(await run(catalog([], [[CHECK], [BATCH]]), true, 0), { listed: ["/batch@3", "/@2"], total: 1003, isAllListed: true, reads: 3, calls: 2, sleeps: [30_000] });
  // Its wait ends as a listing-only run's does.
  assert.deepEqual(await run(catalog([CHECK, BATCH], [[CHECK]]), true, 60_000), { listed: ["/@4"], total: 1004, isAllListed: false, reads: 4, calls: 3, sleeps: [30_000, 30_000] });
});

test("bazaar run: a read that fails ends the run with its error", async () => {
  const failure = new Error("discovery HTTP 503");
  await assert.rejects(run(catalog([CHECK], [failure]), false, 0), failure);
  await assert.rejects(run(catalog([CHECK, BATCH], [[CHECK], failure]), true, 600_000), failure);
});

test("bazaar run: a listing-only run writes a file that is not the committed report, whatever the folder", () => {
  assert.equal(reportFile(true, "eval/evidence", undefined), "eval/evidence/bazaar-report.json");
  assert.equal(reportFile(true, ".cache/maintenance/evidence", ".cache/maintenance/evidence"), ".cache/maintenance/evidence/bazaar-report.json");
  assert.equal(reportFile(false, "eval/evidence", undefined), ".cache/bazaar-listing.json");
  assert.equal(reportFile(false, "", ""), ".cache/bazaar-listing.json");
  assert.equal(reportFile(false, ".cache/maintenance/evidence", ".cache/maintenance/evidence"), ".cache/maintenance/evidence/bazaar-listing.json");
  // PAY=none EVAL_OUT_DIR=eval/evidence wrote over the report of the paid transactions.
  assert.equal(reportFile(false, "eval/evidence", "eval/evidence"), "eval/evidence/bazaar-listing.json");
});

test("bazaar run: eval/bazaar.ts asks what it was told before it reads or pays, and reads, reports and fails by readUntilListed's answer", () => {
  const source = readFileSync(new URL("../eval/bazaar.ts", import.meta.url), "utf8");
  // Without its comments, the block ones too: a main() inside one is not the one that runs.
  const code = source
    .replace(/\/\*[\s\S]*?\*\//gu, "")
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("//"))
    .join("\n");
  // The first statement of main(), and main() is the only thing the module runs.
  assert.match(code, /async function main\(\): Promise<void> \{\n  const run = bazaarRun\(process\.env\);\n  const first = await listed\(\);\n/u);
  assert.equal(code.match(/\bbazaarRun\(/gu)?.length, 1);
  assert.equal(code.match(/\bmain\(/gu)?.length, 2, "declared once, called once");
  assert.equal(code.match(/\bmain\b/gu)?.length, 2, "and nothing else has that name");
  assert.ok(code.indexOf("bazaarRun(process.env)") < code.indexOf("await listed()"), "nothing is read before it");
  assert.equal(code.match(/\blisted\(/gu)?.length, 2, "declared, and called once by main(): the other reads are readUntilListed's");
  // PAY and POLL_MINUTES are read nowhere else, and what bazaarRun gave is not written to.
  assert.ok(!/process\.env\.(PAY|POLL_MINUTES)\b/u.test(code));
  assert.ok(!/\brun\s*(\.\w+|\[[^\]]*\])\s*=(?!=)/u.test(code));
  assert.equal(code.match(/(?<![-.\w])run\b/gu)?.length, 4, "declared, and read for isPaying (twice) and pollMs");
  assert.match(code, /\n  if \(run\.isPaying\) \{\n    const pay = await buildPayFetch\(observe\);\n/u);
  assert.equal(code.match(/\bbuildPayFetch\(/gu)?.length, 1, "one place pays");
  assert.equal(code.match(/\bpay\(/gu)?.length, 1, "and only inside it");
  // The reads after the first, their join and their wait are readUntilListed's, with the wait that bazaarRun gave.
  assert.match(code, /\n  const result = await readUntilListed\(\{ want: WANT, first, hasPaid: paid\.length > 0, pollMs: run\.pollMs, read: listed, now: Date\.now, sleep: \(ms\) => new Promise\(\(r\) => setTimeout\(r, ms\)\) \}\);\n/u);
  assert.equal(code.match(/\breadUntilListed\(/gu)?.length, 1);
  assert.match(code, /\nconst WANT = \[`\$\{BASE\}\/v1\/risk-check`, `\$\{BASE\}\/v1\/risk-check\/batch`\];\n/u);
  // What is printed, written and returned is that answer.
  assert.match(code, /\n  for \(const w of WANT\) \{\n    const e = result\.listed\.find\(\(i\) => i\.resource === w\);\n/u);
  assert.match(code, /\n    catalog_total: result\.total,\n    catalog_reads: result\.reads,\n    paid,\n    listed: result\.listed\.map\(/u);
  assert.match(code, /\n    all_listed: result\.isAllListed,\n  \};\n  const out = reportFile\(run\.isPaying, EVAL_EVIDENCE_DIR, process\.env\.EVAL_OUT_DIR\);\n/u);
  assert.match(code, /\n  writeFileSync\(out, JSON\.stringify\(report, null, 2\)\);\n  if \(!report\.all_listed\) process\.exitCode = 1;\n\}\n/u);
});
