// eval/bazaar.ts pays only when it was asked to, waits only for a time that ends, says NOT LISTED only of a
// route that two reads in a row missed, and keeps the report of what it paid (eval/bazaar-run.ts; 2026-12-17,
// 2026-12-18 and 2026-12-19 reviews). The run is run here whole, with a network, a payer, a clock and a disk
// of the test's own: nothing is paid and nothing is read or written outside the test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bazaar, bazaarRun, joinReads, readCatalog, readUntilListed, reportFile, DISCOVERY, MAX_PAGES, MAX_POLL_MINUTES, PAGE, PAY_TO, READ_PAUSE_MS, SUBJECT } from "../eval/bazaar-run.js";
import type { CatalogEntry } from "../eval/bazaar-run.js";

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
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "00010" }), { isPaying: true, pollMs: 600_000 });
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "2.5" }), { isPaying: true, pollMs: 150_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: "10" }), { isPaying: false, pollMs: 600_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: " 1 " }), { isPaying: false, pollMs: 60_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: "1440" }), { isPaying: false, pollMs: 86_400_000 });
  // An empty value is 0 to Number(): a paying run would have paid and read once, where it was meant to wait 10 minutes.
  // 1e308 minutes is a finite number whose milliseconds are not, and 1e300 minutes has finite milliseconds that no
  // run outlives: a wait is a day at most.
  const notMinutes = ["", " ", "\t", "abc", "10m", "1,5", "NaN", "Infinity", "-Infinity", "-1", "-0.001", "1e308", "1e300", "2.99e303", "1e15", "1441", "1440.001"];
  // Numbers to Number() that nobody means as minutes: 0x10 waited 16 minutes and 1e3 waited 1,000.
  const notDecimal = ["0x10", "0X10", "0b11", "0o17", "1e3", "1E3", "+5", "-0", ".5", "5.", "1_000", "\n5\n", "5\n", "\t5", "5 5", "١٠"];
  for (const POLL_MINUTES of [...notMinutes, ...notDecimal]) {
    for (const PAY of [undefined, "none"]) {
      assert.throws(() => bazaarRun({ PAY, POLL_MINUTES }), { message: `POLL_MINUTES=${POLL_MINUTES} is not a number of minutes from 0 to 1440, in decimal digits` }, `POLL_MINUTES=${JSON.stringify(POLL_MINUTES)} PAY=${PAY}`);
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

test("bazaar run: a run that waits pauses 30 s between the reads after its first one, joins each read with the one before only, and stops at its deadline", async () => {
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
  // A wait shorter than one read is over when the first read after the payment ends: that is still one read, not two.
  assert.deepEqual(await run(catalog([CHECK, BATCH], [[CHECK]]), true, 500), { listed: ["/@3"], total: 1003, isAllListed: false, reads: 3, calls: 2, sleeps: [30_000] });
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
  // An empty EVAL_OUT_DIR is no folder for a paying run either: it wrote to /bazaar-report.json.
  assert.equal(reportFile(true, "", ""), "eval/evidence/bazaar-report.json");
  assert.equal(reportFile(false, ".cache/maintenance/evidence", ".cache/maintenance/evidence"), ".cache/maintenance/evidence/bazaar-listing.json");
  // PAY=none EVAL_OUT_DIR=eval/evidence wrote over the report of the paid transactions.
  assert.equal(reportFile(false, "eval/evidence", "eval/evidence"), "eval/evidence/bazaar-listing.json");
});


const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64");

const entry = (resource: string, payTo: string = PAY_TO): CatalogEntry => ({
  resource,
  lastUpdated: "2026-12-19T09:00:00.000Z",
  serviceName: "x402check",
  tags: ["risk"],
  iconUrl: "https://x402check.xyz/icon.png",
  accepts: [
    { network: "eip155:8453", amount: "3500", payTo },
    { network: "solana:mainnet", maxAmountRequired: "3500", payTo: "sol" },
  ],
  extensions: { bazaar: { info: { input: { method: "POST" } } } },
});
const filler = (n: number): CatalogEntry[] => Array.from({ length: n }, (_, i) => entry(`https://other.example/r/${i}`, "0x0000000000000000000000000000000000000001"));
/** What the report says of an `entry`, and the line the run prints for it. */
const reported = (resource: string) => ({
  resource,
  lastUpdated: "2026-12-19T09:00:00.000Z",
  serviceName: "x402check",
  tags: ["risk"],
  iconUrl: "https://x402check.xyz/icon.png",
  quality: null,
  method: "POST",
  accepts: [
    { network: "eip155:8453", amount: "3500" },
    { network: "solana:mainnet", amount: "3500" },
  ],
});
const listedLine = (resource: string): string => `LISTED ${resource} · updated 2026-12-19T09:00:00.000Z · x402check · tags ["risk"] · icon yes · 2 networks · method POST`;

type Page = (offset: number, limit: number) => Response;
const page = (body: unknown, status = 200): Response => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
/** A catalog that pages as the API does. */
const pages =
  (all: ReadonlyArray<CatalogEntry | null>): Page =>
  (offset, limit) =>
    page({ items: all.slice(offset, offset + limit), pagination: { limit, offset, total: all.length }, x402Version: 2 });
const unavailable: Page = () => page({}, 503);

/**
 * Everything a run touches, with the order in which it touched it. `reads` answers each read of the
 * catalog in turn (the last one again after that) and a page takes a second of the clock; `receipts`
 * answers each paid call with a transaction, with none, with an HTTP status that is not a payment's, or
 * with a failure after the signed payment left.
 */
function world(reads: Page[], o: { receipts?: Array<string | number | null | Error>; carriesBazaar?: boolean; mkdir?: Error; payer?: Error } = {}) {
  const events: string[] = [];
  const logs: string[] = [];
  const files = new Map<string, string>();
  let clock = Date.UTC(2026, 11, 19, 12, 0, 0);
  let read = 0;
  let payments = 0;
  const network: typeof fetch = async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith(`${DISCOVERY}?`)) {
      const query = new URL(url).searchParams;
      const offset = Number(query.get("offset"));
      if (offset === 0) read += 1;
      events.push(`catalog read ${read} offset ${offset}`);
      clock += 1000;
      const answer = reads[Math.min(read, reads.length) - 1];
      if (answer === undefined) throw new Error("the test's catalog has no read");
      return answer(offset, Number(query.get("limit")));
    }
    if (input instanceof Request && input.headers.has("payment-signature")) {
      events.push(`paid ${input.method} ${url} ${await input.text()}`);
      const receipt = (o.receipts ?? ["0xaa", "0xbb"])[payments];
      payments += 1;
      if (receipt instanceof Error) throw receipt;
      if (typeof receipt === "number") return new Response("{}", { status: receipt });
      return new Response("{}", { status: 200, headers: receipt == null ? {} : { "payment-response": b64({ success: true, transaction: receipt }) } });
    }
    throw new Error(`the test's network has no ${url} without a payment`);
  };
  return {
    events,
    logs,
    files,
    report: (file: string): unknown => JSON.parse(files.get(file) ?? "null"),
    run: (env: Record<string, string>) =>
      bazaar({
        env,
        evidenceDir: env.EVAL_OUT_DIR ?? "eval/evidence",
        fetch: network,
        buildPayFetch: async (baseFetch) => {
          events.push("payer built");
          if (o.payer) throw o.payer;
          return (input, init) => {
            const headers = new Headers(init?.headers);
            headers.set("payment-signature", b64(o.carriesBazaar === false ? { x402Version: 2 } : { x402Version: 2, extensions: { bazaar: { info: { input: { method: "POST" } } } } }));
            return baseFetch(new Request(input, { ...init, headers }));
          };
        },
        settlementReceipt: (headers) => {
          const raw = headers.get("payment-response");
          return raw === null ? null : (JSON.parse(Buffer.from(raw, "base64").toString("utf8")) as { transaction?: string });
        },
        now: () => clock,
        sleep: async (ms) => {
          events.push(`sleep ${ms}`);
          clock += ms;
        },
        log: (line) => {
          logs.push(line);
        },
        mkdir: (dir) => {
          events.push(`mkdir ${dir}`);
          if (o.mkdir) throw o.mkdir;
        },
        write: (file, text) => {
          events.push(`write ${file}`);
          files.set(file, text);
        },
      }),
  };
}

const PAID_CHECK = `paid POST ${CHECK} ${JSON.stringify(SUBJECT)}`;
const PAID_BATCH = `paid POST ${BATCH} ${JSON.stringify({ requests: [SUBJECT] })}`;
const both = pages([entry(CHECK), ...filler(3), entry(BATCH)]);

test("bazaar: a listing-only run builds no payer, reads once when both routes are listed and twice before NOT LISTED, and writes bazaar-listing.json", async () => {
  const listed = world([both]);
  assert.equal(await listed.run({ PAY: "none" }), 0);
  assert.deepEqual(listed.events, ["mkdir .cache", "catalog read 1 offset 0", "write .cache/bazaar-listing.json"]);
  assert.deepEqual(listed.logs, [`listed before: 2 ${CHECK}, ${BATCH}`, listedLine(CHECK), listedLine(BATCH)]);
  const report = { timestamp: "2026-12-19T12:00:01.000Z", base: "https://x402check.xyz", catalog_total: 5, catalog_reads: 1, payments_sent: 0, paid: [], listed: [reported(CHECK), reported(BATCH)], all_listed: true, error: null };
  assert.equal(listed.files.get(".cache/bazaar-listing.json"), JSON.stringify(report, null, 2));

  // The batch route is in neither read: status 1. With EVAL_OUT_DIR=eval/evidence the file is still not the committed report.
  const missing = world([pages([entry(CHECK)])]);
  assert.equal(await missing.run({ PAY: "none", EVAL_OUT_DIR: "eval/evidence" }), 1);
  assert.deepEqual(missing.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "catalog read 2 offset 0", "write eval/evidence/bazaar-listing.json"]);
  assert.deepEqual(missing.logs, [`listed before: 1 ${CHECK}`, listedLine(CHECK), `NOT LISTED ${BATCH}`]);
  assert.deepEqual(missing.report("eval/evidence/bazaar-listing.json"), { ...report, timestamp: "2026-12-19T12:00:02.000Z", catalog_total: 1, catalog_reads: 2, listed: [reported(CHECK)], all_listed: false });
  assert.deepEqual([...missing.files.keys()], ["eval/evidence/bazaar-listing.json"]);

  // It waits when it is asked to: a minute, with reads that end at 1 s, 2 s, 33 s and 64 s.
  const waiting = world([pages([entry(CHECK)])]);
  assert.equal(await waiting.run({ PAY: "none", POLL_MINUTES: "1", EVAL_OUT_DIR: "" }), 1);
  assert.deepEqual(waiting.events, ["mkdir .cache", "catalog read 1 offset 0", "catalog read 2 offset 0", "sleep 30000", "catalog read 3 offset 0", "sleep 30000", "catalog read 4 offset 0", "write .cache/bazaar-listing.json"]);

  // Another deployment's routes are the ones under its base.
  const local = "http://localhost:8799";
  const other = world([pages([entry(CHECK), entry(`${local}/v1/risk-check/batch`), entry(`${local}/v1/risk-check`)])]);
  assert.equal(await other.run({ PAY: "none", X402CHECK_BASE: local }), 0);
  assert.deepEqual(other.report(".cache/bazaar-listing.json"), { ...report, base: local, catalog_total: 3, listed: [reported(`${local}/v1/risk-check/batch`), reported(`${local}/v1/risk-check`)] });
});

test("bazaar: a PAY or a POLL_MINUTES that is not understood stops the run before it makes a folder, reads or pays", async () => {
  for (const env of [{ PAY: "yes" }, { PAY: "" }, { PAY: "NONE" }, { PAY: "none", POLL_MINUTES: "abc" }, { POLL_MINUTES: "" }, { POLL_MINUTES: "0x10" }, { POLL_MINUTES: "1441" }] as Array<Record<string, string>>) {
    const refused = world([both]);
    await assert.rejects(refused.run(env), /^Error: (PAY=.* is not understood|POLL_MINUTES=.* is not a number of minutes)/u, JSON.stringify(env));
    assert.deepEqual([refused.events, refused.logs, refused.files.size], [[], [], 0], JSON.stringify(env));
  }
});

test("bazaar: a paying run pays one check and a batch of one item, after its folder is there and the catalog was read, and answers with the reads made after", async () => {
  assert.deepEqual(SUBJECT, { wallet: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", chain: "base" });
  const paying = world([both]);
  assert.equal(await paying.run({}), 0);
  assert.deepEqual(paying.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", PAID_CHECK, PAID_BATCH, "catalog read 2 offset 0", "write eval/evidence/bazaar-report.json"]);
  assert.deepEqual(paying.logs, [
    `listed before: 2 ${CHECK}, ${BATCH}`,
    "paid /v1/risk-check: HTTP 200, tx 0xaa; payment carried bazaar: true (method POST)",
    "paid /v1/risk-check/batch: HTTP 200, tx 0xbb; payment carried bazaar: true (method POST)",
    listedLine(CHECK),
    listedLine(BATCH),
  ]);
  const paid = [
    { path: "/v1/risk-check", status: 200, transaction: "0xaa", payment_carried_bazaar: true },
    { path: "/v1/risk-check/batch", status: 200, transaction: "0xbb", payment_carried_bazaar: true },
  ];
  const report = { timestamp: "2026-12-19T12:00:02.000Z", base: "https://x402check.xyz", catalog_total: 5, catalog_reads: 2, payments_sent: 2, paid, listed: [reported(CHECK), reported(BATCH)], all_listed: true, error: null };
  assert.equal(paying.files.get("eval/evidence/bazaar-report.json"), JSON.stringify(report, null, 2));

  // Both were listed before the payments and the catalog has neither after them: two reads say so, with no wait.
  const dropped = world([both, pages([])]);
  assert.equal(await dropped.run({ POLL_MINUTES: "0", EVAL_OUT_DIR: ".cache/maintenance/evidence" }), 1);
  assert.deepEqual(dropped.events, ["mkdir .cache/maintenance/evidence", "catalog read 1 offset 0", "payer built", PAID_CHECK, PAID_BATCH, "catalog read 2 offset 0", "sleep 30000", "catalog read 3 offset 0", "write .cache/maintenance/evidence/bazaar-report.json"]);
  assert.deepEqual(dropped.logs.slice(3), [`NOT LISTED ${CHECK}`, `NOT LISTED ${BATCH}`]);
  assert.deepEqual(dropped.report(".cache/maintenance/evidence/bazaar-report.json"), { ...report, timestamp: "2026-12-19T12:00:33.000Z", catalog_total: 0, catalog_reads: 3, listed: [], all_listed: false });

  // An empty EVAL_OUT_DIR is the committed folder, and the default wait is ten minutes: reads after the payments end at 2 s, 33 s, ... 622 s.
  const unlisted = world([pages([entry(CHECK)])]);
  assert.equal(await unlisted.run({ EVAL_OUT_DIR: "" }), 1);
  assert.equal(unlisted.events[0], "mkdir eval/evidence");
  assert.equal(unlisted.events.filter((e) => e.startsWith("catalog read")).length, 22);
  assert.equal(unlisted.events.filter((e) => e === "sleep 30000").length, 20);
  assert.equal(unlisted.events.at(-1), "write eval/evidence/bazaar-report.json");
});

test("bazaar: a paying run that cannot make its folder, read the catalog or build its payer pays nothing and writes nothing", async () => {
  const folder = world([both], { mkdir: new Error("EEXIST: file already exists, mkdir 'eval/evidence'") });
  await assert.rejects(folder.run({}), { message: "EEXIST: file already exists, mkdir 'eval/evidence'" });
  assert.deepEqual(folder.events, ["mkdir eval/evidence"]);

  const catalogDown = world([unavailable]);
  await assert.rejects(catalogDown.run({}), { message: "discovery HTTP 503" });
  assert.deepEqual(catalogDown.events, ["mkdir eval/evidence", "catalog read 1 offset 0"]);

  const payer = world([both], { payer: new Error("ENOENT: payer-evm.key") });
  await assert.rejects(payer.run({}), { message: "ENOENT: payer-evm.key" });
  assert.deepEqual(payer.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built"]);

  // A listing-only run has nothing to keep: a read that fails ends it with the error.
  const listing = world([pages([entry(CHECK)]), unavailable]);
  await assert.rejects(listing.run({ PAY: "none" }), { message: "discovery HTTP 503" });
  assert.deepEqual(listing.events, ["mkdir .cache", "catalog read 1 offset 0", "catalog read 2 offset 0"]);
  assert.deepEqual([folder.files.size, catalogDown.files.size, payer.files.size, listing.files.size], [0, 0, 0, 0]);
});

test("bazaar: once a payment was sent the run ends with its report, and a read that failed or a payment without its transaction is status 1", async () => {
  const paid = [
    { path: "/v1/risk-check", status: 200, transaction: "0xaa", payment_carried_bazaar: true },
    { path: "/v1/risk-check/batch", status: 200, transaction: "0xbb", payment_carried_bazaar: true },
  ];
  const base = { base: "https://x402check.xyz", payments_sent: 2, paid };

  // The first read after the payments fails: the transactions are in the report, and nothing is said to be listed.
  const down = world([both, unavailable]);
  assert.equal(await down.run({}), 1);
  assert.deepEqual(down.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", PAID_CHECK, PAID_BATCH, "catalog read 2 offset 0", "write eval/evidence/bazaar-report.json"]);
  assert.deepEqual(down.logs.slice(3), [`NOT READ ${CHECK}: discovery HTTP 503`, `NOT READ ${BATCH}: discovery HTTP 503`]);
  assert.deepEqual(down.report("eval/evidence/bazaar-report.json"), { timestamp: "2026-12-19T12:00:02.000Z", ...base, catalog_total: 5, catalog_reads: 1, listed: [], all_listed: false, error: "discovery HTTP 503" });

  // A later read fails: the reads that ended are counted, and the route that one of them had is not reported.
  const later = world([both, pages([entry(CHECK)]), unavailable]);
  assert.equal(await later.run({}), 1);
  assert.deepEqual(later.events.slice(5), ["catalog read 2 offset 0", "sleep 30000", "catalog read 3 offset 0", "write eval/evidence/bazaar-report.json"]);
  assert.deepEqual(later.report("eval/evidence/bazaar-report.json"), { timestamp: "2026-12-19T12:00:33.000Z", ...base, catalog_total: 5, catalog_reads: 2, listed: [], all_listed: false, error: "discovery HTTP 503" });

  // A payment that came back without a settlement transaction: both routes are listed, and the status is still 1.
  const unsettled = world([both], { receipts: ["0xaa", null] });
  assert.equal(await unsettled.run({}), 1);
  assert.equal(unsettled.logs[2], "paid /v1/risk-check/batch: HTTP 200, tx none; payment carried bazaar: true (method POST)");
  assert.deepEqual(unsettled.report("eval/evidence/bazaar-report.json"), { timestamp: "2026-12-19T12:00:02.000Z", ...base, paid: [paid[0], { ...paid[1], transaction: null }], catalog_total: 5, catalog_reads: 2, listed: [reported(CHECK), reported(BATCH)], all_listed: true, error: null });

  // The second payment was sent and its answer never came: the first one's transaction is kept, and two were sent.
  const lost = world([both], { receipts: ["0xaa", new Error("The operation was aborted due to timeout")] });
  assert.equal(await lost.run({}), 1);
  assert.deepEqual(lost.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", PAID_CHECK, PAID_BATCH, "write eval/evidence/bazaar-report.json"]);
  assert.deepEqual(lost.report("eval/evidence/bazaar-report.json"), { timestamp: "2026-12-19T12:00:01.000Z", ...base, paid: [paid[0]], catalog_total: 5, catalog_reads: 1, listed: [], all_listed: false, error: "The operation was aborted due to timeout" });

  // So was the first, and nothing came back: the report says that one was sent, and the second is not tried.
  const unanswered = world([both], { receipts: [new Error("fetch failed")] });
  assert.equal(await unanswered.run({}), 1);
  assert.deepEqual(unanswered.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", PAID_CHECK, "write eval/evidence/bazaar-report.json"]);
  assert.deepEqual(unanswered.report("eval/evidence/bazaar-report.json"), { timestamp: "2026-12-19T12:00:01.000Z", ...base, payments_sent: 1, paid: [], catalog_total: 5, catalog_reads: 1, listed: [], all_listed: false, error: "fetch failed" });

  // A payment that was refused and payments that did not carry the extension are reported as they were.
  const refused = world([both], { receipts: ["0xaa", 402], carriesBazaar: false });
  assert.equal(await refused.run({}), 1);
  assert.deepEqual(refused.logs.slice(1, 3), [
    "paid /v1/risk-check: HTTP 200, tx 0xaa; payment carried bazaar: false (method -)",
    "paid /v1/risk-check/batch: HTTP 402, tx none; payment carried bazaar: false (method -)",
  ]);
  assert.deepEqual(refused.report("eval/evidence/bazaar-report.json"), {
    timestamp: "2026-12-19T12:00:02.000Z",
    ...base,
    paid: [
      { ...paid[0], payment_carried_bazaar: false },
      { path: "/v1/risk-check/batch", status: 402, transaction: null, payment_carried_bazaar: false },
    ],
    catalog_total: 5,
    catalog_reads: 2,
    listed: [reported(CHECK), reported(BATCH)],
    all_listed: true,
    error: null,
  });
});

test("bazaar: the catalog is read to its last page, ours are the routes under the base that pay our address, and a page that is not the catalog's is an error", async () => {
  assert.deepEqual([DISCOVERY, PAGE, MAX_PAGES], ["https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources", 1000, 1000]);
  const requests: string[] = [];
  const reader = (answer: Page) => {
    requests.length = 0;
    return readCatalog({
      base: "https://x402check.xyz",
      fetch: async (input) => {
        const url = String(input);
        requests.push(url.slice(DISCOVERY.length));
        const query = new URL(url).searchParams;
        return answer(Number(query.get("offset")), Number(query.get("limit")));
      },
    });
  };
  // Not ours: our route paying another address, a host that only begins as ours, the base itself, and entries without a route or a payee.
  const decoys = [
    entry(CHECK, "0x0000000000000000000000000000000000000001"),
    entry("https://x402check.xyz.evil.example/v1/risk-check"),
    entry("https://x402check.xyz"),
    null,
    { resource: BATCH },
    { accepts: [{ payTo: PAY_TO }] } as unknown as CatalogEntry,
  ];
  const all = [...filler(2000), entry(CHECK), entry(BATCH), ...decoys, ...filler(494)];
  assert.deepEqual(await reader(pages(all)), { ours: [entry(CHECK), entry(BATCH)], total: 2502 });
  assert.deepEqual(requests, ["?limit=1000&offset=0", "?limit=1000&offset=1000", "?limit=1000&offset=2000"]);
  // A last page that is full is followed by an empty one.
  assert.deepEqual(await reader(pages(filler(2000))), { ours: [], total: 2000 });
  assert.deepEqual(requests, ["?limit=1000&offset=0", "?limit=1000&offset=1000", "?limit=1000&offset=2000"]);
  assert.deepEqual(await reader(pages([])), { ours: [], total: 0 });
  // An answer with no total ends at its short page.
  assert.deepEqual(await reader((offset) => page({ items: offset === 0 ? [entry(CHECK)] : [] })), { ours: [entry(CHECK)], total: 0 });

  await assert.rejects(reader(unavailable), { message: "discovery HTTP 503" });
  for (const body of [{}, null, { items: "none" }, { items: null, pagination: { total: 0 } }]) {
    await assert.rejects(reader(() => page(body)), { message: "discovery: the page at offset 0 has no items" }, JSON.stringify(body));
  }
  await assert.rejects(reader((offset, limit) => (offset === 0 ? pages(all)(offset, limit) : page({ pagination: { total: all.length } }))), { message: "discovery: the page at offset 1000 has no items" });
  // An API that gives 100 entries a page where 1000 were asked for: our routes, at 2000 and 2001, were never read.
  await assert.rejects(reader((offset) => page({ items: all.slice(offset, offset + 100), pagination: { total: all.length } })), { message: "discovery: the page at offset 0 has 100 items of the 1000 asked for, and the catalog has 2502" });
  assert.deepEqual(requests, ["?limit=1000&offset=0"]);
  // An API that ignores the offset never gives a short page.
  const full = JSON.stringify({ items: Array.from({ length: 1000 }, () => ({ resource: "https://other.example/r" })), pagination: { total: 1000 } });
  await assert.rejects(reader(() => new Response(full)), { message: "discovery: the catalog does not end in 1000 pages of 1000" });
  assert.equal(requests.length, 1000);
});

const WIRING = `import { mkdirSync, writeFileSync } from "node:fs";
import { bazaar } from "./bazaar-run.js";
import { EVAL_EVIDENCE_DIR } from "./harness.js";
import { buildPayFetch, settlementReceipt } from "./paid-fetch.js";

bazaar({
  env: process.env,
  evidenceDir: EVAL_EVIDENCE_DIR,
  fetch,
  buildPayFetch,
  settlementReceipt,
  now: Date.now,
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  log: (line) => console.log(line),
  mkdir: (dir) => void mkdirSync(dir, { recursive: true }),
  write: (file, text) => writeFileSync(file, text),
}).then(
  (status) => {
    process.exitCode = status;
  },
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
`;

test("bazaar: eval/bazaar.ts is its header and the run given the real network, payer, clock and disk, and nothing else", () => {
  const source = readFileSync(new URL("../eval/bazaar.ts", import.meta.url), "utf8");
  const lines = source.split("\n");
  const header = lines.findIndex((line) => !line.startsWith("//"));
  // Every line before the code is a comment, and what follows is compared whole: a line added to it, a
  // comment that hides or holds code included, is a change that this test is told about.
  assert.ok(header > 0);
  assert.equal(lines.slice(header).join("\n"), WIRING);
  // The run is given its environment by this file only, and reads no other.
  const run = readFileSync(new URL("../eval/bazaar-run.ts", import.meta.url), "utf8");
  assert.ok(!/\bprocess\b|\bglobalThis\b|\bimport\b|\brequire\b|\beval\s*\(/u.test(run.replace(/^\s*(\/\/|\/?\*).*$/gmu, "")));
});
