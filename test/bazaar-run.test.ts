// eval/bazaar.ts pays only when it was asked to and only what it means to, waits only for a time that ends,
// says NOT LISTED only of a route that two reads in a row missed, and keeps the report of what it paid
// (eval/bazaar-run.ts; 2026-12-17 to 2026-12-20 reviews). The run is run here whole, with a network, a clock
// and a disk of the test's own, and the payer is the real x402 wrapper over a scheme that signs nothing:
// nothing is paid and nothing is read or written outside the test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { bazaar, bazaarRun, joinReads, readCatalog, readUntilListed, reportFile, runBase, DISCOVERY, MAX_PAGES, MAX_PAYMENT, MAX_POLL_MINUTES, MAX_UNREAD_PER_CENT, PAGE, PAY_NETWORK, PAY_TO, READ_PAUSE_MS, SUBJECT } from "../eval/bazaar-run.js";
import type { CatalogEntry, PayFetch } from "../eval/bazaar-run.js";
import { settlementReceipt } from "../eval/paid-fetch.js";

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
  // So did a paying run that failed: its report is beside the committed one. A listing-only run has one file.
  assert.equal(reportFile(true, "eval/evidence", undefined, true), "eval/evidence/bazaar-report-failed.json");
  assert.equal(reportFile(true, "", "", true), "eval/evidence/bazaar-report-failed.json");
  assert.equal(reportFile(false, "eval/evidence", "eval/evidence", true), "eval/evidence/bazaar-listing.json");
});

const NOT_ORIGINS = ["", " ", "x402check.xyz", "https://", "https://x402check.xyz/", "https://x402check.xyz/v1", "https://x402check.xyz?x=1", "https://x402check.xyz#x", "https://x402check.xyz:443", "HTTPS://x402check.xyz", "https://X402check.xyz", " https://x402check.xyz", "https://x402check.xyz ", "https://user@x402check.xyz", "ftp://x402check.xyz", "file:///tmp"];

test("bazaar run: the deployment is an origin, written as the catalog writes it", () => {
  assert.equal(runBase(undefined), "https://x402check.xyz");
  for (const origin of ["https://x402check.xyz", "https://staging.x402check.xyz", "http://localhost:8799", "http://127.0.0.1:8799"]) assert.equal(runBase(origin), origin);
  // With a slash at its end the run paid //v1/risk-check and waited for routes that no entry matches.
  for (const value of NOT_ORIGINS) {
    assert.throws(() => runBase(value), { message: `X402CHECK_BASE=${value} is not an origin such as https://x402check.xyz, with no path and no slash at its end` }, JSON.stringify(value));
  }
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

/** An option that the server offers for a paid call. */
type Ask = { network: string; amount: string; payTo: string };
const BASE_ASK: Ask = { network: "eip155:8453", amount: "3500", payTo: PAY_TO };
const SOLANA_ASK: Ask = { network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", amount: "3500", payTo: "SolanaPayToOfTheTest" };
const SIGNATURE = "0xSIGNATURE-OF-THE-TEST";
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

type World = {
  /**
   * The answer to each signed payment, in turn: a transaction (HTTP 200 with its receipt), null (200 with
   * no receipt), an HTTP status with no receipt, a status with a receipt, or a failure after the payment left.
   */
  receipts?: Array<string | number | null | Error | { status: number; transaction: string }>;
  /** What the server offers to each unsigned call, in turn (the last one again after that); null asks for no payment. */
  asks?: Array<Ask[] | null>;
  /** The method of the `bazaar` extension that the server declares to each unsigned call (the last one again after that); null declares none. */
  declares?: Array<string | null>;
  /** The networks that the payer signs for. eval/paid-fetch.ts signs for Solana unless PAY_NETWORK says eip155. */
  payerSigns?: "eip155:*" | "solana:*";
  /** A payer of the test's own in the wrapper's place: it sends this payment at once, as a URL and an init object. */
  signs?: { payment: unknown };
  mkdir?: Error;
  payer?: Error;
  write?: Error;
};

const nth = <T>(list: readonly T[], n: number): T | undefined => list[Math.min(n, list.length - 1)];

/**
 * Everything a run touches, with the order in which it touched it. `reads` answers each read of the
 * catalog in turn (the last one again after that); a read is one event, at its first page, and takes a
 * second of the clock. The payer is
 * the real x402 wrapper: it sends each call unsigned, and signs what the server's 402 offers.
 */
function world(reads: Page[], o: World = {}) {
  const events: string[] = [];
  const logs: string[] = [];
  const files = new Map<string, string>();
  let clock = Date.UTC(2026, 11, 19, 12, 0, 0);
  let read = 0;
  let asked = 0;
  let payments = 0;
  const network: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.startsWith(`${DISCOVERY}?`)) {
      const query = new URL(url).searchParams;
      const offset = Number(query.get("offset"));
      if (offset === 0) {
        read += 1;
        events.push(`catalog read ${read} offset 0`);
        clock += 1000;
      }
      const answer = reads[Math.min(read, reads.length) - 1];
      if (answer === undefined) throw new Error("the test's catalog has no read");
      return answer(offset, Number(query.get("limit")));
    }
    const request = input instanceof Request ? input : new Request(input, init);
    const call = `${request.method} ${url} ${request.headers.get("content-type")} ${await request.clone().text()}`;
    if (!request.headers.has("payment-signature")) {
      const ask = nth(o.asks ?? [[SOLANA_ASK, BASE_ASK]], asked);
      const method = nth(o.declares ?? ["POST"], asked);
      asked += 1;
      events.push(`asked ${call}`);
      if (ask === undefined) throw new Error("the test's server has no answer");
      if (ask === null) return new Response("{}", { status: 200 });
      const required = {
        x402Version: 2,
        error: "payment required",
        resource: { url, description: "risk check", mimeType: "application/json" },
        accepts: ask.map((a) => ({ scheme: "exact", ...a, asset: USDC, maxTimeoutSeconds: 60, extra: {} })),
        ...(method == null ? {} : { extensions: { bazaar: { info: { input: { type: "http", method } }, schema: {} } } }),
      };
      return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": b64(required) } });
    }
    events.push(`paid ${call}`);
    const receipt = (o.receipts ?? ["0xaa", "0xbb"])[payments];
    payments += 1;
    if (receipt instanceof Error) throw receipt;
    if (typeof receipt === "number") return new Response("{}", { status: receipt });
    if (receipt == null) return new Response("{}", { status: 200 });
    const { status, transaction } = typeof receipt === "string" ? { status: 200, transaction: receipt } : receipt;
    return new Response("{}", { status, headers: { "PAYMENT-RESPONSE": b64({ success: status === 200, transaction, network: "eip155:8453", payer: "0xpayer" }) } });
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
          if (o.signs) {
            const { payment } = o.signs;
            return (input, init) => {
              const headers = new Headers(init?.headers);
              headers.set("payment-signature", b64(payment));
              return baseFetch(input, { ...init, headers });
            };
          }
          // As eval/paid-fetch.ts builds it, with a scheme that signs nothing in the place of the payer's key.
          const client = new x402Client();
          client.setSpendControls({ maxAmountPerPayment: "$1" });
          client.register(o.payerSigns ?? "eip155:*", {
            scheme: "exact",
            findDefaultAsset: (asset) => (asset === USDC ? { asset, decimals: 6, symbol: "USDC" } : undefined),
            createPaymentPayload: async (x402Version) => ({ x402Version, payload: { signature: SIGNATURE } }),
          });
          return wrapFetchWithPayment(baseFetch, client) as PayFetch;
        },
        settlementReceipt,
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
          if (o.write) throw o.write;
          files.set(file, text);
        },
      }),
  };
}

const call = (route: string, body: unknown): string => `POST ${route} application/json ${JSON.stringify(body)}`;
const ASKED_CHECK = `asked ${call(CHECK, SUBJECT)}`;
const PAID_CHECK = `paid ${call(CHECK, SUBJECT)}`;
const ASKED_BATCH = `asked ${call(BATCH, { requests: [SUBJECT] })}`;
const PAID_BATCH = `paid ${call(BATCH, { requests: [SUBJECT] })}`;
const PAYMENTS = [ASKED_CHECK, PAID_CHECK, ASKED_BATCH, PAID_BATCH];
const REPORT = "eval/evidence/bazaar-report.json";
const FAILED = "eval/evidence/bazaar-report-failed.json";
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

  // A file that cannot be written ends it with the error: it paid nothing, and prints no report.
  const readOnly = world([both], { write: new Error("EACCES: permission denied, open '.cache/bazaar-listing.json'") });
  await assert.rejects(readOnly.run({ PAY: "none" }), { message: "EACCES: permission denied, open '.cache/bazaar-listing.json'" });
  assert.deepEqual(readOnly.logs, listed.logs);
});

test("bazaar: a PAY, a POLL_MINUTES or an X402CHECK_BASE that is not understood stops the run before it makes a folder, reads or pays", async () => {
  const refusals: Array<Record<string, string>> = [{ PAY: "yes" }, { PAY: "" }, { PAY: "NONE" }, { PAY: "none", POLL_MINUTES: "abc" }, { POLL_MINUTES: "" }, { POLL_MINUTES: "0x10" }, { POLL_MINUTES: "1441" }];
  for (const X402CHECK_BASE of NOT_ORIGINS) refusals.push({ X402CHECK_BASE }, { PAY: "none", X402CHECK_BASE });
  for (const env of refusals) {
    const refused = world([both]);
    await assert.rejects(refused.run(env), /^Error: (PAY=.* is not understood|POLL_MINUTES=.* is not a number of minutes|X402CHECK_BASE=.* is not an origin)/u, JSON.stringify(env));
    assert.deepEqual([refused.events, refused.logs, refused.files.size], [[], [], 0], JSON.stringify(env));
  }
});

test("bazaar: a paying run pays one check and a batch of one item, after its folder is there and the catalog was read, and answers with the reads made after", async () => {
  assert.deepEqual(SUBJECT, { wallet: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", chain: "base" });
  const paying = world([both]);
  assert.equal(await paying.run({}), 0);
  assert.deepEqual(paying.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ...PAYMENTS, "catalog read 2 offset 0", `write ${REPORT}`]);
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
  assert.equal(paying.files.get(REPORT), JSON.stringify(report, null, 2));
  // Nothing of what the payer signed is printed or written.
  assert.ok(![...paying.logs, ...paying.files.values()].some((text) => text.includes(SIGNATURE)));

  // Both were listed before the payments and the catalog has neither after them: two reads say so, with no wait.
  const dropped = world([both, pages([])]);
  assert.equal(await dropped.run({ POLL_MINUTES: "0", EVAL_OUT_DIR: ".cache/maintenance/evidence" }), 1);
  assert.deepEqual(dropped.events, ["mkdir .cache/maintenance/evidence", "catalog read 1 offset 0", "payer built", ...PAYMENTS, "catalog read 2 offset 0", "sleep 30000", "catalog read 3 offset 0", "write .cache/maintenance/evidence/bazaar-report.json"]);
  assert.deepEqual(dropped.logs.slice(3), [`NOT LISTED ${CHECK}`, `NOT LISTED ${BATCH}`]);
  assert.deepEqual(dropped.report(".cache/maintenance/evidence/bazaar-report.json"), { ...report, timestamp: "2026-12-19T12:00:33.000Z", catalog_total: 0, catalog_reads: 3, listed: [], all_listed: false });

  // An empty EVAL_OUT_DIR is the committed folder, and the default wait is ten minutes: reads after the payments end at 2 s, 33 s, ... 622 s.
  const unlisted = world([pages([entry(CHECK)])]);
  assert.equal(await unlisted.run({ EVAL_OUT_DIR: "" }), 1);
  assert.equal(unlisted.events[0], "mkdir eval/evidence");
  assert.equal(unlisted.events.filter((e) => e.startsWith("catalog read")).length, 22);
  assert.equal(unlisted.events.filter((e) => e === "sleep 30000").length, 20);
  assert.equal(unlisted.events.at(-1), `write ${REPORT}`);

  // Another deployment is paid at its own routes, and they are the ones read.
  const local = "http://localhost:8799";
  const other = world([pages([entry(`${local}/v1/risk-check`), entry(`${local}/v1/risk-check/batch`), entry(CHECK), entry(BATCH)])]);
  assert.equal(await other.run({ X402CHECK_BASE: local }), 0);
  assert.deepEqual(
    other.events.filter((e) => e.startsWith("paid ")),
    [`paid ${call(`${local}/v1/risk-check`, SUBJECT)}`, `paid ${call(`${local}/v1/risk-check/batch`, { requests: [SUBJECT] })}`],
  );
  assert.deepEqual(other.report(REPORT), { ...report, base: local, catalog_total: 4, listed: [reported(`${local}/v1/risk-check`), reported(`${local}/v1/risk-check/batch`)] });

  // Each payment is reported with the extension that it carried itself, not the other's.
  for (const declares of [
    ["POST", null],
    [null, "GET"],
  ]) {
    const mixed = world([both], { declares });
    assert.equal(await mixed.run({}), 0);
    assert.deepEqual(
      mixed.logs.slice(1, 3),
      ["/v1/risk-check", "/v1/risk-check/batch"].map((path, i) => `paid ${path}: HTTP 200, tx ${i === 0 ? "0xaa" : "0xbb"}; payment carried bazaar: ${declares[i] !== null} (method ${declares[i] ?? "-"})`),
    );
    assert.deepEqual(mixed.report(REPORT), { ...report, paid: paid.map((p, i) => ({ ...p, payment_carried_bazaar: declares[i] !== null })) });
  }
});

test("bazaar: each page of the catalog has 30 s to answer, and each paid call 60 s", async () => {
  const limits: number[] = [];
  const timeout = AbortSignal.timeout;
  AbortSignal.timeout = (ms) => {
    limits.push(ms);
    return timeout.call(AbortSignal, ms);
  };
  try {
    assert.equal(await world([pages([...filler(1000), entry(CHECK), entry(BATCH)])]).run({}), 0);
  } finally {
    AbortSignal.timeout = timeout;
  }
  // Each read is three pages: 1000 entries, 2, and the empty one that ends it.
  assert.deepEqual(limits, [30_000, 30_000, 30_000, 60_000, 60_000, 30_000, 30_000, 30_000]);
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

test("bazaar: a signed payment that is not one item's price at most, on Base, to our address, is not sent", async () => {
  assert.deepEqual([PAY_NETWORK, MAX_PAYMENT], ["eip155:8453", 3500n]);
  const notSent = (a: Ask): string => `the payer signed ${a.amount} on ${a.network} to ${a.payTo}, and a payment of this run is 3500 at most on eip155:8453 to ${PAY_TO}: it was not sent (run it with PAY_NETWORK=eip155:8453)`;
  const beforeAnyPayment = ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ASKED_CHECK];

  // A run without PAY_NETWORK=eip155:8453 has a payer that signs for Solana: the server offers it, and CDP does not settle it.
  const solana = world([both], { payerSigns: "solana:*" });
  await assert.rejects(solana.run({}), { message: notSent(SOLANA_ASK) });
  assert.deepEqual([solana.events, solana.files.size], [beforeAnyPayment, 0]);

  // A server that asks more than an item's price, for another address or on another network.
  for (const ask of [
    { ...BASE_ASK, amount: "3501" },
    { ...BASE_ASK, amount: "1000000" },
    { ...BASE_ASK, payTo: "0x0000000000000000000000000000000000000001" },
    { ...BASE_ASK, payTo: PAY_TO.toLowerCase() },
    { ...BASE_ASK, network: "eip155:137" },
  ]) {
    const asking = world([both], { asks: [[ask]] });
    await assert.rejects(asking.run({}), { message: notSent(ask) }, JSON.stringify(ask));
    assert.deepEqual([asking.events, asking.files.size], [beforeAnyPayment, 0], JSON.stringify(ask));
  }
  // Less than the price is paid.
  assert.equal(await world([both], { asks: [[{ ...BASE_ASK, amount: "3499" }]] }).run({}), 0);

  // The second payment is the one refused: the first was sent, so the run ends with its report.
  const twice = { ...BASE_ASK, amount: "7000" };
  const second = world([both], { asks: [[BASE_ASK], [twice]] });
  assert.equal(await second.run({}), 1);
  assert.deepEqual(second.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ASKED_CHECK, PAID_CHECK, ASKED_BATCH, `write ${FAILED}`]);
  assert.deepEqual(second.report(FAILED), {
    timestamp: "2026-12-19T12:00:01.000Z",
    base: "https://x402check.xyz",
    catalog_total: 5,
    catalog_reads: 1,
    payments_sent: 1,
    paid: [{ path: "/v1/risk-check", status: 200, transaction: "0xaa", payment_carried_bazaar: true }],
    listed: [],
    all_listed: false,
    error: notSent(twice),
  });

  // A payer that hands the fetch a URL and an init object is read as well, and a payment that does not say what it pays is not sent.
  const unreadable: unknown[] = [null, 7, {}, { accepted: null }, { accepted: {} }, { accepted: { ...BASE_ASK, amount: 3500 } }];
  for (const amount of ["", " ", "abc", "-1", "+1", "0x10", "1e3", "3500.0", " 3500", "3500 ", "٣٥٠٠"]) unreadable.push({ accepted: { ...BASE_ASK, amount } });
  for (const payment of unreadable) {
    const hand = world([both], { signs: { payment } });
    await assert.rejects(hand.run({}), /^Error: the payer signed .*: it was not sent/u, JSON.stringify(payment));
    assert.deepEqual([hand.events, hand.files.size], [beforeAnyPayment.slice(0, 3), 0], JSON.stringify(payment));
  }
  const hand = world([both], { signs: { payment: { accepted: { ...BASE_ASK, amount: "0" }, extensions: { bazaar: { info: { input: { method: "PUT" } } } } } } });
  assert.equal(await hand.run({}), 0);
  assert.deepEqual(hand.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", PAID_CHECK, PAID_BATCH, "catalog read 2 offset 0", `write ${REPORT}`]);
  assert.equal(hand.logs[1], "paid /v1/risk-check: HTTP 200, tx 0xaa; payment carried bazaar: true (method PUT)");
  assert.equal((hand.report(REPORT) as { payments_sent: number }).payments_sent, 2);
});

test("bazaar: once a payment was sent the run ends with its report, and a read that failed or a payment that did not settle is status 1 and bazaar-report-failed.json", async () => {
  const paid = [
    { path: "/v1/risk-check", status: 200, transaction: "0xaa", payment_carried_bazaar: true },
    { path: "/v1/risk-check/batch", status: 200, transaction: "0xbb", payment_carried_bazaar: true },
  ];
  const base = { base: "https://x402check.xyz", payments_sent: 2, paid };
  const bothListed = { timestamp: "2026-12-19T12:00:02.000Z", base: "https://x402check.xyz", catalog_total: 5, catalog_reads: 2, payments_sent: 2, paid, listed: [reported(CHECK), reported(BATCH)], all_listed: true, error: null };

  // The first read after the payments fails: the transactions are in the report, and nothing is said to be listed.
  const down = world([both, unavailable]);
  assert.equal(await down.run({}), 1);
  assert.deepEqual(down.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ...PAYMENTS, "catalog read 2 offset 0", `write ${FAILED}`]);
  assert.deepEqual(down.logs.slice(3), [`NOT READ ${CHECK}: discovery HTTP 503`, `NOT READ ${BATCH}: discovery HTTP 503`]);
  assert.deepEqual(down.report(FAILED), { timestamp: "2026-12-19T12:00:02.000Z", ...base, catalog_total: 5, catalog_reads: 1, listed: [], all_listed: false, error: "discovery HTTP 503" });
  // The committed report is not written over by a run that failed.
  assert.deepEqual([...down.files.keys()], [FAILED]);

  // A later read fails: the reads that ended are counted, and the route that one of them had is not reported.
  const later = world([both, pages([entry(CHECK)]), unavailable]);
  assert.equal(await later.run({}), 1);
  assert.deepEqual(later.events.slice(7), ["catalog read 2 offset 0", "sleep 30000", "catalog read 3 offset 0", `write ${FAILED}`]);
  assert.deepEqual(later.report(FAILED), { timestamp: "2026-12-19T12:00:33.000Z", ...base, catalog_total: 5, catalog_reads: 2, listed: [], all_listed: false, error: "discovery HTTP 503" });

  // A payment that came back without a settlement transaction: both routes are listed, and the status is still 1.
  const unsettled = world([both], { receipts: ["0xaa", null] });
  assert.equal(await unsettled.run({}), 1);
  assert.equal(unsettled.logs[2], "paid /v1/risk-check/batch: HTTP 200, tx none; payment carried bazaar: true (method POST)");
  assert.deepEqual(unsettled.report(FAILED), { ...bothListed, paid: [paid[0], { ...paid[1], transaction: null }] });
  assert.deepEqual([...unsettled.files.keys()], [FAILED]);

  // A settlement that failed has a receipt with an empty transaction, and an answer that is not 200 is no verdict paid for.
  const failed = world([both], { receipts: ["0xaa", { status: 402, transaction: "" }] });
  assert.equal(await failed.run({}), 1);
  assert.equal(failed.logs[2], "paid /v1/risk-check/batch: HTTP 402, tx none; payment carried bazaar: true (method POST)");
  assert.deepEqual(failed.report(FAILED), { ...bothListed, paid: [paid[0], { ...paid[1], status: 402, transaction: null }] });
  const broken = world([both], { receipts: [{ status: 500, transaction: "0xaa" }, "0xbb"] });
  assert.equal(await broken.run({}), 1);
  assert.deepEqual(broken.report(FAILED), { ...bothListed, paid: [{ ...paid[0], status: 500 }, paid[1]] });

  // The second payment was sent and its answer never came: the first one's transaction is kept, and two were sent.
  const lost = world([both], { receipts: ["0xaa", new Error("The operation was aborted due to timeout")] });
  assert.equal(await lost.run({}), 1);
  assert.deepEqual(lost.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ...PAYMENTS, `write ${FAILED}`]);
  assert.deepEqual(lost.report(FAILED), { timestamp: "2026-12-19T12:00:01.000Z", ...base, paid: [paid[0]], catalog_total: 5, catalog_reads: 1, listed: [], all_listed: false, error: "The operation was aborted due to timeout" });

  // So was the first, and nothing came back: the report says that one was sent, and the second is not tried.
  const unanswered = world([both], { receipts: [new Error("fetch failed")] });
  assert.equal(await unanswered.run({}), 1);
  assert.deepEqual(unanswered.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ASKED_CHECK, PAID_CHECK, `write ${FAILED}`]);
  assert.deepEqual(unanswered.report(FAILED), { timestamp: "2026-12-19T12:00:01.000Z", ...base, payments_sent: 1, paid: [], catalog_total: 5, catalog_reads: 1, listed: [], all_listed: false, error: "fetch failed" });

  // A payment that was refused and payments that did not carry the extension are reported as they were.
  const refused = world([both], { receipts: ["0xaa", 402], declares: [null] });
  assert.equal(await refused.run({}), 1);
  assert.deepEqual(refused.logs.slice(1, 3), [
    "paid /v1/risk-check: HTTP 200, tx 0xaa; payment carried bazaar: false (method -)",
    "paid /v1/risk-check/batch: HTTP 402, tx none; payment carried bazaar: false (method -)",
  ]);
  assert.deepEqual(refused.report(FAILED), {
    ...bothListed,
    paid: [
      { ...paid[0], payment_carried_bazaar: false },
      { path: "/v1/risk-check/batch", status: 402, transaction: null, payment_carried_bazaar: false },
    ],
  });

  // A first payment that was refused does not stop the second.
  const firstRefused = world([both], { receipts: [402, "0xbb"] });
  assert.equal(await firstRefused.run({}), 1);
  assert.deepEqual(firstRefused.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ...PAYMENTS, "catalog read 2 offset 0", `write ${FAILED}`]);
  assert.deepEqual(firstRefused.report(FAILED), { ...bothListed, paid: [{ ...paid[0], status: 402, transaction: null }, { ...paid[1], transaction: "0xbb" }] });

  // A server that asks for no payment was paid nothing: no payment was sent, and the run is not one whose payments settled.
  const free = world([both], { asks: [null] });
  assert.equal(await free.run({}), 1);
  assert.deepEqual(free.events, ["mkdir eval/evidence", "catalog read 1 offset 0", "payer built", ASKED_CHECK, ASKED_BATCH, "catalog read 2 offset 0", `write ${FAILED}`]);
  assert.deepEqual(free.report(FAILED), { ...bothListed, payments_sent: 0, paid: paid.map((p) => ({ ...p, transaction: null, payment_carried_bazaar: false })) });

  // An option of our entry that is null is reported as an option that says nothing.
  const holed = world([pages([{ ...entry(CHECK), accepts: [null, { network: "eip155:8453", amount: "3500", payTo: PAY_TO }] }, entry(BATCH)])]);
  assert.equal(await holed.run({}), 0);
  assert.deepEqual(holed.report(REPORT), { ...bothListed, catalog_total: 2, listed: [{ ...reported(CHECK), accepts: [{}, { network: "eip155:8453", amount: "3500" }] }, reported(BATCH)] });

  // The report's file cannot be written: the report of what was paid is printed, and the run ends with the file's error.
  const readOnly = world([both], { write: new Error("EACCES: permission denied, open 'eval/evidence/bazaar-report.json'") });
  await assert.rejects(readOnly.run({}), { message: "EACCES: permission denied, open 'eval/evidence/bazaar-report.json'" });
  assert.deepEqual(readOnly.events.slice(-2), ["catalog read 2 offset 0", `write ${REPORT}`]);
  assert.equal(readOnly.logs.length, 6);
  assert.equal(readOnly.logs[5], JSON.stringify(bothListed, null, 2));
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
    { resource: BATCH, accepts: [null] },
    { resource: BATCH, accepts: [{ payTo: 7 }] } as unknown as CatalogEntry,
    { accepts: [{ payTo: PAY_TO }] } as unknown as CatalogEntry,
  ];
  // Ours with an option that is null before the one that pays us, which has our address in lower case.
  const holed: CatalogEntry = { resource: BATCH, accepts: [null, { payTo: PAY_TO.toLowerCase() }] };
  const all = [...filler(2000), entry(CHECK), holed, ...decoys, ...filler(492)];
  assert.deepEqual(await reader(pages(all)), { ours: [entry(CHECK), holed], total: 2502 });
  // The catalog ends at an empty page.
  assert.deepEqual(requests, ["?limit=1000&offset=0", "?limit=1000&offset=1000", "?limit=1000&offset=2000", "?limit=1000&offset=2502"]);
  assert.deepEqual(await reader(pages(filler(2000))), { ours: [], total: 2000 });
  assert.deepEqual(requests, ["?limit=1000&offset=0", "?limit=1000&offset=1000", "?limit=1000&offset=2000"]);
  assert.deepEqual(await reader(pages([])), { ours: [], total: 0 });
  assert.deepEqual(requests, ["?limit=1000&offset=0"]);
  // An answer with no total is read to its empty page as well.
  assert.deepEqual(await reader((offset) => page({ items: all.slice(offset, offset + 1000) })), { ours: [entry(CHECK), holed], total: 0 });
  // The next page starts after the entries that this one gave. An API that gives 100 entries a page where
  // 1000 were asked for: our routes, at 2000 and 2001, were never read.
  assert.deepEqual(await reader((offset) => page({ items: all.slice(offset, offset + 100), pagination: { total: all.length } })), { ours: [entry(CHECK), holed], total: 2502 });
  assert.deepEqual([requests.length, requests[1], requests.at(-1)], [27, "?limit=1000&offset=100", "?limit=1000&offset=2502"]);
  // One that gives more than it was asked for: no entry is read twice.
  assert.deepEqual(await reader((offset) => page({ items: all.slice(offset, offset + 2100), pagination: { total: all.length } })), { ours: [entry(CHECK), holed], total: 2502 });
  assert.deepEqual(requests, ["?limit=1000&offset=0", "?limit=1000&offset=2100", "?limit=1000&offset=2502"]);
  // The total counts entries that no page returns: 9 of 53,580 on 2026-12-20, and a short page that did
  // not reach the total was an error. Up to 1% of the total may be missing.
  assert.equal(MAX_UNREAD_PER_CENT, 1);
  const short = (entries: number, total: number) => reader((offset) => page({ items: all.slice(offset, Math.min(offset + 1000, entries)), pagination: { total } }));
  assert.deepEqual(await short(2502, 2511), { ours: [entry(CHECK), holed], total: 2511 });
  assert.deepEqual(await short(990, 1000), { ours: [], total: 1000 });
  // More than the total is not an error either: the catalog grew while it was read.
  assert.deepEqual(await short(2502, 2400), { ours: [entry(CHECK), holed], total: 2400 });

  await assert.rejects(reader(unavailable), { message: "discovery HTTP 503" });
  for (const body of [{}, null, { items: "none" }, { items: null, pagination: { total: 0 } }]) {
    await assert.rejects(reader(() => page(body)), { message: "discovery: the page at offset 0 has no items" }, JSON.stringify(body));
  }
  await assert.rejects(reader((offset, limit) => (offset === 0 ? pages(all)(offset, limit) : page({ pagination: { total: all.length } }))), { message: "discovery: the page at offset 1000 has no items" });
  // A scan that was cut short: an empty page where the catalog has more than 1% left.
  await assert.rejects(short(989, 1000), { message: "discovery: the scan ended after 989 entries, and the catalog has 1000" });
  await assert.rejects(short(1000, 2502), { message: "discovery: the scan ended after 1000 entries, and the catalog has 2502" });
  assert.deepEqual(requests, ["?limit=1000&offset=0", "?limit=1000&offset=1000"]);
  // The total is the one that the last answer carries.
  await assert.rejects(reader((offset) => page({ items: all.slice(offset, Math.min(offset + 1000, 2400)), pagination: { total: offset === 0 ? 2400 : 2502 } })), { message: "discovery: the scan ended after 2400 entries, and the catalog has 2502" });
  // An API that ignores the offset never gives an empty page.
  const full = JSON.stringify({ items: Array.from({ length: 1000 }, () => ({ resource: "https://other.example/r" })), pagination: { total: 1000 } });
  await assert.rejects(reader(() => new Response(full)), { message: "discovery: the catalog does not end in 1000 pages" });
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
  // The run is given its environment by this file. What follows looks for the names by which a module
  // reaches its process or loads another one, in the run's code: a check of names and not a proof
  // (2026-12-20 review). No comment of that file is followed by code on its line, so a comment line
  // that is left out here holds no code.
  const run = readFileSync(new URL("../eval/bazaar-run.ts", import.meta.url), "utf8");
  assert.ok(!/\*\/[^\n]*\S/u.test(run));
  assert.ok(!/\bprocess\b|\bglobalThis\b|\bimport\b|\brequire\b|\bFunction\b|\bconstructor\b|\beval\s*\(/u.test(run.replace(/^\s*(\/\/|\/?\*).*$/gmu, "")));
});
