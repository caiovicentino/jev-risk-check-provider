// eval/bazaar.ts pays only when it was asked to, waits only for a time that ends, and says NOT LISTED
// only of a route that two reads in a row missed (eval/bazaar-run.ts; 2026-12-17 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bazaarRun, joinReads } from "../eval/bazaar-run.js";

test("bazaar run: only a run without PAY pays, and only PAY=none reads the listing", () => {
  assert.deepEqual(bazaarRun({}), { isPaying: true, pollMs: 600_000 });
  assert.deepEqual(bazaarRun({ PAY: "none" }), { isPaying: false, pollMs: 0 });
  for (const PAY of ["", " ", "None", "NONE", "none ", " none", "nope", "no", "0", "false", "undefined"]) {
    // A wait that is understood does not make that PAY understood.
    for (const POLL_MINUTES of [undefined, "10"]) {
      assert.throws(() => bazaarRun({ PAY, POLL_MINUTES }), { message: `PAY=${PAY} is not understood: PAY=none only reads the listing, and a run without PAY pays $0.007` }, `PAY=${JSON.stringify(PAY)} POLL_MINUTES=${POLL_MINUTES}`);
    }
  }
});

test("bazaar run: the wait is a number of minutes that ends", () => {
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "0" }), { isPaying: true, pollMs: 0 });
  assert.deepEqual(bazaarRun({ POLL_MINUTES: "2.5" }), { isPaying: true, pollMs: 150_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: "10" }), { isPaying: false, pollMs: 600_000 });
  assert.deepEqual(bazaarRun({ PAY: "none", POLL_MINUTES: " 1 " }), { isPaying: false, pollMs: 60_000 });
  // An empty value is 0 to Number(): a paying run would have paid and read once, where it was meant to wait 10 minutes.
  // 1e308 minutes is a finite number whose milliseconds are not: that deadline is passed by no clock.
  for (const POLL_MINUTES of ["", " ", "\t", "abc", "10m", "1,5", "NaN", "Infinity", "-Infinity", "-1", "-0.001", "1e308"]) {
    for (const PAY of [undefined, "none"]) {
      assert.throws(() => bazaarRun({ PAY, POLL_MINUTES }), { message: `POLL_MINUTES=${POLL_MINUTES} is not a number of minutes` }, `POLL_MINUTES=${JSON.stringify(POLL_MINUTES)} PAY=${PAY}`);
    }
  }
});

test("bazaar run: a route that the read before had is not lost to a read that skipped it", () => {
  const check = { resource: "https://x402check.xyz/v1/risk-check", lastUpdated: "old" };
  const batch = { resource: "https://x402check.xyz/v1/risk-check/batch", lastUpdated: "old" };
  const newer = { ...check, lastUpdated: "new" };
  assert.deepEqual(joinReads([check], [batch]), [batch, check]);
  assert.deepEqual(joinReads([check, batch], []), [check, batch]);
  assert.deepEqual(joinReads([], [check]), [check]);
  assert.deepEqual(joinReads([], []), []);
  // The latest read's entry is the one kept, and once.
  assert.deepEqual(joinReads([check, batch], [newer]), [newer, batch]);
});

test("bazaar run: eval/bazaar.ts asks what it was told before it reads or pays, and joins each read with the one before", () => {
  const source = readFileSync(new URL("../eval/bazaar.ts", import.meta.url), "utf8");
  const code = source
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("//"))
    .join("\n");
  // The first statement of main(), and main() is the only thing the module runs.
  assert.match(code, /async function main\(\): Promise<void> \{\n  const run = bazaarRun\(process\.env\);\n  const first = await listed\(\);\n/u);
  assert.equal(code.match(/\bbazaarRun\(/gu)?.length, 1);
  assert.equal(code.match(/\bmain\(/gu)?.length, 2, "declared once, called once");
  assert.ok(code.indexOf("bazaarRun(process.env)") < code.indexOf("await listed()"), "nothing is read before it");
  // PAY and POLL_MINUTES are read nowhere else, so nothing pays or waits on a value that bazaarRun did not take.
  assert.ok(!/process\.env\.(PAY|POLL_MINUTES)\b/u.test(code));
  assert.match(code, /\n  if \(run\.isPaying\) \{\n    const pay = await buildPayFetch\(observe\);\n/u);
  assert.equal(code.match(/\bbuildPayFetch\(/gu)?.length, 1, "one place pays");
  assert.equal(code.match(/\bpay\(/gu)?.length, 1, "and only inside it");
  // A listing-only run does not write over the committed report of the paid transactions.
  assert.match(code, /const out = !run\.isPaying && !process\.env\.EVAL_OUT_DIR \? "\.cache\/bazaar-listing\.json" : /u);
  // Each read is joined with the read before it, and the wait is the one bazaarRun gave.
  assert.match(
    code,
    /const deadline = Date\.now\(\) \+ run\.pollMs;\n    for \(;;\) \{\n      const read = await listed\(\);\n      after = joinReads\(latest, read\.ours\);\n      latest = read\.ours;\n      total = read\.total;\n      if \(isAllListed\(\) \|\| Date\.now\(\) >= deadline\) break;\n/u,
  );
});
