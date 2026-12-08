// The feeds workflow embeds the snapshot OFAC published and then runs the whole suite
// (.github/workflows/feeds.yml). On the day OFAC publishes, that snapshot is dated today: the
// feeds tests build their releases from its date, and must pass with the clock on that day. On
// 2026-12-07 one did not (a release dated two days after the snapshot, refused as more than a day
// ahead), and nothing was published until the next day.
//
// Not covered: a snapshot dated after the clock's day. OFAC dates its list in US time, which is
// never ahead of UTC, so that takes a list OFAC dated in advance; the Worker and the feeds guard
// accept one dated tomorrow, and six of these tests would not (2026-12-08 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readdirSync } from "node:fs";
import { OFAC_SDN_META } from "../src/data/ofac-sdn.js";

type Outcome = { code: number; passed: number; failed: string[]; stderr: string };

/** The files' own test run, in a child whose Date.now() starts at `at` (test/fixtures/clock-at.mjs). */
function runAt(at: string, files: string[]): Promise<Outcome> {
  // With the parent's NODE_TEST_CONTEXT the child runs no file at all and exits 0.
  const { NODE_TEST_CONTEXT: _context, ...env } = process.env;
  // One file at a time: the files also run in the parent's run, and some of them assert on elapsed time.
  const args = ["--import", "tsx", "--import", "./test/fixtures/clock-at.mjs", "--test", "--test-reporter=tap", "--test-concurrency=1", ...files];
  return new Promise((resolve) => {
    execFile(process.execPath, args, { env: { ...env, CLOCK_AT: at }, encoding: "utf8", timeout: 120_000 }, (err, stdout, stderr) => {
      const lines = stdout.split("\n");
      resolve({
        code: err ? (typeof err.code === "number" ? err.code : 1) : 0,
        passed: Number(lines.find((line) => line.startsWith("# pass "))?.slice(7) ?? Number.NaN),
        failed: lines.filter((line) => line.startsWith("not ok")),
        stderr: stderr.slice(-400),
      });
    });
  });
}

test("the feeds tests pass on the day the embedded OFAC snapshot was published (2026-12-07)", async () => {
  const files = readdirSync("test")
    .filter((name) => /^fresh-feeds.*\.test\.ts$/u.test(name))
    .map((name) => `test/${name}`);
  assert.ok(files.length >= 5, `${files.length} feeds test file(s)`);
  // The first minute of that day is the strictest: a date is refused from a day ahead of the clock.
  const outcome = await runAt(`${OFAC_SDN_META.publish_date}T00:00:30Z`, files);
  assert.deepEqual({ code: outcome.code, failed: outcome.failed }, { code: 0, failed: [] }, outcome.stderr);
  // A child that ran nothing passes nothing: at least one test per file.
  assert.ok(outcome.passed >= files.length, `${outcome.passed} test(s) passed in ${files.length} files`);
});
