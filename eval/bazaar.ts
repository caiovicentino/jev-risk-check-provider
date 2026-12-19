// Is x402check listed in Coinbase CDP's x402 Bazaar? Pays one per-call check and a one-item
// batch on Base (routed to CDP), proves each payment carried the `bazaar` discovery
// extension, then scans the public discovery catalog until both resources appear. The API
// ignores a payTo filter, so the whole catalog is read (19,196 resources on 2026-09-30, 53,335 on 2026-12-19).
//
//   X402CHECK_BASE=https://x402check.xyz PAY_NETWORK=eip155:8453 npx tsx eval/bazaar.ts
//   PAY=none npx tsx eval/bazaar.ts     # only report the listing (.cache/bazaar-listing.json)
//
// Budget: $0.007 (two $0.0035 items). Report: eval/evidence/bazaar-report.json. A listing-only run
// never overwrites it: the committed report holds the paid transactions EVIDENCE.md cites, and that run
// writes bazaar-listing.json, in `EVAL_OUT_DIR` when it is set. It does not wait either: it reads the
// catalog once, and a second time at once before it says NOT LISTED. `POLL_MINUTES=10` (decimal digits,
// 1440 at most) makes it read again for that long, 30 s after each of those reads ends, as a paying run
// does. A paying run's answer holds only reads made after the payment, and it writes its report also
// when something fails after a payment was sent.
//
// The run is `bazaar()` in eval/bazaar-run.ts, where the tests run it with a catalog, a payer, a clock
// and a disk of their own. This file only gives it the real ones: test/bazaar-run.test.ts compares it whole.
import { mkdirSync, writeFileSync } from "node:fs";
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
