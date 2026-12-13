// The embedded OFAC snapshot is synced from the published feeds release (scripts/sync-embedded-feeds.ts),
// verified as the Worker verifies it at runtime, and scripts/deploy.sh refuses a stale one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { checkLine, embeddedStatus, publishedOfac, publishedOfacDate, renderOfacRelease, syncPlan, verifyPublishedOfac } from "../scripts/sync-embedded-feeds.js";
import { OFAC_RELEASE } from "../src/data/ofac-release.js";
import { EMBEDDED_OFAC_RELEASE, embeddedReleasedAt } from "../src/sanctions.js";
import { renderOfacModule } from "../scripts/update-ofac.js";
import { OFAC_SDN_ADDRESSES, OFAC_SDN_META } from "../src/data/ofac-sdn.js";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PUBLIC = (publicKey.export({ format: "jwk" }) as { x: string }).x;
const enc = (s: string) => new TextEncoder().encode(s);

/** A published release as scripts/publish-feeds.ts writes it, signed with the test key. */
function release(rows: Array<[string, string, number, string]>, patch: { manifestOfac?: Record<string, unknown>; meta?: Record<string, unknown>; generatedAt?: unknown } = {}) {
  const meta = { source: "OFAC SDN", publish_date: "2026-10-02", record_count: 19488, addresses: rows.length, by_ticker: { ETH: rows.length }, sha256: "a".repeat(64), ...patch.meta };
  const ofacJson = JSON.stringify({ meta, rows });
  const manifest = enc(JSON.stringify({ format: 1, generated_at: "generatedAt" in patch ? patch.generatedAt : "2026-10-03T11:00:00.000Z", ofac: { publish_date: "2026-10-02", addresses: rows.length, json_sha256: createHash("sha256").update(ofacJson).digest("hex"), xml_sha256: "a".repeat(64), ...patch.manifestOfac } }));
  return { manifest, sig: sign(null, manifest, privateKey).toString("base64url"), ofac: enc(ofacJson) };
}
const ROWS: Array<[string, string, number, string]> = [["0x1111111111111111111111111111111111111111", "ETH", 1, "A"], ["0x2222222222222222222222222222222222222222", "ETH", 2, "B"]];

test("embedded vs published: an earlier date is stale, and so is the same date when another list was signed later", () => {
  const now = Date.parse("2026-10-04T00:00:00Z");
  const digest = (c: string) => `sha256:${c.repeat(64)}`;
  assert.equal(embeddedStatus({ publish_date: "2026-09-29" }, { publish_date: "2026-10-02" }, now), "stale");
  assert.equal(embeddedStatus({ publish_date: "2026-10-03" }, { publish_date: "2026-10-02" }, now), "ahead");
  const embedded = { publish_date: "2026-10-02", digest: digest("a"), released_at: "2026-10-02T18:00:00.000Z" };
  // The same list, in the manifest it was synced from and in every later one.
  assert.equal(embeddedStatus(embedded, embedded, now), "current");
  assert.equal(embeddedStatus(embedded, { ...embedded, released_at: "2026-10-03T05:17:00.000Z" }, now), "current");
  // OFAC published again that day (the Worker's rule: deploy/fresh-feeds.ts, test/fresh-feeds-same-date.test.ts).
  assert.equal(embeddedStatus(embedded, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T21:00:00.000Z" }, now), "stale");
  assert.equal(embeddedStatus(embedded, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T09:00:00.000Z" }, now), "current", "an earlier release of that date is not newer");
  // A snapshot rebuilt from SDN.XML alone records no release: another list of its date is taken as the newer one.
  assert.equal(embeddedStatus({ publish_date: "2026-10-02", digest: digest("a") }, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T09:00:00.000Z" }, now), "stale");
  assert.equal(embeddedStatus({ publish_date: "2026-10-02", digest: digest("a") }, { publish_date: "2026-10-02", digest: digest("a"), released_at: "2026-10-02T09:00:00.000Z" }, now), "current");
});

test("the published release is read from the signed manifest: its date, its SDN.XML digest and when it was signed", async () => {
  const r = release(ROWS);
  assert.deepEqual(await publishedOfac(r.manifest, r.sig, PUBLIC), { publish_date: "2026-10-02", digest: `sha256:${"a".repeat(64)}`, xml_sha256: "a".repeat(64), released_at: "2026-10-03T11:00:00.000Z" });
  const bare = release(ROWS, { manifestOfac: { xml_sha256: "not a digest" }, generatedAt: 7 });
  assert.deepEqual(await publishedOfac(bare.manifest, bare.sig, PUBLIC), { publish_date: "2026-10-02" }, "nothing is made up");
  await assert.rejects(publishedOfac(r.manifest, r.sig.slice(0, 20) + (r.sig[20] === "A" ? "B" : "A") + r.sig.slice(21), PUBLIC), /signature invalid/);
});

test("the release file is the one the sync writes, and the snapshot takes its signing time only while it describes it", () => {
  assert.equal(renderOfacRelease(OFAC_RELEASE), readFileSync(new URL("../src/data/ofac-release.ts", import.meta.url), "utf8"));
  assert.equal(EMBEDDED_OFAC_RELEASE.released_at, embeddedReleasedAt(OFAC_SDN_META, OFAC_RELEASE));
  assert.deepEqual([EMBEDDED_OFAC_RELEASE.publish_date, EMBEDDED_OFAC_RELEASE.digest], [OFAC_SDN_META.publish_date, `sha256:${OFAC_SDN_META.sha256}`]);
  // The sync writes both files together, and records the release of a snapshot that is the published list.
  const script = readFileSync(new URL("../scripts/sync-embedded-feeds.ts", import.meta.url), "utf8");
  assert.match(script, /writeFileSync\(OFAC_MODULE, renderOfacModule\(meta, rows\)\);\n\s*if \(record\) writeFileSync\(OFAC_RELEASE_MODULE, record\);/u);
  assert.match(script, /const plan = syncPlan\(EMBEDDED_OFAC_RELEASE, release\);\n\s*if \(check\) \{\n\s*if \(!plan\.passes\) \{\n[^\n]*\n\s*process\.exit\(1\);/u);
  assert.match(script, /if \(plan\.action === "nothing"\) \{\n[^\n]*\n\s*return;/u);
  assert.match(script, /if \(plan\.action === "record"\) \{\n\s*if \(record\) writeFileSync\(OFAC_RELEASE_MODULE, record\);\n[^\n]*\n\s*return;/u);
  assert.match(script, /const record = release\.xml_sha256 && release\.released_at \? renderOfacRelease\(\{ publish_date: published, xml_sha256: release\.xml_sha256, generated_at: release\.released_at \}\) : null;/u);
  // The snapshot in this tree is deployable or says why not: its plan is one the script can carry out.
  assert.ok(["nothing", "record", "rewrite"].includes(syncPlan(EMBEDDED_OFAC_RELEASE, EMBEDDED_OFAC_RELEASE).action));
});

test("what the sync does and whether the deploy check passes: by the Worker's rule, and never with a snapshot it could not order", () => {
  const now = Date.parse("2026-10-04T00:00:00Z");
  const digest = (c: string) => `sha256:${c.repeat(64)}`;
  const synced = { publish_date: "2026-10-02", digest: digest("a"), released_at: "2026-10-02T18:00:00.000Z" };
  const plan = (embedded: Parameters<typeof syncPlan>[0], published: Parameters<typeof syncPlan>[1]) => {
    const { action, passes } = syncPlan(embedded, published, now);
    return `${action} ${passes ? "passes" : "fails"}`;
  };
  assert.equal(plan(synced, synced), "nothing passes");
  assert.equal(plan(synced, { ...synced, released_at: "2026-10-03T05:17:00.000Z" }), "nothing passes", "the same list in the next day's manifest");
  assert.equal(plan({ publish_date: "2026-09-29", digest: digest("z"), released_at: "2026-09-29T18:00:00.000Z" }, synced), "rewrite fails");
  assert.equal(plan(synced, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T21:00:00.000Z" }), "rewrite fails", "OFAC published again that day");
  assert.equal(plan(synced, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T09:00:00.000Z" }), "nothing passes", "an earlier release of that date is published");
  assert.equal(plan({ publish_date: "2026-10-03", digest: digest("c") }, synced), "nothing passes", "a snapshot rebuilt ahead of the published date");
  // A snapshot rebuilt from SDN.XML records no release. When it is the published list, the release is recorded before it deploys:
  // the Worker would take an earlier release of that date from KV over it (2026-12-10 review).
  assert.equal(plan({ publish_date: "2026-10-02", digest: digest("a") }, synced), "record fails");
  assert.equal(plan({ publish_date: "2026-10-02", digest: digest("a") }, { publish_date: "2026-10-02", digest: digest("a") }), "nothing passes", "nothing to record it from");
  // When it is another list of that date, the published one is taken, and the reason says the order is not known.
  assert.equal(plan({ publish_date: "2026-10-02", digest: digest("c") }, synced), "rewrite fails");
  assert.match(syncPlan({ publish_date: "2026-10-02", digest: digest("c") }, synced, now).why, /records no release to order the two by/u);
  // It may be OFAC's second publication of that day, rebuilt by hand: the sync would write the first over it, and a new
  // isolate takes the published one from KV. The check says to publish it first, and only then (2026-12-11 review).
  // It does not say that the sync writes over it: a plain one refuses to, and the line would contradict itself (2026-12-13 review).
  const publishFirst = "when it was rebuilt from an SDN.XML newer than the published one, publish that list first (gh workflow run feeds.yml): until then a new isolate takes the published one from KV over it";
  assert.equal(syncPlan({ publish_date: "2026-10-02", digest: digest("c") }, synced, now).first, publishFirst);
  for (const ordered of [syncPlan(synced, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T21:00:00.000Z" }, now), syncPlan({ publish_date: "2026-09-29" }, synced, now), syncPlan({ publish_date: "2026-10-02", digest: digest("a") }, synced, now)]) assert.equal(ordered.first, undefined);
  const script = readFileSync(new URL("../scripts/sync-embedded-feeds.ts", import.meta.url), "utf8");
  assert.ok(script.includes("      console.error(`sync-embedded-feeds: ${checkLine(embedded, plan)}`);\n      process.exit(1);"));
  assert.equal(checkLine("2026-09-29", syncPlan({ publish_date: "2026-09-29" }, synced, now)), "the embedded OFAC snapshot (2026-09-29) is older than the published release (2026-10-02): run npx tsx scripts/sync-embedded-feeds.ts and commit");
  // The plain sync is the step after publishing, and it writes nothing before; `--overwrite` is named only for the other case (2026-12-12 review).
  assert.equal(
    checkLine("2026-10-02", syncPlan({ publish_date: "2026-10-02", digest: digest("c") }, synced, now)),
    `the embedded OFAC snapshot (2026-10-02) is not the published release: it is another list of the same date, and records no release to order the two by: ${publishFirst}; then run npx tsx scripts/sync-embedded-feeds.ts and commit (it writes nothing before that list is published). Only when the published list is the newer one, run it with --overwrite`,
  );
  // The sync itself writes nothing over such a snapshot unless it is told to: the runbooks run it before any check (2026-12-12 review).
  const refusal = script.indexOf('  if (plan.first && !process.argv.includes("--overwrite")) {\n    console.error(`sync-embedded-feeds: nothing was written. The embedded OFAC snapshot (${embedded}) is ${plan.why}: ${plan.first}. When the published list is the newer one, run this with --overwrite`);\n    process.exit(1);\n  }\n');
  const main = script.indexOf("async function main()");
  assert.ok(refusal > main && refusal < script.indexOf("writeFileSync(", main), "before anything is written");
  assert.match(syncPlan(synced, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T21:00:00.000Z" }, now).why, /another list of the same date was signed later/u);
  assert.match(syncPlan({ publish_date: "2026-09-29" }, synced, now).why, /older than the published release \(2026-10-02\)/u);
  assert.match(syncPlan(synced, { publish_date: "2026-10-02", digest: digest("b"), released_at: "2026-10-02T09:00:00.000Z" }, now).why, /ahead of the published release \(an earlier release of the same date\)/u);
  // A published release that does not name its SDN.XML is never ahead on the same date, so the check can pass.
  assert.equal(plan(synced, { publish_date: "2026-10-02", released_at: "2026-10-02T21:00:00.000Z" }), "nothing passes");
});

test("a published release is used only when the signature, checksum, count, date and digest all agree", async () => {
  const r = release(ROWS);
  assert.equal(await publishedOfacDate(r.manifest, r.sig, PUBLIC), "2026-10-02");
  const ok = await verifyPublishedOfac(r.manifest, r.sig, r.ofac, PUBLIC);
  assert.deepEqual(ok.rows, ROWS);
  assert.equal(ok.meta.publish_date, "2026-10-02");
  // A character in the middle: the last ones carry padding bits, so a random signature already ending
  // in "AA" bits (about 1 run in 1,024) made a "tampered" copy identical (a flaky CI run, 2026-10-16).
  const tampered = r.sig.slice(0, 20) + (r.sig[20] === "A" ? "B" : "A") + r.sig.slice(21);
  await assert.rejects(verifyPublishedOfac(r.manifest, tampered, r.ofac, PUBLIC), /signature invalid/);
  await assert.rejects(verifyPublishedOfac(r.manifest, r.sig, enc(new TextDecoder().decode(r.ofac).replace("0x1111", "0x9111")), PUBLIC), /checksum mismatch/);
  const miscounted = release(ROWS, { manifestOfac: { addresses: 3 } });
  await assert.rejects(verifyPublishedOfac(miscounted.manifest, miscounted.sig, miscounted.ofac, PUBLIC), /count that disagrees/);
  const digest = release(ROWS, { meta: { sha256: "b".repeat(64) } });
  await assert.rejects(verifyPublishedOfac(digest.manifest, digest.sig, digest.ofac, PUBLIC), /SDN\.XML digest disagrees/);
  const dated = release(ROWS, { meta: { publish_date: "2026-10-01" } });
  await assert.rejects(verifyPublishedOfac(dated.manifest, dated.sig, dated.ofac, PUBLIC), /meta disagrees/);
});

test("the module the sync writes is the one update-ofac.ts writes", () => {
  const rendered = renderOfacModule(OFAC_SDN_META as never, OFAC_SDN_ADDRESSES as never);
  assert.equal(rendered, readFileSync(new URL("../src/data/ofac-sdn.ts", import.meta.url), "utf8"));
});

test("deploy.sh checks the embedded snapshot after installing and before deploying", () => {
  const script = readFileSync(new URL("../scripts/deploy.sh", import.meta.url), "utf8");
  const install = script.indexOf("npm ci --ignore-scripts");
  const check = script.indexOf("scripts/sync-embedded-feeds.ts --check");
  const deploy = script.indexOf('"${wrangler[@]}" deploy');
  assert.ok(install > 0 && check > install && deploy > check, "install, then the check, then wrangler deploy");
  // An ignored wrangler.json(c) or .wrangler/deploy/config.json redirect never chooses what is deployed.
  assert.match(script, /"\$\{wrangler\[@\]\}" deploy --config wrangler\.toml /);
  // The check's own line says what to do, which is not always to sync (2026-12-12 review).
  assert.ok(script.includes('  npx --no -- tsx scripts/sync-embedded-feeds.ts --check \\\n    || die "the embedded OFAC snapshot did not pass its check: do what the line above says (usually: run npx tsx scripts/sync-embedded-feeds.ts), then commit, push and wait for CI '));
});
