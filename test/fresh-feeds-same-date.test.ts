// Two OFAC releases with one date (deploy/fresh-feeds.ts, `ofacAhead`): the one signed later is the
// newer. Until 0.6.33 only a later date moved the list, so addresses OFAC added in a second
// publication on one day waited, on every Worker, for its next date (2026-12-08 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadOfacFromKv, maybeRefreshFeeds, OFAC_KV_KEY, ofacAhead, refreshFeeds, type OfacRelease } from "../deploy/fresh-feeds.js";
import { EMBEDDED_OFAC_RELEASE, embeddedReleasedAt, sanctionsListMeta, screenSubject } from "../src/sanctions.js";
import { parseSubject } from "../src/address.js";
import { EMBEDDED, memoryKv, OFAC_NEXT, release, TEST_PUBLIC_KEY } from "./fixtures/feeds-release.js";

const BASE = "https://feeds.example/";
const DAY = EMBEDDED_OFAC_RELEASE.publish_date;
/** The embedded snapshot's own signing time when it has one; the releases below are signed after it. */
const START = Date.parse(EMBEDDED_OFAC_RELEASE.released_at ?? `${DAY}T00:00:00Z`);
const at = (hours: number): string => new Date(START + hours * 3_600_000).toISOString();
const FIRST = "0x9999999999999999999999999999999999999991";
const SECOND = "0x9999999999999999999999999999999999999992";
const THIRD = "0x9999999999999999999999999999999999999993";
const listed = (address: string): boolean => screenSubject(parseSubject(address)!).status === "listed";
const ofacPuts = (kv: { puts: string[] }): number => kv.puts.filter((key) => key === OFAC_KV_KEY).length;

test("which release is ahead: a later date; on one date another list signed later, never the same list or an earlier one", () => {
  const now = Date.parse("2026-12-10T12:00:00Z");
  const have = { publish_date: "2026-12-09", digest: `sha256:${"a".repeat(64)}`, released_at: "2026-12-09T18:58:18.335Z" };
  const other = `sha256:${"b".repeat(64)}`;
  assert.equal(ofacAhead({ publish_date: "2026-12-10" }, have, now), true, "a later date, as before");
  assert.equal(ofacAhead({ publish_date: "2026-12-08", digest: other, released_at: "2026-12-10T01:00:00Z" }, have, now), false, "an earlier date, whenever it was signed");
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: "2026-12-09T21:00:00.000Z" }, have, now), true, "the same date, another list, signed later");
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: "2026-12-09T05:17:00.000Z" }, have, now), false, "an earlier release of that date");
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: have.released_at }, have, now), false, "signed at the same time");
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: have.digest, released_at: "2026-12-10T05:17:00.000Z" }, have, now), false, "the same list in the next day's manifest");
  // A signing time that cannot be read, or one more than a day ahead of the clock, orders nothing.
  for (const released_at of [undefined, "", "soon", "2026-12-09", "2026-12-09T21:00:00", "2026-12-09T21:00:00+00:00", "2026-12-12T00:00:00Z", "2026-13-09T21:00:00Z"]) assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at }, have, now), false, String(released_at));
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: "2026-12-11T11:59:00Z" }, have, now), true, "within a day of the clock");
  // Nor against a list whose own signing time is not known.
  for (const released_at of [undefined, "soon", "2026-12-12T00:00:01Z"]) assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at }, { publish_date: "2026-12-09", digest: have.digest }, now), false, String(released_at));
  // A list whose signing time is not known (a snapshot rebuilt from SDN.XML alone): the published one of that date is taken.
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: "2026-12-09T05:17:00Z" }, { publish_date: "2026-12-09", digest: have.digest }, now), true);
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: have.digest, released_at: "2026-12-09T05:17:00Z" }, { publish_date: "2026-12-09", digest: have.digest }, now), false);
  // A release that does not name its SDN.XML cannot be told from the list in use: on the same date it is never ahead
  // (it would otherwise be downloaded at every refresh, 2026-12-10 review). The publisher has named it since 2026-10-01.
  assert.equal(ofacAhead({ publish_date: "2026-12-09", released_at: "2026-12-09T21:00:00Z" }, { publish_date: "2026-12-09", released_at: "2026-12-09T18:00:00Z" }, now), false);
  assert.equal(ofacAhead({ publish_date: "2026-12-09", released_at: "2026-12-09T21:00:00Z" }, have, now), false);
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: "2026-12-09T21:00:00Z" }, { publish_date: "2026-12-09", released_at: "2026-12-09T18:00:00Z" }, now), true, "the list in use names none: the time decides");
  // The time of the list in use is read as it is: one that the clock has not reached is still later than an earlier release.
  assert.equal(ofacAhead({ publish_date: "2026-12-09", digest: other, released_at: "2026-12-09T21:00:00Z" }, { ...have, released_at: "2026-12-12T09:00:00Z" }, now), false);
});

test("the embedded snapshot knows when its release was signed only while the release file describes it", () => {
  const meta = { publish_date: "2026-12-09", sha256: "a".repeat(64) };
  const synced = { publish_date: "2026-12-09", xml_sha256: "a".repeat(64), generated_at: "2026-12-09T18:58:18.335Z" };
  assert.equal(embeddedReleasedAt(meta, synced), "2026-12-09T18:58:18.335Z");
  assert.equal(embeddedReleasedAt({ ...meta, publish_date: "2026-12-10" }, synced), undefined, "a snapshot rebuilt for a later date");
  assert.equal(embeddedReleasedAt({ ...meta, sha256: "b".repeat(64) }, synced), undefined, "another list of that date");
  assert.equal(embeddedReleasedAt(meta, { publish_date: "", xml_sha256: "", generated_at: "" }), undefined, "never synced");
  assert.equal(embeddedReleasedAt({ publish_date: "", sha256: "" }, { publish_date: "", xml_sha256: "", generated_at: "" }), undefined);
});

test("a second release on the date of the list in use is applied and kept in KV; the same list and an earlier release are not", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: START + 12 * 3_600_000 });
  const kv = memoryKv();
  // What KV holds, as an isolate knows it: read once, then what the refresh wrote.
  const isolate: { held: OfacRelease | null } = { held: null };
  const refresh = async (r: ReturnType<typeof release>) => {
    await refreshFeeds(BASE, EMBEDDED, r.fetchImpl, TEST_PUBLIC_KEY, { kv, kvRelease: async () => isolate.held });
    isolate.held = await loadOfacFromKv(kv, EMBEDDED, TEST_PUBLIC_KEY);
  };
  assert.equal(sanctionsListMeta().origin, "embedded");
  // The embedded list is compared as the release it was synced from: with that release's signing time, when one is recorded.
  assert.deepEqual([sanctionsListMeta().publish_date, sanctionsListMeta().digest, sanctionsListMeta().released_at], [EMBEDDED_OFAC_RELEASE.publish_date, EMBEDDED_OFAC_RELEASE.digest, EMBEDDED_OFAC_RELEASE.released_at]);

  // The embedded snapshot's own date, another SDN.XML, signed after it.
  const first = release(DAY, "2026-01-02", { generatedAt: at(1), xmlSha: "1".repeat(64), address: FIRST });
  await refresh(first);
  assert.deepEqual([listed(FIRST), sanctionsListMeta().publish_date, sanctionsListMeta().released_at, sanctionsListMeta().digest], [true, DAY, at(1), `sha256:${"1".repeat(64)}`]);
  assert.equal(ofacPuts(kv), 1);
  assert.deepEqual(isolate.held, { publish_date: DAY, digest: `sha256:${"1".repeat(64)}`, released_at: at(1) });

  // The same list in a later manifest (each day's run signs a new one): nothing is downloaded or written.
  const sameList = release(DAY, "2026-01-02", { generatedAt: at(2), xmlSha: "1".repeat(64), address: FIRST });
  await refresh(sameList);
  assert.ok(!sameList.fetched.includes("ofac-sdn.json"));
  assert.equal(ofacPuts(kv), 1);
  assert.equal(sanctionsListMeta().released_at, at(1));

  // OFAC publishes again that day: the release signed later is applied, and replaces the one in KV.
  const second = release(DAY, "2026-01-02", { generatedAt: at(3), xmlSha: "2".repeat(64), address: SECOND });
  await refresh(second);
  assert.deepEqual([listed(SECOND), listed(FIRST), sanctionsListMeta().released_at], [true, false, at(3)]);
  assert.equal(ofacPuts(kv), 2);
  assert.equal(isolate.held?.released_at, at(3));

  // The first release again (a stale copy, or a replay): signed, and refused without a download.
  const replayed = release(DAY, "2026-01-02", { generatedAt: at(1), xmlSha: "1".repeat(64), address: FIRST });
  await refresh(replayed);
  assert.ok(!replayed.fetched.includes("ofac-sdn.json"));
  assert.deepEqual([listed(SECOND), listed(FIRST), ofacPuts(kv)], [true, false, 2]);

  // A release whose signing time cannot be read, or lies more than a day ahead, orders nothing.
  for (const generatedAt of ["soon", at(12 + 25)]) {
    const unordered = release(DAY, "2026-01-02", { generatedAt, xmlSha: "3".repeat(64), address: THIRD });
    await refresh(unordered);
    assert.deepEqual([listed(THIRD), listed(SECOND), ofacPuts(kv)], [false, true, 2], generatedAt);
  }
});

test("KV on a new isolate: a later release of the same date is applied, an earlier one is not", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: START + 12 * 3_600_000 });
  // The list in use is the second release above (signed at +3 h).
  assert.equal(sanctionsListMeta().released_at, at(3));
  const bundle = (r: ReturnType<typeof release>) => JSON.stringify({ manifest: r.manifest, sig: r.sig, ofac: r.ofacJson });
  const kv = memoryKv();
  kv.data.set(OFAC_KV_KEY, bundle(release(DAY, "2026-01-02", { generatedAt: at(1), xmlSha: "1".repeat(64), address: FIRST })));
  assert.deepEqual(await loadOfacFromKv(kv, EMBEDDED, TEST_PUBLIC_KEY), { publish_date: DAY, digest: `sha256:${"1".repeat(64)}`, released_at: at(1) }, "what KV holds is returned");
  assert.deepEqual([listed(SECOND), listed(FIRST)], [true, false], "and not applied: the list in use was signed later");
  kv.data.set(OFAC_KV_KEY, bundle(release(DAY, "2026-01-02", { generatedAt: at(4), xmlSha: "3".repeat(64), address: THIRD })));
  await loadOfacFromKv(kv, EMBEDDED, TEST_PUBLIC_KEY);
  assert.deepEqual([listed(THIRD), listed(SECOND), sanctionsListMeta().released_at], [true, false, at(4)]);
});

test("a release that KV applies while the network refresh waits for it is not taken back, nor one the refresh applies while KV's copy is verified", async (t) => {
  // Two days after the list in use; the clock follows (a date more than a day ahead is refused).
  const next = OFAC_NEXT > DAY ? OFAC_NEXT : new Date(Date.parse(`${DAY}T00:00:00Z`) + 86_400_000).toISOString().slice(0, 10);
  const later = new Date(Date.parse(`${next}T00:00:00Z`) + 86_400_000).toISOString().slice(0, 10);
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse(`${later}T00:00:00Z`) });
  const newest = release(later, "2026-01-02", { address: SECOND });
  const kv = memoryKv();
  kv.data.set(OFAC_KV_KEY, JSON.stringify({ manifest: newest.manifest, sig: newest.sig, ofac: newest.ofacJson }));
  // The network serves the release before it (a stale copy); the KV read ends while the refresh waits for it.
  const stale = release(next, "2026-01-02", { address: FIRST });
  await refreshFeeds(BASE, EMBEDDED, stale.fetchImpl, TEST_PUBLIC_KEY, { kv, kvRelease: () => loadOfacFromKv(kv, EMBEDDED, TEST_PUBLIC_KEY) });
  assert.deepEqual([sanctionsListMeta().publish_date, listed(SECOND), listed(FIRST)], [later, true, false]);
  assert.equal(ofacPuts(kv), 0, "and KV keeps the newer release");
  assert.ok(!stale.fetched.includes("ofac-sdn.json"));

  // The same while the snapshot is being downloaded: what KV applied meanwhile was signed later, and stays.
  const signed = (hour: number) => `${next}T${String(hour).padStart(2, "0")}:00:00.000Z`;
  const slower = release(later, "2026-01-02", { generatedAt: signed(12), xmlSha: "4".repeat(64), address: FIRST });
  const quicker = release(later, "2026-01-02", { generatedAt: signed(13), xmlSha: "5".repeat(64), address: THIRD });
  const other = memoryKv();
  other.data.set(OFAC_KV_KEY, JSON.stringify({ manifest: quicker.manifest, sig: quicker.sig, ofac: quicker.ofacJson }));
  const during = (async (url: string, init?: RequestInit) => {
    if (new URL(url).pathname === "/ofac-sdn.json") await loadOfacFromKv(other, EMBEDDED, TEST_PUBLIC_KEY);
    return slower.fetchImpl(url, init);
  }) as unknown as typeof fetch;
  await refreshFeeds(BASE, EMBEDDED, during, TEST_PUBLIC_KEY, { kv: memoryKv(), kvRelease: async () => null });
  assert.ok(slower.fetched.includes("ofac-sdn.json"), "it was ahead when the download began");
  assert.deepEqual([sanctionsListMeta().released_at, listed(THIRD), listed(FIRST)], [signed(13), true, false]);

  // The other way round: the refresh applies a release while KV's copy, which was ahead when it was read, is being
  // verified (its checksum is the first thing awaited after that comparison). What the refresh applied was signed
  // later, and stays (2026-12-11 review: only a count of `ofacAhead(` in the source held this).
  const fromKv = release(later, "2026-01-02", { generatedAt: signed(14), xmlSha: "6".repeat(64), address: FIRST });
  const fromNetwork = release(later, "2026-01-02", { generatedAt: signed(15), xmlSha: "7".repeat(64), address: SECOND });
  const third = memoryKv();
  third.data.set(OFAC_KV_KEY, JSON.stringify({ manifest: fromKv.manifest, sig: fromKv.sig, ofac: fromKv.ofacJson }));
  const digest = crypto.subtle.digest.bind(crypto.subtle);
  let refreshed = false;
  t.mock.method(crypto.subtle, "digest", async (...args: Parameters<typeof digest>) => {
    if (!refreshed) {
      refreshed = true;
      await refreshFeeds(BASE, EMBEDDED, fromNetwork.fetchImpl, TEST_PUBLIC_KEY);
    }
    return digest(...args);
  });
  assert.equal((await loadOfacFromKv(third, EMBEDDED, TEST_PUBLIC_KEY))?.released_at, signed(14), "what KV holds is returned");
  assert.ok(refreshed && fromNetwork.fetched.includes("ofac-sdn.json"), "the refresh ran during the verification");
  assert.deepEqual([sanctionsListMeta().released_at, listed(SECOND), listed(FIRST)], [signed(15), true, false]);
});

test("an isolate that wrote a release to KV knows KV holds it: the next refresh writes nothing", async (t) => {
  const now = Date.now();
  t.mock.timers.enable({ apis: ["Date"], now });
  const kv = memoryKv();
  const env = { FEEDS_URL: BASE, RATE: kv } as never;
  const ctx = { waitUntil: () => undefined } as never;
  await maybeRefreshFeeds(env, ctx, EMBEDDED, { fetchImpl: release(DAY).fetchImpl, publicKey: TEST_PUBLIC_KEY });
  assert.equal(ofacPuts(kv), 1, "KV held nothing");
  // An hour later the same release is still the published one.
  t.mock.timers.setTime(now + 61 * 60_000);
  const again = release(DAY);
  await maybeRefreshFeeds(env, ctx, EMBEDDED, { fetchImpl: again.fetchImpl, publicKey: TEST_PUBLIC_KEY });
  assert.ok(again.fetched.includes("manifest.json"), "the refresh ran");
  assert.equal(ofacPuts(kv), 1);
  assert.ok(!again.fetched.includes("ofac-sdn.json"));
});

test("/status says which list the isolate serves, and no release is compared by its date alone", () => {
  const worker = readFileSync(new URL("../deploy/worker.ts", import.meta.url), "utf8");
  assert.match(worker, /ofac_sdn: \{ as_of: ofac\.publish_date, [^\n]*origin: ofac\.origin, \.\.\.\(ofac\.digest \? \{ digest: ofac\.digest \} : \{\}\), scope: "direct listing only" \}/u);
  // Every decision on an OFAC release goes through ofacAhead: the network step (before and after the download), the KV write and the KV load.
  const source = readFileSync(new URL("../deploy/fresh-feeds.ts", import.meta.url), "utf8");
  assert.equal(source.match(/ofacAhead\(/gu)?.length, 6);
  assert.deepEqual(source.match(/publish_date [<>]=? [^;]*;/gu), ["publish_date > have.publish_date;"], "dates are compared in ofacAhead alone");
  assert.match(source, /if \(ofacAhead\(verified\.meta, sanctionsListMeta\(\)\)\) setSanctionsList\(verified\.rows, verified\.meta\);\n\s*if \(kvBehind && opts\.kv\) \{/u);
});
