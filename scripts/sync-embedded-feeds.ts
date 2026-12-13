// Syncs the OFAC snapshot embedded in the Worker (src/data/ofac-sdn.ts) with the release the
// `feeds` branch publishes (scripts/publish-feeds.ts), verified exactly as the Worker verifies it
// at runtime: the Ed25519 signature over the manifest (pinned publisher key), the SHA-256 of
// ofac-sdn.json, its entry count and the SDN.XML digest. Until its first refresh lands, a new
// isolate screens against the embedded list, so a release syncs it first (AGENTS.md §3.3) and
// scripts/deploy.sh refuses to deploy an embedded snapshot older than the published release.
// "Older" is the Worker's own rule (`ofacAhead`, deploy/fresh-feeds.ts): an earlier date, or the
// same date with another list that was signed later. src/data/ofac-release.ts records which
// release the snapshot came from, so the Worker can order it against one of the same date.
//
//   npx tsx scripts/sync-embedded-feeds.ts           # rewrite src/data/ofac-sdn.ts when the published release is newer
//   npx tsx scripts/sync-embedded-feeds.ts --check   # exit 1 when the embedded snapshot is older; 2 when it cannot tell
//   npx tsx scripts/sync-embedded-feeds.ts --overwrite   # also over a snapshot rebuilt by hand that may be the newer list
//
// The files are read through the GitHub API (the raw CDN can serve a stale copy); GH_TOKEN or
// GITHUB_TOKEN is used when set.
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { FEEDS_PUBLIC_KEY, ofacAhead, saneDate, verifyManifest, type OfacRelease } from "../deploy/fresh-feeds.js";
import { artifactDigest, EMBEDDED_OFAC_RELEASE } from "../src/sanctions.js";
import { bearerToken } from "./bearer.js";
import { OFAC_MODULE, renderOfacModule, type OfacMeta, type OfacRow } from "./update-ofac.js";

const REPO = "caiovicentino/jev-risk-check-provider";

export const OFAC_RELEASE_MODULE = new URL("../src/data/ofac-release.ts", import.meta.url);

/** The embedded snapshot against the published release, by the Worker's rule for which release is ahead. */
export function embeddedStatus(embedded: OfacRelease, published: OfacRelease, now = Date.now()): "current" | "stale" | "ahead" {
  if (ofacAhead(published, embedded, now)) return "stale";
  return embedded.publish_date > published.publish_date ? "ahead" : "current";
}

export type SyncPlan = { action: "nothing" | "record" | "rewrite"; passes: boolean; why: string; first?: string };

/**
 * What to do before the sync with a snapshot that may be the newer list (pure text, for `--check` and for the sync, which
 * writes nothing over one without `--overwrite`). It does not say that the sync writes over it: a plain one does not
 * (2026-12-13 review).
 */
const PUBLISH_FIRST = "when it was rebuilt from an SDN.XML newer than the published one, publish that list first (gh workflow run feeds.yml): until then a new isolate takes the published one from KV over it";

/**
 * What the sync does about the published release, whether `--check` passes, and why (pure). A
 * snapshot that is the published list with no release recorded for it does not pass: the Worker
 * could not order it against an earlier release of its date in KV, and would take that one
 * (2026-12-10 review). One rebuilt from SDN.XML ahead of the published date records none, and passes.
 * One rebuilt on the published date as another list may be OFAC's second publication of that day,
 * which the sync would write the first over: `first` says to publish it before (2026-12-11 review),
 * and the sync itself writes nothing over it unless it is told to (2026-12-12 review).
 */
export function syncPlan(embedded: OfacRelease, published: OfacRelease, now = Date.now()): SyncPlan {
  const status = embeddedStatus(embedded, published, now);
  const sameDate = embedded.publish_date === published.publish_date;
  if (status === "stale") {
    const unordered = sameDate && !embedded.released_at;
    const why = !sameDate ? `older than the published release (${published.publish_date})` : unordered ? "not the published release: it is another list of the same date, and records no release to order the two by" : "not the published release: another list of the same date was signed later";
    return { action: "rewrite", passes: false, why, ...(unordered ? { first: PUBLISH_FIRST } : {}) };
  }
  if (status === "ahead") return { action: "nothing", passes: true, why: `newer than the published release (${published.publish_date})` };
  const sameList = !!published.digest && published.digest === embedded.digest;
  if (sameList && !embedded.released_at && published.released_at) return { action: "record", passes: false, why: "the published list, with no release recorded for it" };
  return { action: "nothing", passes: true, why: sameList ? "the published release" : published.digest ? "ahead of the published release (an earlier release of the same date)" : "of the published date (the published release does not name its SDN.XML)" };
}

/** What `--check` says of a snapshot that does not pass (pure): scripts/daily-check.ts reports this line as it is. */
export function checkLine(embedded: string, plan: SyncPlan): string {
  const sync = "run npx tsx scripts/sync-embedded-feeds.ts and commit";
  return `the embedded OFAC snapshot (${embedded}) is ${plan.why}: ${plan.first ? `${plan.first}; then ${sync} (it writes nothing before that list is published). Only when the published list is the newer one, run it with --overwrite` : sync}`;
}

type PublishedManifest = { generated_at?: unknown; ofac?: { publish_date?: unknown; addresses?: unknown; json_sha256?: unknown; xml_sha256?: unknown } };

/** The published manifest's OFAC release (its date, SDN.XML digest and signing time), once its signature verifies. */
export async function publishedOfac(manifest: Uint8Array, signature: string, publicKey = FEEDS_PUBLIC_KEY): Promise<OfacRelease & { xml_sha256?: string }> {
  if (!(await verifyManifest(manifest.slice().buffer, signature, publicKey))) throw new Error("manifest: signature invalid");
  const parsed = JSON.parse(new TextDecoder().decode(manifest)) as PublishedManifest;
  const date = parsed.ofac?.publish_date;
  if (!saneDate(date)) throw new Error("manifest: no plausible OFAC release date");
  const digest = artifactDigest(parsed.ofac?.xml_sha256);
  return { publish_date: date, ...(digest ? { digest, xml_sha256: digest.slice("sha256:".length) } : {}), ...(typeof parsed.generated_at === "string" ? { released_at: parsed.generated_at } : {}) };
}

/** The published manifest's OFAC release date, once its signature verifies. */
export async function publishedOfacDate(manifest: Uint8Array, signature: string, publicKey = FEEDS_PUBLIC_KEY): Promise<string> {
  return (await publishedOfac(manifest, signature, publicKey)).publish_date;
}

/** src/data/ofac-release.ts for a snapshot synced from this release. */
export function renderOfacRelease(release: { publish_date: string; xml_sha256: string; generated_at: string }): string {
  return [
    "// GENERATED by scripts/sync-embedded-feeds.ts from the published feeds release — do not edit by hand.",
    "// The release src/data/ofac-sdn.ts was last synced from: its OFAC date, its SDN.XML digest and when its manifest was signed.",
    `export const OFAC_RELEASE = ${JSON.stringify({ publish_date: release.publish_date, xml_sha256: release.xml_sha256, generated_at: release.generated_at })} as const;`,
    "",
  ].join("\n");
}

/**
 * The published OFAC snapshot, verified against the signed manifest: signature, SHA-256 of the
 * file, row shape and count, release date and SDN.XML digest. Throws on any mismatch.
 */
export async function verifyPublishedOfac(manifest: Uint8Array, signature: string, ofacJson: Uint8Array, publicKey = FEEDS_PUBLIC_KEY): Promise<{ meta: OfacMeta; rows: OfacRow[] }> {
  const date = await publishedOfacDate(manifest, signature, publicKey);
  const of = (JSON.parse(new TextDecoder().decode(manifest)) as PublishedManifest).ofac ?? {};
  if (createHash("sha256").update(ofacJson).digest("hex") !== of.json_sha256) throw new Error("ofac-sdn.json: checksum mismatch");
  const parsed = JSON.parse(new TextDecoder().decode(ofacJson)) as { meta?: Partial<OfacMeta>; rows?: unknown };
  const rows = Array.isArray(parsed.rows) ? parsed.rows : [];
  const valid = rows.every((r): r is OfacRow => Array.isArray(r) && r.length === 4 && typeof r[0] === "string" && r[0].length > 0 && r[0].length <= 128 && typeof r[1] === "string" && typeof r[2] === "number" && typeof r[3] === "string");
  if (!valid || rows.length !== of.addresses) throw new Error("ofac-sdn.json: malformed rows or a count that disagrees with the manifest");
  const meta = parsed.meta;
  if (!meta || meta.publish_date !== date || meta.addresses !== rows.length) throw new Error("ofac-sdn.json: meta disagrees with the manifest");
  if (typeof of.xml_sha256 === "string" && meta.sha256 !== of.xml_sha256) throw new Error("ofac-sdn.json: SDN.XML digest disagrees with the manifest");
  if (typeof meta.source !== "string" || typeof meta.record_count !== "number" || typeof meta.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(meta.sha256) || !meta.by_ticker || typeof meta.by_ticker !== "object") throw new Error("ofac-sdn.json: incomplete meta");
  return { meta: meta as OfacMeta, rows: rows as OfacRow[] };
}

async function fetchFeed(name: string): Promise<Uint8Array> {
  const token = bearerToken(process.env.GH_TOKEN, "sync-embedded-feeds: GH_TOKEN") ?? bearerToken(process.env.GITHUB_TOKEN, "sync-embedded-feeds: GITHUB_TOKEN");
  const res = await fetch(`https://api.github.com/repos/${REPO}/contents/${name}?ref=feeds`, {
    headers: { Accept: "application/vnd.github.raw", "User-Agent": "x402check-sync-embedded-feeds", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

async function main(): Promise<void> {
  const check = process.argv.includes("--check");
  let manifest: Uint8Array;
  let signature: string;
  let release: Awaited<ReturnType<typeof publishedOfac>>;
  try {
    [manifest, signature] = await Promise.all([fetchFeed("manifest.json"), fetchFeed("manifest.sig").then((b) => new TextDecoder().decode(b))]);
    release = await publishedOfac(manifest, signature);
  } catch (err) {
    console.error(`sync-embedded-feeds: the published release could not be read or verified (${String(err instanceof Error ? err.message : err)})`);
    process.exit(2);
  }
  const published = release.publish_date;
  const embedded = EMBEDDED_OFAC_RELEASE.publish_date;
  const plan = syncPlan(EMBEDDED_OFAC_RELEASE, release);
  if (check) {
    if (!plan.passes) {
      console.error(`sync-embedded-feeds: ${checkLine(embedded, plan)}`);
      process.exit(1);
    }
    console.log(`sync-embedded-feeds: the embedded OFAC snapshot (${embedded}) is ${plan.why}`);
    return;
  }
  if (plan.action === "nothing") {
    console.log(`sync-embedded-feeds: nothing to do (embedded ${embedded}: ${plan.why})`);
    return;
  }
  if (plan.first && !process.argv.includes("--overwrite")) {
    console.error(`sync-embedded-feeds: nothing was written. The embedded OFAC snapshot (${embedded}) is ${plan.why}: ${plan.first}. When the published list is the newer one, run this with --overwrite`);
    process.exit(1);
  }
  // Which release the snapshot is: written with it, and for a snapshot that is the published list with no release recorded.
  const record = release.xml_sha256 && release.released_at ? renderOfacRelease({ publish_date: published, xml_sha256: release.xml_sha256, generated_at: release.released_at }) : null;
  if (plan.action === "record") {
    if (record) writeFileSync(OFAC_RELEASE_MODULE, record);
    console.log(`sync-embedded-feeds: the embedded snapshot is ${plan.why} (${published}); src/data/ofac-release.ts now records it (signed ${release.released_at})`);
    return;
  }
  const { meta, rows } = await verifyPublishedOfac(manifest, signature, await fetchFeed("ofac-sdn.json"));
  writeFileSync(OFAC_MODULE, renderOfacModule(meta, rows));
  if (record) writeFileSync(OFAC_RELEASE_MODULE, record);
  console.log(`sync-embedded-feeds: src/data/ofac-sdn.ts ${embedded} → ${meta.publish_date} (it was ${plan.why}; ${rows.length} addresses, SDN.XML sha256:${meta.sha256.slice(0, 12)}…)`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
