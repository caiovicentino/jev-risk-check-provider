import { OFAC_SDN_ADDRESSES, OFAC_SDN_META } from "./data/ofac-sdn.js";
import { OFAC_RELEASE } from "./data/ofac-release.js";
import { parseSubject, type Subject } from "./address.js";
import { hash20Of } from "./address-codec.js";

export type SanctionsEvidence = {
  list: "ofac-sdn";
  as_of: string;
  /**
   * The source artifact the screen ran against: "sha256:<hex>" of OFAC's SDN.XML (since provider
   * 0.6.1). With `as_of` it pins the list version, so a relying party can recompute the screen.
   */
  digest?: string;
  status: "listed" | "not_listed";
  entity?: string;
  ticker?: string;
  /** "same_key": the subject encodes the same 20-byte hash as a listed address in another encoding/chain. */
  match?: "exact" | "same_key";
  listed_address?: string;
};

type Entry = { address: string; ticker: string; name: string };
export type SanctionsRow = readonly [string, string, number, string];
/** `released_at`: when the feeds release the list came from was signed (its manifest's `generated_at`); it orders two releases of one OFAC date. */
export type SanctionsListMeta = { source: string; publish_date: string; addresses: number; origin: "embedded" | "refreshed"; digest?: string; released_at?: string };

/** "sha256:<hex>" for a 64-hex digest of the source artifact; undefined for anything else (never invented). */
export function artifactDigest(hex: unknown): string | undefined {
  return typeof hex === "string" && /^[0-9a-f]{64}$/.test(hex) ? `sha256:${hex}` : undefined;
}

type List = { meta: SanctionsListMeta; rows: ReadonlyArray<SanctionsRow>; exact?: Map<string, Entry>; byHash?: Map<string, Entry> };

const EMBEDDED_DIGEST = artifactDigest((OFAC_SDN_META as { sha256?: unknown }).sha256);
/**
 * When the release the embedded snapshot was synced from was signed (scripts/sync-embedded-feeds.ts), while
 * src/data/ofac-release.ts still describes that snapshot: one rebuilt from SDN.XML alone has no such time.
 */
export function embeddedReleasedAt(meta: { publish_date: string; sha256?: unknown }, release: { publish_date: string; xml_sha256: string; generated_at: string }): string | undefined {
  return release.generated_at !== "" && release.publish_date === meta.publish_date && release.xml_sha256 === meta.sha256 ? release.generated_at : undefined;
}
const EMBEDDED_RELEASED_AT = embeddedReleasedAt(OFAC_SDN_META, OFAC_RELEASE);
/** The embedded snapshot as a release: what a published one is compared with (deploy/fresh-feeds.ts, scripts/sync-embedded-feeds.ts). */
export const EMBEDDED_OFAC_RELEASE: { publish_date: string; digest?: string; released_at?: string } = {
  publish_date: OFAC_SDN_META.publish_date,
  ...(EMBEDDED_DIGEST ? { digest: EMBEDDED_DIGEST } : {}),
  ...(EMBEDDED_RELEASED_AT ? { released_at: EMBEDDED_RELEASED_AT } : {}),
};
let current: List = {
  meta: { source: OFAC_SDN_META.source, addresses: OFAC_SDN_META.addresses, origin: "embedded", ...EMBEDDED_OFAC_RELEASE },
  rows: OFAC_SDN_ADDRESSES,
};

function indexes(list: List): { exact: Map<string, Entry>; byHash: Map<string, Entry> } {
  if (list.exact && list.byHash) return { exact: list.exact, byHash: list.byHash };
  const exact = new Map<string, Entry>();
  const byHash = new Map<string, Entry>();
  for (const [address, ticker, , name] of list.rows) {
    const entry = { address, ticker, name };
    if (!exact.has(address)) exact.set(address, entry);
    const parsed = parseSubject(address);
    const hash = parsed ? hash20Of(parsed.format, parsed.canonical) : null;
    if (hash && !byHash.has(hash)) byHash.set(hash, entry);
  }
  list.exact = exact;
  list.byHash = byHash;
  return { exact, byHash };
}

/**
 * Swaps in a newer OFAC snapshot fetched at runtime (see deploy/fresh-feeds.ts). The
 * index is built before the swap, so a screen never sees a half-built list.
 */
export function setSanctionsList(rows: ReadonlyArray<SanctionsRow>, meta: Omit<SanctionsListMeta, "origin" | "addresses">): void {
  const next: List = { meta: { ...meta, addresses: rows.length, origin: "refreshed" }, rows };
  indexes(next);
  current = next;
}

export function sanctionsListMeta(): SanctionsListMeta {
  return current.meta;
}

/**
 * Deterministic screen of the subject against the embedded OFAC SDN snapshot:
 * exact match on the canonical address, then on the 20-byte hash it encodes
 * (BCH legacy ↔ cashaddr, BTC P2PKH ↔ P2WPKH, TRX ↔ EVM for the same key).
 * Scope: direct listing only — indirect exposure (funds received from listed
 * addresses) is NOT covered and must not be implied by "not_listed".
 */
export function screenSubject(subject: Subject): SanctionsEvidence {
  const list = current;
  const { exact: ex, byHash: bh } = indexes(list);
  const base = { list: "ofac-sdn" as const, as_of: list.meta.publish_date, ...(list.meta.digest ? { digest: list.meta.digest } : {}) };
  const hit = ex.get(subject.canonical);
  if (hit) return { ...base, status: "listed", entity: hit.name, ticker: hit.ticker, match: "exact" };
  const hash = hash20Of(subject.format, subject.canonical);
  const keyHit = hash ? bh.get(hash) : undefined;
  if (keyHit) return { ...base, status: "listed", entity: keyHit.name, ticker: keyHit.ticker, match: "same_key", listed_address: keyHit.address };
  return { ...base, status: "not_listed" };
}

/** The embedded snapshot's metadata (the list in use may be newer: sanctionsListMeta()). */
export const SANCTIONS_LIST_META = OFAC_SDN_META;
