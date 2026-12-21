// The transactions eval/guard.ts replays, read by hash: from Blockscout, and from a public RPC
// when Blockscout gives no answer. On 2026-12-21 Blockscout answered every one of the 284 with a
// Cloudflare challenge (HTTP 403); the run read none, wrote a report of zeros and ended with status 0.
import { rpcWithFallback } from "../src/rpc.js";

export type Tx = { from: string; to: string; value: string; input: string };
export type CaseDeps = { fetch: typeof fetch; rpcUrls: readonly string[]; sleep: (ms: number) => Promise<void> };

export const BLOCKSCOUT = "https://eth.blockscout.com/api/v2";
/** A run that read fewer of its cases than this measures the day's network, not the guard. */
export const MIN_FETCHED_PER_CENT = 90;

const ADDRESS = /^0x[0-9a-fA-F]{40}$/u;
const HEX = /^0x[0-9a-fA-F]*$/u;

/** Blockscout's answer: the transaction, null when it has no `to` to check (a creation), undefined when it gave no answer. */
async function fromBlockscout(hash: string, o: CaseDeps): Promise<Tx | null | undefined> {
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const res = await o.fetch(`${BLOCKSCOUT}/transactions/${hash}`, { headers: { accept: "application/json", "user-agent": "x402check-eval/guard" }, signal: AbortSignal.timeout(20000) });
      if (res.status === 429) {
        await o.sleep(1500 * (attempt + 1));
        continue;
      }
      if (!res.ok) return undefined;
      const t = (await res.json()) as { from?: { hash?: unknown } | null; to?: { hash?: unknown } | null; value?: unknown; raw_input?: unknown } | null;
      if (typeof t?.from?.hash !== "string") return undefined;
      if (typeof t.to?.hash !== "string") return null;
      return { from: t.from.hash, to: t.to.hash, value: typeof t.value === "string" ? t.value : "0", input: typeof t.raw_input === "string" ? t.raw_input : "0x" };
    } catch {
      await o.sleep(800);
    }
  }
  return undefined;
}

/** The same transaction from a node: value in decimal, as Blockscout writes it. */
async function fromRpc(hash: string, o: CaseDeps): Promise<Tx | null> {
  try {
    const answer = (await rpcWithFallback(o.rpcUrls, { jsonrpc: "2.0", id: 1, method: "eth_getTransactionByHash", params: [hash] }, 20000, o.fetch, (json) => {
      const r = (json as { result?: { hash?: unknown } | null } | null)?.result;
      return typeof r === "object" && r !== null && typeof r.hash === "string" && r.hash.toLowerCase() === hash.toLowerCase();
    })) as { result: { from?: unknown; to?: unknown; value?: unknown; input?: unknown } };
    const t = answer.result;
    if (typeof t.from !== "string" || !ADDRESS.test(t.from) || typeof t.to !== "string" || !ADDRESS.test(t.to)) return null;
    if (typeof t.value !== "string" || !/^0x[0-9a-fA-F]+$/u.test(t.value) || typeof t.input !== "string" || !HEX.test(t.input)) return null;
    return { from: t.from, to: t.to, value: BigInt(t.value).toString(), input: t.input };
  } catch {
    return null;
  }
}

export async function fetchTx(hash: string, o: CaseDeps): Promise<Tx | null> {
  const first = await fromBlockscout(hash, o);
  return first === undefined ? fromRpc(hash, o) : first;
}

/** Throws when too few of the cases were read for the run to say anything. */
export function requireCases(fetched: number, total: number): void {
  if (total === 0 || fetched * 100 < total * MIN_FETCHED_PER_CENT) throw new Error(`only ${fetched} of ${total} transactions could be read (at least ${MIN_FETCHED_PER_CENT}% are needed): no report is written`);
}
