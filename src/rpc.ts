// JSON-RPC endpoints with a fallback per chain, and a caller-side time budget shared
// between them: the primary gets most of it, the fallback whatever is left. Public
// RPCs rate-limit shared egress (Cloudflare) unpredictably, so one endpoint per
// chain is not enough for a fail-closed product.
import { SOLANA_MAINNET } from "./chains.js";

/** Public endpoints, primary first. The primaries serve JSON-RPC batches and eth_simulateV1. */
export const RPC_ENDPOINTS: Record<string, readonly string[]> = {
  "eip155:1": ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"],
  "eip155:8453": ["https://base-rpc.publicnode.com", "https://mainnet.base.org"],
  "eip155:137": ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"],
  "eip155:42161": ["https://arbitrum-one-rpc.publicnode.com", "https://arb1.arbitrum.io/rpc"],
  "eip155:10": ["https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io"],
  "eip155:43114": ["https://avalanche-c-chain-rpc.publicnode.com", "https://api.avax.network/ext/bc/C/rpc"],
  "eip155:56": ["https://bsc-rpc.publicnode.com", "https://bsc-dataseed.bnbchain.org"],
  // api.mainnet-beta.solana.com refuses Cloudflare Worker egress; publicnode serves it.
  [SOLANA_MAINNET]: ["https://solana-rpc.publicnode.com"],
};

/** Endpoints verified to serve eth_simulateV1 (Avalanche's do not; arb1.arbitrum.io does not). */
export const SIMULATION_ENDPOINTS: Record<string, readonly string[]> = {
  "eip155:1": ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"],
  "eip155:8453": ["https://base-rpc.publicnode.com", "https://mainnet.base.org"],
  "eip155:137": ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"],
  "eip155:42161": ["https://arbitrum-one-rpc.publicnode.com"],
  "eip155:10": ["https://optimism-rpc.publicnode.com", "https://mainnet.optimism.io"],
  "eip155:56": ["https://bsc-rpc.publicnode.com", "https://bsc-dataseed.bnbchain.org"],
};

/**
 * Block scanning for the kit watch (src/kit-watch-rpc.ts): full blocks, about 20 GB a day for
 * both chains. Each batch starts at the next endpoint that serves no evaluation, so no public
 * endpoint takes the whole volume (from 2026-10-15 the Base endpoints answered the cron's shared
 * egress with HTTP 429), and the scan can never rate-limit a paid check: the endpoints that serve
 * evaluations (RPC_ENDPOINTS, SIMULATION_ENDPOINTS) are only the last fallback. Base's blocks since
 * Denim (2026-11-05) are about 28 KB or more, so the scan's batch sits at 10 blocks, more than
 * Sentio, meowrpc and dRPC take (BATCH_LIMITS): they serve only when a batch is split.
 *
 * On 2026-12-03 every Base endpoint of the rotation answered the cron with HTTP 429 or no whole
 * batch, and the watch fell hours behind. bloXroute and ZAN were added that day, and Sentio for split
 * batches: asked from a Worker, bloXroute served 72 of 72 batches of 10 blocks, ZAN 64 of 72 (HTTP 429
 * on the rest) and Sentio 52 of 52 batches of 5 (it refuses 10). 1rpc.io/base was dropped (as it was
 * for a day on 2026-11-05, with a stale head): it answered no batch whole, 16 of 16 from a Worker.
 */
export const SCAN_ENDPOINTS: Record<string, readonly string[]> = {
  "eip155:1": ["https://eth-mainnet.public.blastapi.io", "https://mainnet.gateway.tenderly.co", "https://rpc.mevblocker.io", "https://1rpc.io/eth", "https://rpc.flashbots.net", "https://eth.meowrpc.com", "https://ethereum-rpc.publicnode.com"],
  "eip155:8453": ["https://base.gateway.tenderly.co", "https://base-mainnet.public.blastapi.io", "https://base.rpc.blxrbdn.com", "https://api.zan.top/base-mainnet", "https://rpc.sentio.xyz/base", "https://base.meowrpc.com", "https://base.drpc.org", "https://mainnet.base.org", "https://base-rpc.publicnode.com"],
};

/**
 * The kit watch's code and storage reads (eth_getCode, eth_getStorageAt, in batches of up to 50),
 * healthiest first: each endpoint is sent only what the ones before it left unanswered. In the ops
 * review of 2026-10-02, publicnode and Base's official RPC answered 429 to 12–18% of calls and
 * dRPC 500 to 48% (its keyless plan refuses any batch of more than 3 calls), so BlastAPI leads.
 */
export const READ_ENDPOINTS: Record<string, readonly string[]> = {
  "eip155:1": ["https://eth-mainnet.public.blastapi.io", "https://ethereum-rpc.publicnode.com", "https://mainnet.gateway.tenderly.co", "https://eth.drpc.org"],
  "eip155:8453": ["https://base-mainnet.public.blastapi.io", "https://base-rpc.publicnode.com", "https://mainnet.base.org"],
};

/** Keyless tiers that refuse a whole JSON-RPC batch of more calls than this. */
export const BATCH_LIMITS: Record<string, number> = { "https://eth.drpc.org": 3, "https://base.drpc.org": 3, "https://base.meowrpc.com": 5, "https://eth.meowrpc.com": 5, "https://rpc.flashbots.net": 3, "https://rpc.mevblocker.io": 10, "https://1rpc.io/eth": 10, "https://base.rpc.blxrbdn.com": 10, "https://api.zan.top/base-mainnet": 10, "https://rpc.sentio.xyz/base": 5, "https://mainnet.base.org": 10, "https://mainnet.gateway.tenderly.co": 10, "https://base.gateway.tenderly.co": 10 };

/** An operator override (one URL) takes the primary slot; the defaults remain as fallbacks. */
export function endpointsFor(network: string, defaults: Record<string, readonly string[]>, override?: Record<string, string>): string[] {
  const list = [...(defaults[network] ?? [])];
  const o = override?.[network];
  return o ? [o, ...list.filter((u) => u !== o)] : list;
}

/**
 * POSTs `body` to each endpoint in turn until one answers with HTTP 200 and a
 * JSON-RPC response without a top-level error. The whole attempt is bounded by
 * `budgetMs`; the primary gets at most 60% of it when a fallback exists.
 */
/**
 * Batched reads across endpoints, in order: each endpoint is sent only the items the ones before
 * it left unanswered, split into batches it accepts (`BATCH_LIMITS`: a keyless tier refuses a
 * larger batch outright, so it would otherwise be no fallback at all). An item no endpoint answered
 * within the budget is undefined: unknown, never empty.
 */
export async function batchReads(urls: readonly string[], requests: ReadonlyArray<{ method: string; params: unknown[] }>, budgetMs: number, doFetch: typeof fetch, maxBatch = 10): Promise<unknown[]> {
  const out: unknown[] = Array.from({ length: requests.length }, () => undefined);
  const deadline = Date.now() + budgetMs;
  let missing = requests.map((_, i) => i);
  for (let u = 0; u < urls.length && missing.length; u++) {
    const url = urls[u] as string;
    const remaining = deadline - Date.now();
    if (remaining < 150) break;
    const timeout = u < urls.length - 1 ? Math.min(remaining, Math.round(budgetMs * 0.6)) : remaining;
    const size = Math.max(1, Math.min(maxBatch, BATCH_LIMITS[url] ?? maxBatch));
    const parts = Array.from({ length: Math.ceil(missing.length / size) }, (_, p) => missing.slice(p * size, (p + 1) * size));
    // An endpoint's parts go out together: the budget is for the whole read, not per part.
    await Promise.all(
      parts.map(async (part) => {
        try {
          const res = await doFetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(part.map((j, k) => ({ jsonrpc: "2.0", id: k + 1, ...requests[j] }))), signal: AbortSignal.timeout(timeout) });
          if (!res.ok) return;
          const json = (await res.json()) as unknown;
          if (!Array.isArray(json)) return;
          for (const item of json as Array<{ id?: unknown; result?: unknown; error?: unknown }>) {
            const k = typeof item?.id === "number" ? item.id - 1 : -1;
            if (k >= 0 && k < part.length && item.error === undefined && item.result !== undefined && item.result !== null) out[part[k] as number] = item.result;
          }
        } catch {
          // this part goes to the next endpoint
        }
      }),
    );
    missing = missing.filter((j) => out[j] === undefined);
  }
  return out;
}

export async function rpcWithFallback(urls: readonly string[], body: unknown, budgetMs: number, doFetch: typeof fetch, accept: (json: unknown) => boolean = () => true): Promise<unknown> {
  const deadline = Date.now() + budgetMs;
  let lastError: unknown = new Error("no rpc endpoint");
  for (let i = 0; i < urls.length; i++) {
    const remaining = deadline - Date.now();
    if (remaining < 150) break;
    const timeout = i < urls.length - 1 ? Math.min(remaining, Math.round(budgetMs * 0.6)) : remaining;
    try {
      const res = await doFetch(urls[i] as string, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeout) });
      if (!res.ok) throw new Error(`rpc http ${res.status}`);
      const json = (await res.json()) as unknown;
      // A rate-limit or method error on the whole call means: try the next endpoint.
      if (!Array.isArray(json) && json && typeof json === "object" && "error" in json && (json as { error?: unknown }).error !== undefined) throw new Error("rpc error");
      if (Array.isArray(body) && !Array.isArray(json)) throw new Error("rpc batch refused");
      if (!accept(json)) throw new Error("rpc answer rejected");
      return json;
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError;
}
