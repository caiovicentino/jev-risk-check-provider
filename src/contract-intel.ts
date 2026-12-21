// Contract reputation from public records of verified source code, no key:
// whether a contract's source code is verified. Legitimate approval spenders
// (routers, aggregators, marketplaces, lending pools) are verified; drainer
// contracts often are not. A review-level signal only — never a block on its own.
// Timeboxed and cached; a lookup that failed is "unavailable" (unknown), never a verdict.
//
// Two sources:
// - the chain's Blockscout explorer (API v2) is asked first: it says verified or not,
//   and resolves a proxy to its implementation;
// - Sourcify (sourcify.dev, API v2) is asked only when Blockscout gives no answer. Since
//   2026-12-20 Blockscout's hosts for Ethereum, Base, Polygon and Arbitrum answer a program
//   with a Cloudflare challenge (HTTP 403), from a Worker too, and every grant to a contract
//   came back "unavailable" (review). Sourcify holds fewer contracts than an explorer, so
//   only its "verified" is taken: a contract it does not hold stays unknown, never "not verified".

export const BLOCKSCOUT_HOSTS: Record<string, string> = {
  "eip155:1": "eth.blockscout.com",
  "eip155:8453": "base.blockscout.com",
  "eip155:137": "polygon.blockscout.com",
  "eip155:10": "optimism.blockscout.com",
  "eip155:42161": "arbitrum.blockscout.com",
};

export const SOURCIFY_HOST = "sourcify.dev";

/** verified: the source's answer · unavailable: the lookup failed on a supported chain (unknown, never "verified") · {}: nothing to look up (a chain with no explorer, a malformed address, an account that is no contract, an answer that does not say). */
export type ContractIntel = (address: string, network: string | undefined) => Promise<{ verified?: boolean; unavailable?: boolean }>;

const TTL_MS = 24 * 60 * 60 * 1000;
// "Not verified" can change at any moment (a deployer verifies after the fact) and anyone
// could pre-warm it for a fresh contract: keep it briefly.
const UNVERIFIED_TTL_MS = 10 * 60 * 1000;

export function createContractIntel(opts: { hosts?: Record<string, string>; sourcifyHost?: string | null; timeoutMs?: number; fetchImpl?: typeof fetch } = {}): ContractIntel {
  const hosts = { ...BLOCKSCOUT_HOSTS, ...(opts.hosts ?? {}) };
  const sourcifyHost = opts.sourcifyHost === undefined ? SOURCIFY_HOST : opts.sourcifyHost;
  const timeoutMs = opts.timeoutMs ?? 1500;
  const doFetch = opts.fetchImpl ?? ((input: string | URL | Request, init?: RequestInit) => fetch(input, init));
  const cache = new Map<string, { at: number; verified: boolean }>();
  const getJson = async (url: string): Promise<unknown> => {
    const res = await doFetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) {
      // Not waited for: a body that never lets go would hold the lookup past its time limit.
      void res.body?.cancel().catch(() => undefined);
      return undefined;
    }
    return res.json();
  };
  // The explorer's answer, or null when it gave none: a 404 (not indexed yet: a fresh contract),
  // a 429, a 5xx, a challenge page, a timeout, a body that is not a JSON object. An object that
  // does not say "a contract, verified or not" (an account with no code) is an answer: {}.
  const explorer = async (host: string, address: string): Promise<{ verified?: boolean } | null> => {
    try {
      const body = (await getJson(`https://${host}/api/v2/addresses/${address}`)) as { is_contract?: unknown; is_verified?: unknown; implementations?: unknown } | null | undefined;
      if (typeof body !== "object" || body === null || Array.isArray(body)) return null;
      if (body.is_contract !== true || typeof body.is_verified !== "boolean") return {};
      // A proxy the explorer resolved to a verified implementation runs verified code.
      const implVerified = Array.isArray(body.implementations) && body.implementations.some((i) => !!i && typeof (i as { name?: unknown }).name === "string" && ((i as { name: string }).name).length > 0);
      return { verified: body.is_verified || implVerified };
    } catch {
      return null;
    }
  };
  // True only when Sourcify holds sources that compile to this contract's code ("match" or
  // "exact_match"). Anything else (a 404 for a contract it does not hold, an error, a timeout) is no answer.
  const sourcifyVerified = async (network: string, address: string): Promise<boolean> => {
    const chainId = /^eip155:(\d+)$/.exec(network)?.[1];
    if (!sourcifyHost || !chainId) return false;
    try {
      const body = (await getJson(`https://${sourcifyHost}/server/v2/contract/${chainId}/${address}`)) as { match?: unknown; chainId?: unknown; address?: unknown } | null | undefined;
      if (typeof body !== "object" || body === null) return false;
      const isThisContract = String(body.chainId) === chainId && typeof body.address === "string" && body.address.toLowerCase() === address.toLowerCase();
      return isThisContract && (body.match === "match" || body.match === "exact_match");
    } catch {
      return false;
    }
  };
  return async (address, network) => {
    const host = network && Object.hasOwn(hosts, network) ? hosts[network] : undefined;
    if (!network || !host || !/^0x[0-9a-fA-F]{40}$/.test(address)) return {};
    const key = `${network}|${address.toLowerCase()}`;
    const hit = cache.get(key);
    if (hit && Date.now() - hit.at < (hit.verified ? TTL_MS : UNVERIFIED_TTL_MS)) return { verified: hit.verified };
    const keep = (verified: boolean): { verified: boolean } => {
      if (cache.size >= 5000) cache.delete(cache.keys().next().value as string);
      cache.set(key, { at: Date.now(), verified });
      return { verified };
    };
    const answer = await explorer(host, address);
    if (answer) return answer.verified === undefined ? {} : keep(answer.verified);
    // No answer from the explorer is unknown, and not cached, unless Sourcify holds the contract's sources.
    return (await sourcifyVerified(network, address)) ? keep(true) : { unavailable: true };
  };
}
