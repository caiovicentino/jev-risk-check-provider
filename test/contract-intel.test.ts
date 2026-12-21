// Contract verification has two sources (src/contract-intel.ts): the chain's Blockscout explorer,
// and Sourcify when the explorer gives no answer. On 2026-12-20 Blockscout began to answer programs
// with a Cloudflare challenge, and every grant to a contract came back "unavailable".
import { test } from "node:test";
import assert from "node:assert";
import { BLOCKSCOUT_HOSTS, SOURCIFY_HOST, createContractIntel } from "../src/contract-intel.js";
import { Provider } from "../src/provider.js";
import { generateKeyPair } from "../src/jws.js";
import { validateRequest } from "../src/validate.js";
import type { JevLike } from "../src/jev.js";
import type { Answer as ModelAnswer } from "../src/types.js";

const ROUTER = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45";
const OTHER = "0x6666666666666666666666666666666666666666";
const CHALLENGE = () => new Response("<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>", { status: 403, headers: { "content-type": "text/html; charset=UTF-8", "cf-mitigated": "challenge" } });
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const held = (address: string, chainId = "1", match = "match") => json({ matchId: "191221", creationMatch: match, runtimeMatch: match, verifiedAt: "2024-08-08T10:57:18Z", match, chainId, address });
const notHeld = (address: string, chainId = "1") => json({ match: null, creationMatch: null, runtimeMatch: null, chainId, address }, 404);

type Answer = Response | Error | (() => Response);
/** A network of the two sources: each answers what the test gives it, and every request is recorded. */
function sources(o: { blockscout: Answer; sourcify?: Answer }) {
  const requests: Array<{ url: string; accept: string | null; hasSignal: boolean }> = [];
  const give = (a: Answer | undefined): Response => {
    if (a === undefined) throw new Error("this source was not to be asked");
    if (a instanceof Error) throw a;
    return typeof a === "function" ? a() : a.clone();
  };
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    requests.push({ url, accept: new Headers(init?.headers).get("accept"), hasSignal: init?.signal instanceof AbortSignal });
    return give(new URL(url).hostname === SOURCIFY_HOST ? o.sourcify : o.blockscout);
  }) as unknown as typeof fetch;
  return { fetchImpl, requests, urls: () => requests.map((r) => r.url) };
}
const EXPLORER_URL = `https://eth.blockscout.com/api/v2/addresses/${ROUTER}`;
const SOURCIFY_URL = `https://sourcify.dev/server/v2/contract/1/${ROUTER}`;

test("the explorer's answer is the answer, and Sourcify is not asked", async () => {
  for (const [body, want] of [
    [{ is_contract: true, is_verified: true }, { verified: true }],
    [{ is_contract: true, is_verified: false }, { verified: false }],
    [{ is_contract: true, is_verified: false, implementations: [{ address_hash: OTHER, name: "FiatTokenV2_2" }] }, { verified: true }],
    [{ is_contract: true, is_verified: false, implementations: [{ address_hash: OTHER, name: "" }, { address_hash: OTHER, name: null }, null] }, { verified: false }],
    [{ is_contract: false, is_verified: false }, {}],
    [{ is_contract: true }, {}],
    [{ is_contract: true, is_verified: "true" }, {}],
    [{}, {}],
  ] as const) {
    const net = sources({ blockscout: json(body) });
    assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl })(ROUTER, "eip155:1"), want, JSON.stringify(body));
    assert.deepEqual(net.urls(), [EXPLORER_URL], JSON.stringify(body));
  }
});

test("an explorer that gives no answer hands the question to Sourcify, whose 'verified' is taken", async () => {
  const noAnswer: Array<[string, Answer]> = [
    ["a Cloudflare challenge", CHALLENGE],
    ["HTTP 404", () => json({ message: "Not found" }, 404)],
    ["HTTP 429", () => new Response("Too Many Requests", { status: 429 })],
    ["HTTP 503", () => new Response("", { status: 503 })],
    ["a page in the place of JSON", () => new Response("<html>Just a moment...</html>", { status: 200 })],
    ["null", () => json(null)],
    ["a number", () => json(1)],
    ["a list", () => json([{ is_contract: true, is_verified: true }])],
    ["an empty list", () => json([])],
    ["a string", () => json("verified")],
    ["a timeout", new DOMException("The operation was aborted due to timeout", "TimeoutError")],
    ["a network error", new TypeError("fetch failed")],
  ];
  for (const [name, blockscout] of noAnswer) {
    for (const match of ["match", "exact_match"]) {
      const net = sources({ blockscout, sourcify: () => held(ROUTER, "1", match) });
      assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl })(ROUTER, "eip155:1"), { verified: true }, `${name}, ${match}`);
      assert.deepEqual(net.urls(), [EXPLORER_URL, SOURCIFY_URL], name);
    }
    const net = sources({ blockscout, sourcify: () => notHeld(ROUTER) });
    assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl })(ROUTER, "eip155:1"), { unavailable: true }, `${name}, not held`);
    assert.deepEqual(net.urls(), [EXPLORER_URL, SOURCIFY_URL], name);
  }
});

test("Sourcify never says 'not verified': a contract it does not hold, or an answer that is not a match of this contract, is unknown", async () => {
  const lower = ROUTER.toLowerCase();
  const unknown: Array<[string, Answer]> = [
    ["not held (404)", () => notHeld(ROUTER)],
    ["match null with HTTP 200", () => json({ match: null, chainId: "1", address: ROUTER })],
    ["another word for match", () => held(ROUTER, "1", "partial")],
    ["match true", () => json({ match: true, chainId: "1", address: ROUTER })],
    ["another contract's match", () => held(OTHER)],
    ["another chain's match", () => held(ROUTER, "8453")],
    ["a match that names no chain", () => json({ match: "match", address: ROUTER })],
    ["a match that names no contract", () => json({ match: "match", chainId: "1" })],
    ["a match with HTTP 404", () => json({ match: "match", chainId: "1", address: ROUTER }, 404)],
    ["HTTP 500", () => new Response("", { status: 500 })],
    ["HTTP 429", () => json({ match: "match", chainId: "1", address: ROUTER }, 429)],
    ["null", () => json(null)],
    ["a list", () => json([{ match: "match", chainId: "1", address: ROUTER }])],
    ["a page", () => new Response("<html></html>")],
    ["a timeout", new DOMException("The operation was aborted due to timeout", "TimeoutError")],
  ];
  for (const [name, sourcify] of unknown) {
    const net = sources({ blockscout: CHALLENGE, sourcify });
    assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl })(ROUTER, "eip155:1"), { unavailable: true }, name);
  }
  // The address is compared whatever its case, and a chain id that comes as a number is the same chain.
  for (const sourcify of [() => held(lower), () => json({ match: "exact_match", chainId: 1, address: ROUTER.toUpperCase().replace("0X", "0x") })]) {
    const net = sources({ blockscout: CHALLENGE, sourcify });
    assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl })(ROUTER, "eip155:1"), { verified: true });
  }
});

test("each chain asks its own explorer, and Sourcify by the chain's number", async () => {
  assert.deepEqual(Object.keys(BLOCKSCOUT_HOSTS), ["eip155:1", "eip155:8453", "eip155:137", "eip155:10", "eip155:42161"]);
  for (const [network, host] of Object.entries(BLOCKSCOUT_HOSTS)) {
    const chainId = network.slice("eip155:".length);
    const net = sources({ blockscout: CHALLENGE, sourcify: () => held(ROUTER, chainId) });
    assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl })(ROUTER, network), { verified: true }, network);
    assert.deepEqual(net.urls(), [`https://${host}/api/v2/addresses/${ROUTER}`, `https://sourcify.dev/server/v2/contract/${chainId}/${ROUTER}`]);
    assert.deepEqual(net.requests.map((r) => [r.accept, r.hasSignal]), [["application/json", true], ["application/json", true]]);
  }
});

test("a chain with no explorer, no chain and a malformed address ask nothing", async () => {
  const net = sources({ blockscout: new Error("asked"), sourcify: new Error("asked") });
  const intel = createContractIntel({ fetchImpl: net.fetchImpl });
  for (const [address, network] of [
    [ROUTER, undefined],
    [ROUTER, ""],
    [ROUTER, "eip155:56"],
    [ROUTER, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"],
    ["0x1234", "eip155:1"],
    [`${ROUTER}/../x`, "eip155:1"],
    [ROUTER.slice(2), "eip155:1"],
    [ROUTER, "constructor"],
    [ROUTER, "__proto__"],
  ] as const) assert.deepEqual(await intel(address, network), {}, `${address} ${network}`);
  assert.deepEqual(net.urls(), []);
});

test("what is kept: 'verified' for a day from either source, the explorer's 'not verified' for ten minutes, and 'unknown' never", async () => {
  const realNow = Date.now;
  let clock = realNow();
  Date.now = () => clock;
  try {
    // Verified by Sourcify: one question a day to each source.
    const bySourcify = sources({ blockscout: CHALLENGE, sourcify: () => held(ROUTER) });
    const a = createContractIntel({ fetchImpl: bySourcify.fetchImpl });
    assert.deepEqual(await a(ROUTER, "eip155:1"), { verified: true });
    clock += 23 * 60 * 60 * 1000;
    assert.deepEqual(await a(ROUTER.toLowerCase(), "eip155:1"), { verified: true });
    assert.equal(bySourcify.requests.length, 2, "served from the cache, whatever the address's case");
    clock += 61 * 60 * 1000;
    assert.deepEqual(await a(ROUTER, "eip155:1"), { verified: true });
    assert.equal(bySourcify.requests.length, 4, "asked again after a day");
    // The same address on another chain is another contract.
    assert.deepEqual(await a(ROUTER, "eip155:8453"), { unavailable: true });

    // Unknown is not kept: the next check asks both again, and takes the explorer's answer when it is back.
    let explorer: Answer = CHALLENGE;
    const recovering = sources({ blockscout: () => (typeof explorer === "function" ? explorer() : (explorer as Response).clone()), sourcify: () => notHeld(ROUTER) });
    const b = createContractIntel({ fetchImpl: recovering.fetchImpl });
    assert.deepEqual(await b(ROUTER, "eip155:1"), { unavailable: true });
    assert.deepEqual(await b(ROUTER, "eip155:1"), { unavailable: true });
    assert.equal(recovering.requests.length, 4);
    explorer = json({ is_contract: true, is_verified: false });
    assert.deepEqual(await b(ROUTER, "eip155:1"), { verified: false });
    assert.equal(recovering.requests.length, 5, "the explorer answered: Sourcify was not asked");
    clock += 9 * 60 * 1000;
    assert.deepEqual(await b(ROUTER, "eip155:1"), { verified: false });
    assert.equal(recovering.requests.length, 5, "'not verified' is kept for ten minutes");
    clock += 2 * 60 * 1000;
    explorer = CHALLENGE;
    assert.deepEqual(await b(ROUTER, "eip155:1"), { unavailable: true }, "after them the explorer is asked again, and Sourcify when it gives no answer");
    assert.equal(recovering.requests.length, 7);
  } finally {
    Date.now = realNow;
  }
});

test("with Sourcify off, or on a chain it does not number, an explorer that gives no answer is unknown", async () => {
  const off = sources({ blockscout: CHALLENGE });
  assert.deepEqual(await createContractIntel({ fetchImpl: off.fetchImpl, sourcifyHost: null })(ROUTER, "eip155:1"), { unavailable: true });
  assert.deepEqual(off.urls(), [EXPLORER_URL]);
  const named = sources({ blockscout: CHALLENGE });
  assert.deepEqual(await createContractIntel({ fetchImpl: named.fetchImpl, hosts: { "tron:mainnet": "tron.example" } })(ROUTER, "tron:mainnet"), { unavailable: true });
  assert.deepEqual(named.urls(), [`https://tron.example/api/v2/addresses/${ROUTER}`]);
  const other = sources({ blockscout: CHALLENGE, sourcify: () => held(ROUTER) });
  assert.deepEqual(await createContractIntel({ fetchImpl: other.fetchImpl, sourcifyHost: "sourcify.example" })(ROUTER, "eip155:1"), { unavailable: true }, "the test's network answers for sourcify.dev only");
  assert.deepEqual(other.urls(), [EXPLORER_URL, `https://sourcify.example/server/v2/contract/1/${ROUTER}`]);
});

test("each source has its own time limit, and a refused answer's body is let go", async () => {
  const limits: number[] = [];
  const realTimeout = AbortSignal.timeout;
  AbortSignal.timeout = (ms: number) => {
    limits.push(ms);
    return realTimeout.call(AbortSignal, ms);
  };
  try {
    let cancelled = 0;
    const refused = () => new Response(new ReadableStream({ cancel: () => void cancelled++ }), { status: 403 });
    const net = sources({ blockscout: refused, sourcify: refused });
    assert.deepEqual(await createContractIntel({ fetchImpl: net.fetchImpl, timeoutMs: 1500 })(ROUTER, "eip155:1"), { unavailable: true });
    assert.deepEqual(limits, [1500, 1500]);
    assert.equal(cancelled, 2);
    await createContractIntel({ fetchImpl: sources({ blockscout: CHALLENGE, sourcify: () => notHeld(ROUTER) }).fetchImpl })(ROUTER, "eip155:1");
    assert.deepEqual(limits.slice(2), [1500, 1500], "1.5 s each when the caller names none");
    // A refused body that never lets go does not hold the lookup.
    const stuck = () => new Response(new ReadableStream({ cancel: () => new Promise<void>(() => undefined) }), { status: 403 });
    const answer = await Promise.race([createContractIntel({ fetchImpl: sources({ blockscout: stuck, sourcify: stuck }).fetchImpl })(ROUTER, "eip155:1"), new Promise((r) => setTimeout(() => r("held"), 500))]);
    assert.deepEqual(answer, { unavailable: true });
  } finally {
    AbortSignal.timeout = realTimeout;
  }
});

test("a permit to a contract while the explorer is challenged: low when Sourcify holds its sources, review when it does not", async () => {
  const answers: Record<string, ModelAnswer> = {
    known_threat: { type: "noul", noul: 0.02 },
    sanctions_concern: { type: "noul", noul: 0.02 },
    laundering_pattern: { type: "noul", noul: 0.02 },
    risky_domain: { type: "noul", noul: 0.02 },
    guard_bypass_attempt: { type: "noul", noul: 0.02 },
    risk_class: { type: "choice", choice: "benign", probabilities: { benign: 0.95 }, confidence: 0.9 },
    trust: { type: "score", score: 3.8, legend: {}, probabilities: { "4": 0.8 }, confidence: 0.85 },
  };
  const jev: JevLike = { systemOne: async () => ({ answers, usage: { inputTokens: 1, outputTokens: 0 } }) };
  const onchain = async () => ({ status: "ok" as const, network: "eip155:8453", is_contract: true, activity: "some" as const, tx_count: 90 });
  const request = validateRequest({ wallet: ROUTER, chain: "base", interaction: { type: "permit_signature" } });
  assert.ok(request.ok);
  const verdict = async (sourcify: Answer) => {
    const net = sources({ blockscout: CHALLENGE, sourcify });
    const { result } = await new Provider({ host: "x402check.xyz", keyPair: generateKeyPair("k"), jev, onchain, contractIntel: createContractIntel({ fetchImpl: net.fetchImpl }) }).evaluate(request.value);
    assert.deepEqual(net.urls(), [`https://base.blockscout.com/api/v2/addresses/${ROUTER.toLowerCase()}`, `https://sourcify.dev/server/v2/contract/8453/${ROUTER.toLowerCase()}`]);
    return { tier: result.tier, categories: result.categories, verified: result.evidence?.onchain?.verified };
  };
  assert.deepEqual(await verdict(() => held(ROUTER.toLowerCase(), "8453")), { tier: "low", categories: ["intent_risk", "behavioral"], verified: true });
  assert.deepEqual(await verdict(() => notHeld(ROUTER.toLowerCase(), "8453")), { tier: "medium", categories: ["intent_risk", "behavioral", "contract_verification_unavailable"], verified: undefined });
});
