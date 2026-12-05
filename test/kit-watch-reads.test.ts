// Kit watch reads (provider 0.6.2). A read one endpoint leaves unanswered goes to the next one;
// a read that still fails is queued and evaluated on a later run with its original block; the
// signed coverage clock states the reads still queued and every hole; KV writes per run and per
// day stay bounded, and blocks are fetched in batches sized by their JSON.
import { test } from "node:test";
import assert from "node:assert";
import { privateKeyToAccount } from "viem/accounts";
import { codeFacts } from "../src/code-fingerprint.js";
import { CALL_BYTES_MAX, FILL_BYTES, ID_BYTES_MAX, kitWatchRpc } from "../src/kit-watch-rpc.js";
import { RPC_ENDPOINTS, SCAN_ENDPOINTS, SIMULATION_ENDPOINTS } from "../src/rpc.js";
import { addBlocks, backfillFamilies, indexFamilies, MAX_AUTHORIZATIONS_PER_SCAN, mergeEntries, newActivity, PROBE_CANDIDATES, replacesEntry, rescanPending, sampledDelegates, scanActivity, scanBlocks, settledDelegates, settleForwarders, type DelegateVerdict, type Family, type PendingRead, type RawAuthorization, type RawBlock, type ScanDeps, type SimulateCall, type WatchEntry } from "../src/kit-watch.js";
import { COVERAGE_V, coverageOf, DAILY_WRITE_BUDGET, kitWatchLookup, kitWatchStatus, KW, LEASE_MS, LEGACY_DROPPED_READS, PENDING_MAX, RUN_BUDGET_MS, RUN_LIMIT_MS, runKitWatch, type ChainStats, type KitWatchStats } from "../deploy/kit-watch.js";
import type { KVNamespace } from "../deploy/runtime.js";

const hex20 = (n: number) => n.toString(16).padStart(40, "0");
const addr = (n: number) => `0x${hex20(n)}`;
const body = "63aabbccdd14".repeat(20);
const kitCode = (a: number, immutable: number, tail = "00") => `0x6080604052` + `73${hex20(a)}50` + `7f${immutable.toString(16).padStart(64, "0")}50` + body + tail;
const POISONER = kitCode(0x50, 1);
const DRAINER = kitCode(0x60, 2, "0000");
const fam = (id: string, cls: Family["class"], code: string): Family => {
  const f = codeFacts(code);
  return { id, class: cls, exact: [f.fingerprint as string], skeleton: [f.skeleton as string], sources: ["test"] };
};
// DRAINER matches this family by template (immutables and hard-coded addresses masked).
const KIT = fam("kit-y", "drainer_kit", kitCode(0x61, 98, "0000"));
const DEPLOYER = "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0";
const KIT_ADDRESS = "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d"; // DEPLOYER's CREATE at nonce 0
const T = Date.UTC(2026, 9, 2, 12, 0, 0);

const signer = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
async function auth(delegate: string): Promise<RawAuthorization> {
  const a = await signer.signAuthorization({ address: delegate as `0x${string}`, chainId: 1, nonce: 0 });
  return { chainId: "0x1", address: delegate, nonce: "0x0", yParity: `0x${(a.yParity ?? 0).toString(16)}`, r: a.r, s: a.s };
}

type Reads = Array<{ method: string; params: unknown[] }>;
const reading = (code: Record<string, string>) => async (reqs: Reads) => reqs.map((r) => (r.method === "eth_getCode" ? (code[r.params[0] as string] ?? "0x") : undefined));
const unreadable = async (reqs: Reads) => reqs.map(() => undefined);
const noSim: SimulateCall = async () => null;
const NATIVE = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const topic = (a: string) => `0x${a.slice(2).padStart(64, "0")}`;
/** Whatever is sent to the account is passed on in full. */
const forwarding: SimulateCall = async (c) => ({
  status: "0x1",
  logs: [
    { address: NATIVE, topics: [TRANSFER, topic(c.from), topic(c.to)], data: `0x${BigInt(c.value).toString(16)}` },
    { address: NATIVE, topics: [TRANSFER, topic(c.to), topic(addr(0xde))], data: `0x${BigInt(c.value).toString(16)}` },
  ],
});

// --- RPC: reads and blocks -----------------------------------------------------------

type Req = { id: number; method: string; params: unknown[] };
const host = (url: string) => new URL(url).hostname;
/**
 * The chain check an endpoint gets once a run before its first blocks (2026-11-11 review), answered
 * here so that a stub counting requests counts the ones it is about; undefined for any other request.
 */
const chainCheck = (init: RequestInit, chainId: number): Response | undefined => {
  const req = JSON.parse(String(init.body)) as Req | Req[];
  return Array.isArray(req) && req.length === 1 && req[0]?.method === "eth_chainId" ? new Response(JSON.stringify([{ jsonrpc: "2.0", id: req[0].id, result: `0x${chainId.toString(16)}` }])) : undefined;
};
/** The answer to the head's request: the chain id (Base's unless given), then the head. */
const headReply = (init: RequestInit, head: number, chainId = 8453): Response => {
  const req = JSON.parse(String(init.body)) as Req[];
  return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: `0x${(r.method === "eth_chainId" ? chainId : head).toString(16)}` }))));
};

test("code reads: what one endpoint leaves unanswered goes to the next, healthiest first, in bounded requests", async () => {
  const sent: Array<[string, number]> = [];
  // BlastAPI rate-limits every other item of a batch; publicnode answers everything.
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req[];
    sent.push([host(url), req.length]);
    const limited = url.includes("blastapi");
    return new Response(JSON.stringify(req.map((r) => (limited && r.id % 2 === 0 ? { jsonrpc: "2.0", id: r.id, error: { code: -32005, message: "rate limited" } } : { jsonrpc: "2.0", id: r.id, result: "0x60" }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:1", { fetchImpl });
  const out = await rpc.call(Array.from({ length: 60 }, (_, i) => ({ method: "eth_getCode", params: [addr(i + 1), "latest"] })));
  assert.equal(out.filter((v) => v === "0x60").length, 60, "no read is lost to a per-item rate limit");
  // The first chunk's holes go to publicnode; the second chunk goes there first (BlastAPI left holes).
  assert.deepEqual(sent, [["eth-mainnet.public.blastapi.io", 50], ["ethereum-rpc.publicnode.com", 25], ["ethereum-rpc.publicnode.com", 10]]);

  // Every endpoint failing: a keyless tier's batch limit is respected, and each endpoint gets a few requests at most.
  const tries: Array<[string, number]> = [];
  const failing = (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req[];
    tries.push([host(url), req.length]);
    if (url.includes("drpc") && req.length <= 3) return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: "0x61" }))));
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "rate limit exceeded" } }), { status: 429 });
  }) as unknown as typeof fetch;
  const partial = await kitWatchRpc("eip155:1", { fetchImpl: failing }).call(Array.from({ length: 20 }, (_, i) => ({ method: "eth_getCode", params: [addr(i + 1), "latest"] })));
  assert.equal(partial.filter((v) => v === "0x61").length, 12, "dRPC fills 4 batches of 3");
  assert.equal(partial.filter((v) => v === undefined).length, 8, "what no endpoint answered stays undefined");
  assert.deepEqual(tries, [["eth-mainnet.public.blastapi.io", 20], ["ethereum-rpc.publicnode.com", 20], ["mainnet.gateway.tenderly.co", 10], ["eth.drpc.org", 3], ["eth.drpc.org", 3], ["eth.drpc.org", 3], ["eth.drpc.org", 3]]);
});

// Three scan endpoints (two that serve no evaluation, then publicnode, which does): the sequences below are exact.
const ETH_SCAN = ["https://eth-mainnet.public.blastapi.io", "https://mainnet.gateway.tenderly.co", "https://ethereum-rpc.publicnode.com"];
test("blocks: batches follow the blocks' JSON size, and each batch is handed over before the next is fetched", async () => {
  const events: string[] = [];
  let pad = "ab".repeat(400_000); // ~800 KB of calldata per block
  let missingOnce = true;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    events.push(`fetch ${req.length}${url.includes("blastapi") ? "" : ` ${host(url)}`}`);
    // The first endpoint once leaves a block out: the batch goes to the next one, whole.
    if (missingOnce && url.includes("blastapi")) {
      missingOnce = false;
      return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: null }))));
    }
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [{ hash: "0x01", from: DEPLOYER, to: addr(1), nonce: "0x5", input: `0x${pad}` }] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:1", { fetchImpl, scanEndpoints: ETH_SCAN });
  const got: number[] = [];
  await rpc.eachBlocks(100, 109, (blocks) => {
    events.push(`hand ${blocks.length}`);
    got.push(...blocks.map((b) => Number.parseInt(b.number, 16)));
  });
  assert.deepEqual(got, Array.from({ length: 10 }, (_, i) => 100 + i), "every block, in order");
  // 2 blocks of ~800 KB fill the 2 MB a request asks for. The incomplete batch is fetched whole from
  // the next endpoint. Batches alternate between the endpoints that serve no evaluation (BlastAPI,
  // Tenderly): publicnode, which serves evaluations, is only the last fallback and is never reached.
  const T_ = "mainnet.gateway.tenderly.co";
  assert.deepEqual(events, ["fetch 2", `fetch 2 ${T_}`, "hand 2", `fetch 2 ${T_}`, "hand 2", "fetch 2", "hand 2", `fetch 2 ${T_}`, "hand 2", "fetch 2", "hand 2"]);
  // Small blocks grow the batch up to the endpoints' limit of 10.
  pad = "";
  events.length = 0;
  assert.equal((await rpc.blocks(200, 219)).length, 20);
  assert.deepEqual(events, [`fetch 2 ${T_}`, "fetch 10", `fetch 8 ${T_}`]);
});

test("blocks: a batch no endpoint serves is split, and stays that small for the run; a single block that fails says why per endpoint", async () => {
  const sizes: number[] = [];
  // Every endpoint refuses a request for more than 2 blocks (too large, or cut off by the timeout).
  const fetchImpl = (async (_url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    sizes.push(req.length);
    if (req.length > 2) return new Response("too large", { status: 413 });
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:1", { fetchImpl, blockBatch: 7, scanEndpoints: ETH_SCAN });
  const got: number[] = [];
  await rpc.eachBlocks(100, 109, (blocks) => void got.push(...blocks.map((b) => Number.parseInt(b.number, 16))));
  assert.deepEqual(got, Array.from({ length: 10 }, (_, i) => 100 + i), "every block, in order");
  assert.deepEqual(sizes, [7, 7, 7, 3, 3, 3, ...Array.from({ length: 10 }, () => 1)], "7 fails on all three endpoints, then 3; single blocks get through, and the batch does not grow back");
  assert.equal(rpc.blockBatchSize(), 1, "the next run starts at the size that worked");

  const down = (async (url: string, init: RequestInit) => chainCheck(init, 1) ?? (url.includes("tenderly") ? new Response("[]") : new Response("busy", { status: 503 }))) as unknown as typeof fetch;
  await assert.rejects(kitWatchRpc("eip155:1", { fetchImpl: down, blockBatch: 1, scanEndpoints: ETH_SCAN }).eachBlocks(100, 100, () => undefined), (err: Error) => {
    assert.match(err.message, /^blocks 100-100 unavailable \(eth-mainnet\.public\.blastapi\.io: HTTP 503; mainnet\.gateway\.tenderly\.co: incomplete; ethereum-rpc\.publicnode\.com: HTTP 503\)$/);
    return true;
  });
});

// --- scan: reads that fail are handed back ------------------------------------------

test("scan: a creation whose code cannot be read is handed back, then evaluated with its original block, transaction and time", async () => {
  const families = indexFamilies({ updated_at: "", families: [KIT] });
  const block: RawBlock = { number: "0x20", timestamp: "0x6400", transactions: [{ hash: "0xc1", from: DEPLOYER, to: null, nonce: "0x0" }] };
  const deps = (call: ScanDeps["call"], now: number): ScanDeps => ({ chain: "eip155:1", call, simulate: noSim, families, delegates: new Map(), now: () => now });
  const first = await scanBlocks([block], deps(unreadable, 2_000_000));
  assert.equal(first.entries.length, 0, "unknown code is never taken for no code");
  assert.equal(first.stats.degraded, 1);
  assert.deepEqual(first.pending, [{ creation: { address: KIT_ADDRESS, deployer: DEPLOYER, tx: "0xc1", block: 0x20 }, t: 0x6400, q: 2_000_000 }]);
  // Still unreadable later: handed back again, with the time it was first queued.
  assert.deepEqual((await rescanPending(first.pending, deps(unreadable, 2_000_060))).pending, first.pending);
  // Read later: the entries an on-time read would have made.
  const later = await rescanPending(first.pending, deps(reading({ [KIT_ADDRESS]: DRAINER }), 2_000_600));
  assert.deepEqual(later.pending, []);
  const merged = mergeEntries(later.entries);
  assert.deepEqual(merged.get(KIT_ADDRESS), { k: "drainer_kit_contract", c: "eip155:1", f: "kit-y", t: 0x6400, b: 0x20, x: "0xc1" });
  assert.deepEqual(merged.get(DEPLOYER), { k: "drainer_kit_deployer", c: "eip155:1", f: "kit-y", t: 0x6400, b: 0x20, x: "0xc1", d: KIT_ADDRESS });
});

test("scan: an authorization whose delegate or authority cannot be read waits, then flags as it would have on time", async () => {
  const dPoison = addr(0xd0);
  const me = signer.address.toLowerCase();
  const families = indexFamilies({ updated_at: "", families: [fam("poisoner-x", "poisoner", kitCode(0x51, 99))] });
  const block: RawBlock = { number: "0x30", timestamp: "0x7000", transactions: [{ hash: "0xa1", from: me, to: dPoison, nonce: "0x0", type: "0x4", authorizationList: [await auth(dPoison)] }] };
  const delegates = new Map<string, DelegateVerdict>();
  const deps = (call: ScanDeps["call"]): ScanDeps => ({ chain: "eip155:1", call, simulate: noSim, families, delegates, now: () => 3_000_000 });
  // The delegate cannot be read: no verdict is cached, and the authorization waits.
  const first = await scanBlocks([block], deps(unreadable));
  assert.equal(delegates.size, 0);
  assert.deepEqual(first.pending.map((p) => [p.authorization?.tx, p.authorization?.block, p.t, p.q]), [["0xa1", 0x30, 0x7000, 3_000_000]]);
  // The delegate reads (a poisoner), the authority does not: the authorization still waits.
  const second = await rescanPending(first.pending, deps(async (reqs) => reqs.map((r) => (r.params[0] === dPoison ? POISONER : undefined))));
  assert.equal(delegates.get(dPoison)?.class, "poisoner");
  assert.deepEqual([second.entries.length, second.pending.length, second.pending[0]?.q], [0, 1, 3_000_000]);
  assert.equal(second.pending[0]?.authorization?.authority, me, "the signer is recovered once and kept with the queued read");
  // Both read: flagged with the original block, transaction and time.
  const third = await rescanPending(second.pending, deps(reading({ [me]: `0xef0100${dPoison.slice(2)}` })));
  assert.deepEqual(mergeEntries(third.entries).get(me), { k: "poisoner_delegation", c: "eip155:1", f: "poisoner-x", t: 0x7000, b: 0x30, x: "0xa1", d: dPoison });
  assert.deepEqual(third.pending, []);

  // A new delegate whose authorities cannot be read for its probe waits too, and is probed later.
  const dFwd = addr(0xd2);
  const fwdCode = `0x6080604052${"63aabbccdd15".repeat(20)}00`;
  const fwdBlock: RawBlock = { number: "0x31", timestamp: "0x7010", transactions: [{ hash: "0xa2", from: me, to: dFwd, nonce: "0x1", type: "0x4", authorizationList: [await auth(dFwd)] }] };
  const unprobed = await scanBlocks([fwdBlock], { ...deps(async (reqs) => reqs.map((r) => (r.params[0] === dFwd ? fwdCode : undefined))), simulate: forwarding });
  assert.equal(delegates.get(dFwd)?.class, "unprobed");
  assert.equal(unprobed.pending.length, 1);
  const probed = await rescanPending(unprobed.pending, { ...deps(reading({ [me]: `0xef0100${dFwd.slice(2)}` })), simulate: forwarding });
  assert.equal(delegates.get(dFwd)?.class, "forwarder");
  assert.deepEqual(mergeEntries(probed.entries).get(me), { k: "forwarding_delegation", c: "eip155:1", f: delegates.get(dFwd)?.family, t: 0x7010, b: 0x31, x: "0xa2", d: dFwd });
});

// --- cron: the queue, the anchor, the KV budget ---------------------------------------

/** An in-memory KV that counts operations as Workers KV does: a bulk read of up to 100 keys is one. */
function memoryKv(): KVNamespace & { data: Map<string, string>; puts: string[]; reads: number } {
  const data = new Map<string, string>();
  const puts: string[] = [];
  const kv = {
    data,
    puts,
    reads: 0,
    get: (async (key: string | string[]) => {
      kv.reads++;
      if (!Array.isArray(key)) return data.get(key) ?? null;
      assert.ok(key.length <= 100, "a bulk read takes at most 100 keys");
      return new Map(key.map((k) => [k, data.get(k) ?? null]));
    }) as KVNamespace["get"],
    put: async (key: string, value: string) => {
      puts.push(key);
      data.set(key, value);
    },
  };
  return kv;
}

// The chain each scan endpoint serves, as its eth_chainId names it.
const CHAIN_OF_URL = new Map(Object.entries(SCAN_ENDPOINTS).flatMap(([chain, urls]) => (urls ?? []).map((url) => [url, Number(chain.slice(chain.indexOf(":") + 1))] as const)));

/** One JSON-RPC stub for every endpoint of both chains, each naming its own chain unless `chainId` says otherwise; `code` answers eth_getCode (undefined: rate-limited). */
function chainStub(opts: { head?: number; blocks?: Record<number, RawBlock["transactions"]>; code?: (address: string) => string | undefined; log?: string[]; missing?: (block: number) => boolean; chainId?: number }): typeof fetch {
  return (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req | Req[];
    const chainId = opts.chainId ?? CHAIN_OF_URL.get(url);
    const answer = (r: Req) => {
      opts.log?.push(r.method === "eth_getCode" ? `code ${String(r.params[0])}` : r.method);
      if (r.method === "eth_blockNumber") return { jsonrpc: "2.0", id: r.id, result: `0x${(opts.head ?? 0x200).toString(16)}` };
      if (r.method === "eth_chainId" && chainId !== undefined) return { jsonrpc: "2.0", id: r.id, result: `0x${chainId.toString(16)}` };
      if (r.method === "eth_getBlockByNumber") {
        const n = Number.parseInt(r.params[0] as string, 16);
        if (opts.missing?.(n)) return { jsonrpc: "2.0", id: r.id, result: null };
        return { jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x6400", transactions: opts.blocks?.[n] ?? [] } };
      }
      if (r.method === "eth_getCode") {
        const code = opts.code?.(String(r.params[0]).toLowerCase());
        return code === undefined ? { jsonrpc: "2.0", id: r.id, error: { code: -32005, message: "rate limited" } } : { jsonrpc: "2.0", id: r.id, result: code };
      }
      return { jsonrpc: "2.0", id: r.id, result: null };
    };
    return new Response(JSON.stringify(Array.isArray(req) ? req.map(answer) : answer(req)));
  }) as unknown as typeof fetch;
}

function seeded(): ReturnType<typeof memoryKv> {
  const kv = memoryKv();
  kv.data.set(KW.registry, JSON.stringify({ updated_at: "2026-10-02", families: [KIT] }));
  kv.data.set(KW.cursor("eip155:1"), "99");
  // Base: the stubs' head 0x200 (512) less 100 confirmations leaves three blocks, 410 to 412.
  kv.data.set(KW.cursor("eip155:8453"), "409");
  return kv;
}
const kitCreation = { 100: [{ hash: "0xc1", from: DEPLOYER, to: null, nonce: "0x0" }] };

test("cron: a read that still fails is queued (one KV write), signed as pending, and re-read first on the next run", async () => {
  const kv = seeded();
  const down = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ blocks: kitCreation, code: (a) => (a === KIT_ADDRESS ? undefined : "0x") }), now: T })) as KitWatchStats;
  const eth = down.chains["eip155:1"] as ChainStats;
  assert.deepEqual([eth.cursor, eth.pending, eth.degraded], [114, 1, 1], "the cursor moves on; the read waits in the queue");
  assert.equal(kv.data.has(KW.address(KIT_ADDRESS)), false);
  assert.deepEqual(kv.puts.filter((k) => k.startsWith("kw:pending:")), [KW.pending("eip155:1")], "one write for the queue, none per address");
  // The coverage clock does not claim complete coverage while the read waits (it is pending, not a hole).
  assert.deepEqual(coverageOf(down), { complete_through: { "eip155:1": 114, "eip155:8453": 412 }, pending: { "eip155:1": 1 }, unbroken_since: { "eip155:1": 100, "eip155:8453": 410 } });

  const log: string[] = [];
  const up = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ blocks: kitCreation, code: (a) => (a === KIT_ADDRESS ? DRAINER : "0x"), log }), now: T + 60_000 })) as KitWatchStats;
  const entry = JSON.parse(kv.data.get(KW.address(KIT_ADDRESS)) as string) as WatchEntry;
  assert.deepEqual([entry.k, entry.b, entry.x, entry.t], ["drainer_kit_contract", 100, "0xc1", 0x6400], "evaluated with its original block");
  assert.deepEqual([up.chains["eip155:1"]?.pending, up.chains["eip155:1"]?.recovered], [0, 1]);
  assert.ok(log.indexOf(`code ${KIT_ADDRESS}`) >= 0 && log.indexOf(`code ${KIT_ADDRESS}`) < log.indexOf("eth_getBlockByNumber"), "queued reads come before new work");
  assert.equal(coverageOf(up).pending, undefined);
  assert.equal(kv.data.get(KW.pending("eip155:1")), "[]");
});

test("cron: the queue is bounded; a read a day old or pushed out is abandoned and counted as a hole; /status marks the chain degraded", async () => {
  const kv = seeded();
  const nowS = T / 1000;
  const queued = (i: number, q: number): PendingRead => ({ creation: { address: addr(0x10000 + i), deployer: addr(0x20000 + i), tx: `0x${i.toString(16)}`, block: 90 }, t: 0x6000, q });
  // 30 reads more than a day old, the rest of a full queue recent; the new blocks bring 50 more, none readable.
  kv.data.set(KW.pending("eip155:1"), JSON.stringify([...Array.from({ length: 30 }, (_, i) => queued(i, nowS - 90_000)), ...Array.from({ length: PENDING_MAX - 30 }, (_, i) => queued(100 + i, nowS - 600 + (i % 60)))]));
  const blocks = { 100: Array.from({ length: 50 }, (_, i) => ({ hash: `0xb${i}`, from: addr(0x30000 + i), to: null, nonce: "0x0" })) };
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ blocks, code: () => undefined }), now: T })) as KitWatchStats;
  const eth = st.chains["eip155:1"] as ChainStats;
  assert.deepEqual([eth.pending, eth.abandoned, eth.degraded], [PENDING_MAX, 50, 50], "30 expired and 20 pushed out of a full queue");
  assert.equal((JSON.parse(kv.data.get(KW.pending("eip155:1")) as string) as PendingRead[]).length, PENDING_MAX);
  assert.equal(kv.puts.filter((k) => k.startsWith("kw:pending:")).length, 1, "one queue write however many reads failed");
  const coverage = coverageOf(st);
  assert.deepEqual([coverage.gaps, coverage.pending], [{ "eip155:1": 50 }, { "eip155:1": PENDING_MAX }]);

  const view = kitWatchStatus({ ...st, updated_at: new Date(T).toISOString() }, T + 5_000) as { status: string; chains: Record<string, Record<string, unknown>> };
  assert.equal(view.status, "degraded");
  const e = (view.chains["eip155:1"] ?? {}) as Record<string, unknown>;
  assert.deepEqual([e.status, e.pending_reads, e.gaps, e.abandoned_reads, e.degraded_reads], ["degraded", PENDING_MAX, 50, 50, 50]);
  assert.deepEqual([view.chains["eip155:8453"]?.status, view.chains["eip155:8453"]?.pending_reads], ["ok", 0]);
  assert.equal(JSON.stringify(view).includes(addr(0x10000 + 100).slice(2)), false, "aggregates only: no address in /status");
});

test("cron: every skipped range is counted, past the last 10 the stats keep", async () => {
  const kv = seeded();
  const ranges = Array.from({ length: 10 }, (_, i) => ({ from: i * 10, to: i * 10 + 5, at: "" }));
  const eth: ChainStats = { cursor: 1000, head: 1000, last_run: "", scanned_blocks: 1, flagged: {}, delegates: 0, gaps: ranges, gaps_total: 12, coverage_v: COVERAGE_V, unbroken_since: 900 };
  kv.data.set(KW.stats, JSON.stringify({ updated_at: "", chains: { "eip155:1": eth } }));
  kv.data.set(KW.cursor("eip155:8453"), String(0x10000 - 20));
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head: 0x10000 }), now: T })) as KitWatchStats;
  assert.deepEqual([st.chains["eip155:1"]?.gaps.length, st.chains["eip155:1"]?.gaps_total], [10, 13]);
  assert.deepEqual(coverageOf(st).gaps, { "eip155:1": 13 }, "the signed count is the real one, not the list's length");
  // Unbroken coverage restarts after the skipped range.
  assert.equal(st.chains["eip155:1"]?.unbroken_since, 0x10000 - 2 - 1800 + 1);
});

test("cron: watch-entry writes stay within a daily budget shared by both chains; when it is tight, the most severe kinds go first", async () => {
  const run = async (baseWritesToday: number, day = "2026-10-02") => {
    const kv = seeded();
    const base: ChainStats = { cursor: 499, head: 502, last_run: "", scanned_blocks: 0, flagged: {}, delegates: 0, gaps: [], day, writes_today: baseWritesToday };
    kv.data.set(KW.stats, JSON.stringify({ updated_at: "", chains: { "eip155:8453": base } }));
    const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ blocks: kitCreation, code: (a) => (a === KIT_ADDRESS ? DRAINER : "0x") }), now: T })) as KitWatchStats;
    return { kv, eth: st.chains["eip155:1"] as ChainStats };
  };
  // Room in the budget: the kit contract and its deployer are both written.
  const roomy = await run(0);
  assert.deepEqual([roomy.kv.data.has(KW.address(KIT_ADDRESS)), roomy.kv.data.has(KW.address(DEPLOYER)), roomy.eth.writes_today, roomy.eth.dropped_today], [true, true, 2, 0]);
  // The other chain has spent all but the reserve: only the most severe kind (the contract) is written.
  const tight = await run(DAILY_WRITE_BUDGET - 5_000);
  assert.deepEqual([tight.kv.data.has(KW.address(KIT_ADDRESS)), tight.kv.data.has(KW.address(DEPLOYER)), tight.eth.writes_today, tight.eth.dropped_today], [true, false, 1, 1]);
  // Spent: nothing more today. Yesterday's writes do not count.
  const spent = await run(DAILY_WRITE_BUDGET);
  assert.deepEqual([spent.kv.data.has(KW.address(KIT_ADDRESS)), spent.eth.writes_today, spent.eth.dropped_today], [false, 0, 2]);
  // An entry the caps leave out is a hole: counted, and unbroken coverage restarts after its block.
  assert.deepEqual([roomy.eth.gaps_total, roomy.eth.unbroken_since], [0, 100]);
  assert.deepEqual([tight.eth.gaps_total, tight.eth.unbroken_since], [1, 101]);
  assert.deepEqual([spent.eth.gaps_total, spent.eth.unbroken_since], [2, 101]);
  assert.equal((await run(DAILY_WRITE_BUDGET, "2026-10-01")).eth.writes_today, 2);
  // /status: the day's counts per chain; a new UTC day starts at zero.
  type View = { chains: Record<string, Record<string, unknown>> };
  const today = kitWatchStatus({ updated_at: new Date(T).toISOString(), chains: { "eip155:1": tight.eth } }, T + 1_000) as View;
  assert.deepEqual([today.chains["eip155:1"]?.writes_today, today.chains["eip155:1"]?.dropped_today, today.chains["eip155:1"]?.status], [1, 1, "ok"]);
  const tomorrow = kitWatchStatus({ updated_at: new Date(T + 86_400_000).toISOString(), chains: { "eip155:1": tight.eth } }, T + 86_400_000) as View;
  assert.deepEqual([tomorrow.chains["eip155:1"]?.writes_today, tomorrow.chains["eip155:1"]?.dropped_today], [0, 0]);
});

// --- provider 0.6.4: the lease, the block batch, honest coverage, the authorization key ---

test("cron lease: held for the whole run, so a concurrent run skips; released by the run's last write, after a throw too; a dead run's lease lapses", async () => {
  const kv = seeded();
  const stub = chainStub({});
  let open!: () => void;
  const gate = new Promise<void>((resolve) => (open = resolve));
  const gated = (async (url: string, init: RequestInit) => {
    await gate;
    return stub(url, init);
  }) as unknown as typeof fetch;
  const first = runKitWatch({ RATE: kv }, { fetchImpl: gated, now: T });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(kv.data.get(KW.lease), String(T), "the lease is taken before any RPC");
  // 90 s later the first run is still going (a cron placed far from its RPCs): the second one skips.
  assert.equal(await runKitWatch({ RATE: kv }, { fetchImpl: stub, now: T + 90_000 }), null);
  open();
  const done = (await first) as KitWatchStats;
  assert.equal(done.lease_released, T, "released by the stats it writes last");
  assert.ok(await runKitWatch({ RATE: kv }, { fetchImpl: stub, now: T + 95_000 }), "a finished run's lease is free at once");

  // A throw after the lease is taken still releases it.
  const broken = seeded();
  broken.data.set(KW.learned, "{}");
  await assert.rejects(runKitWatch({ RATE: broken }, { fetchImpl: stub, now: T }));
  assert.equal((JSON.parse(broken.data.get(KW.stats) as string) as KitWatchStats).lease_released, T);
  broken.data.set(KW.learned, "[]");
  assert.ok(await runKitWatch({ RATE: broken }, { fetchImpl: stub, now: T + 1_000 }));

  // A run that died holds its lease until it lapses.
  const dead = seeded();
  dead.data.set(KW.lease, String(T - 60_000));
  assert.equal(await runKitWatch({ RATE: dead }, { fetchImpl: stub, now: T }), null);
  assert.ok(await runKitWatch({ RATE: dead }, { fetchImpl: stub, now: T - 60_000 + LEASE_MS }));
});

test("cron: each chain's block batch carries over to its next run (no extra KV write)", async () => {
  const kv = seeded();
  const sizes: number[] = [];
  const stub = chainStub({});
  const logging = (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req | Req[];
    if (Array.isArray(req) && req[0]?.method === "eth_getBlockByNumber") sizes.push(req.length);
    return stub(url, init);
  }) as unknown as typeof fetch;
  const first = (await runKitWatch({ RATE: kv }, { fetchImpl: logging, now: T })) as KitWatchStats;
  assert.equal(sizes[0], 2, "a first run starts small");
  assert.equal(first.chains["eip155:1"]?.block_batch, 10, "small blocks grow the batch to the endpoints' limit");
  const writes = kv.puts.length;
  sizes.length = 0;
  await runKitWatch({ RATE: kv }, { fetchImpl: logging, now: T + 60_000 });
  assert.equal(sizes[0], 10, "the next run starts where the last one left off");
  assert.equal(kv.puts.length - writes, writes, "the same writes per run as before");
});

test("coverage: stats from before 0.6.4 are migrated once: the reads dropped before 0.6.2 are holes, and unbroken coverage starts with the new code", async () => {
  const kv = seeded();
  const old: ChainStats = { cursor: 1000, head: 1002, last_run: "", scanned_blocks: 5000, flagged: {}, delegates: 0, gaps: [], gaps_total: 0, degraded: 9_884 };
  kv.data.set(KW.stats, JSON.stringify({ updated_at: "", chains: { "eip155:1": old } }));
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head: 1010 }), now: T })) as KitWatchStats;
  const eth = st.chains["eip155:1"] as ChainStats;
  assert.deepEqual([eth.gaps_total, eth.unbroken_since, eth.coverage_v], [LEGACY_DROPPED_READS["eip155:1"], 1001, COVERAGE_V]);
  // A chain with no earlier stats has no legacy holes; its coverage starts with its first block.
  assert.deepEqual([st.chains["eip155:8453"]?.gaps_total, st.chains["eip155:8453"]?.unbroken_since], [0, 410]);
  assert.deepEqual(coverageOf(st), { complete_through: { "eip155:1": 1008, "eip155:8453": 910 }, gaps: { "eip155:1": 9_884 }, unbroken_since: { "eip155:1": 1001, "eip155:8453": 410 } });
  // Once only.
  const again = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head: 1010 }), now: T + 60_000 })) as KitWatchStats;
  assert.deepEqual([again.chains["eip155:1"]?.gaps_total, again.chains["eip155:1"]?.unbroken_since], [9_884, 1001]);
  // /status states where unbroken coverage starts.
  const view = kitWatchStatus(again, Date.parse(again.updated_at)) as { chains: Record<string, Record<string, unknown>> };
  assert.equal(view.chains["eip155:1"]?.unbroken_since, 1001);
});

test("coverage: a queued read abandoned after a day is a hole, and unbroken coverage restarts after its block", async () => {
  const kv = seeded();
  const nowS = T / 1000;
  const eth: ChainStats = { cursor: 99, head: 101, last_run: "", scanned_blocks: 50, flagged: {}, delegates: 0, gaps: [], gaps_total: 0, unbroken_since: 50, coverage_v: COVERAGE_V };
  kv.data.set(KW.stats, JSON.stringify({ updated_at: "", chains: { "eip155:1": eth } }));
  const stale: PendingRead = { creation: { address: addr(0x31), deployer: addr(0x32), tx: "0x31", block: 95 }, t: 0x6000, q: nowS - 90_000 };
  kv.data.set(KW.pending("eip155:1"), JSON.stringify([stale]));
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({}), now: T })) as KitWatchStats;
  assert.deepEqual([st.chains["eip155:1"]?.gaps_total, st.chains["eip155:1"]?.abandoned, st.chains["eip155:1"]?.unbroken_since], [1, 1, 96]);
});

test("scan: past the per-scan bound authorizations are counted as holes; a settled delegate's are only counted, and never reach it", async () => {
  const delegate = addr(0x500);
  const tuples = (d: string, n: number, salt = 1): RawAuthorization[] => Array.from({ length: n }, (_, i) => ({ chainId: "0x1", address: d, nonce: `0x${i.toString(16)}`, yParity: "0x0", r: `0x${(i + salt).toString(16).padStart(64, "0")}`, s: `0x${"11".repeat(32)}` }));
  const blockWith = (list: RawAuthorization[]): RawBlock => ({ number: "0x40", timestamp: "0x7000", transactions: [{ hash: "0xf1", from: addr(0x501), to: addr(0x501), nonce: "0x0", type: "0x4", authorizationList: list }] });
  const act = addBlocks(newActivity(), [blockWith(tuples(delegate, MAX_AUTHORIZATIONS_PER_SCAN + 1))], "eip155:1");
  assert.deepEqual([act.authorizations.length, act.dropped, act.droppedBlock], [MAX_AUTHORIZATIONS_PER_SCAN, 1, 0x40]);
  const res = await scanActivity(act, { chain: "eip155:1", call: reading({ [delegate]: "0x" }), simulate: noSim, families: indexFamilies(null), delegates: new Map(), now: () => 1 });
  assert.deepEqual(res.holes, { count: 1, block: 0x40 });

  // A benign batch flood (a delegate judged not a threat, no re-probe due) and revocations: counted,
  // never kept, so they leave no hole and crowd out nothing.
  const benign = addr(0x502);
  const nowS = 10_000_000;
  const verdicts = (v: DelegateVerdict) => new Map<string, DelegateVerdict>([[benign, v]]);
  const flood = [...tuples(benign, 2 * MAX_AUTHORIZATIONS_PER_SCAN, 7), ...tuples("0x0000000000000000000000000000000000000000", 3, 9_000_000), ...tuples(delegate, 2, 9_500_000)];
  const quiet = addBlocks(newActivity(), [blockWith(flood)], "eip155:1", settledDelegates(verdicts({ class: "not_forwarding", at: nowS - 60, probes: 1 }), nowS));
  assert.deepEqual([quiet.authorizations.length, quiet.settled, quiet.dropped], [2, 2 * MAX_AUTHORIZATIONS_PER_SCAN + 3, 0]);
  // A re-probe due (6 h after the last, fewer than 3 probes): its authorizations are kept for it.
  assert.equal(settledDelegates(verdicts({ class: "not_forwarding", at: nowS - 7 * 3600, probes: 1 }), nowS)(benign), false);
  assert.equal(settledDelegates(verdicts({ class: "not_forwarding", at: nowS - 7 * 3600, probes: 3 }), nowS)(benign), true, "probed enough");
  assert.equal(settledDelegates(verdicts({ class: "unprobed", at: nowS }), nowS)(benign), false, "an unprobed delegate is never settled");
  assert.equal(settledDelegates(verdicts({ class: "forwarder", family: "fwd-x", at: nowS, bytes: 100, code_kind: "tiny" }), nowS)(benign), false, "a threat never is");
});

test("scan: a decoy reusing a real authorization's (r, s) for another delegate does not hide the real delegation (security review M2)", async () => {
  const dSweep = addr(0xd5);
  const dDecoy = addr(0xd6);
  const me = signer.address.toLowerCase();
  const families = indexFamilies({ updated_at: "", families: [fam("sweeper-z", "sweeper", kitCode(0x52, 97))] });
  const real = await auth(dSweep);
  const decoy: RawAuthorization = { ...real, address: dDecoy };
  const block: RawBlock = { number: "0x50", timestamp: "0x7100", transactions: [{ hash: "0xe1", from: addr(0x777), to: addr(0x777), nonce: "0x0", type: "0x4", authorizationList: [decoy, real] }] };
  const call = reading({ [dSweep]: kitCode(0x5a, 5), [dDecoy]: "0x", [me]: `0xef0100${dSweep.slice(2)}` });
  const res = await scanBlocks([block], { chain: "eip155:1", call, simulate: noSim, families, delegates: new Map(), now: () => 1 });
  assert.deepEqual(mergeEntries(res.entries).get(me), { k: "sweeper_delegation", c: "eip155:1", f: "sweeper-z", t: 0x7100, b: 0x50, x: "0xe1", d: dSweep }, "the victim is flagged");
  // The same tuple repeated is still one authorization.
  const replay: RawBlock = { ...block, transactions: [{ hash: "0xe2", from: addr(0x777), to: addr(0x777), nonce: "0x1", type: "0x4", authorizationList: [real, { ...real, nonce: "0x00", yParity: "0x00" }] }] };
  assert.equal(addBlocks(newActivity(), [replay], "eip155:1").authorizations.length, 1);
});

test("scan: a delegate that could not be probed (budget spent, simulation down) leaves its authorizations queued with their first queue time", async () => {
  const dFwd = addr(0xd7);
  const me = signer.address.toLowerCase();
  const fwdCode = `0x6080604052${"63aabbccdd17".repeat(20)}00`;
  const block: RawBlock = { number: "0x60", timestamp: "0x7200", transactions: [{ hash: "0xe3", from: me, to: dFwd, nonce: "0x2", type: "0x4", authorizationList: [await auth(dFwd)] }] };
  const delegates = new Map<string, DelegateVerdict>();
  const deps = (simulate: SimulateCall, maxProbes: number, now: number): ScanDeps => ({ chain: "eip155:1", call: reading({ [dFwd]: fwdCode, [me]: `0xef0100${dFwd.slice(2)}` }), simulate, families: indexFamilies(null), delegates, maxProbes, now: () => now });
  const noBudget = await scanBlocks([block], deps(forwarding, 0, 4_000_000));
  assert.equal(delegates.get(dFwd)?.class, "unprobed");
  assert.deepEqual([noBudget.pending.length, noBudget.stats.deferred], [1, 1], "not dropped: it waits for a probe");
  const down = await rescanPending(noBudget.pending, deps(noSim, 6, 4_000_060));
  assert.deepEqual([down.pending.length, down.pending[0]?.q, down.entries.length], [1, 4_000_000, 0], "simulation down: still waiting, with its first queue time");
  const up = await rescanPending(down.pending, deps(forwarding, 6, 4_000_120));
  assert.deepEqual([up.pending.length, mergeEntries(up.entries).get(me)?.k], [0, "forwarding_delegation"]);
});

test("scan: past the run's evaluation budget, a threat's authorizations wait for a later run instead of being dropped", async () => {
  const dPoison = addr(0xd8);
  const me = signer.address.toLowerCase();
  const families = indexFamilies({ updated_at: "", families: [fam("poisoner-y", "poisoner", kitCode(0x53, 96))] });
  const list = await Promise.all(Array.from({ length: 101 }, async (_, nonce) => {
    const a = await signer.signAuthorization({ address: dPoison as `0x${string}`, chainId: 1, nonce });
    return { chainId: "0x1", address: dPoison, nonce: `0x${nonce.toString(16)}`, yParity: `0x${(a.yParity ?? 0).toString(16)}`, r: a.r, s: a.s } as RawAuthorization;
  }));
  const block: RawBlock = { number: "0x70", timestamp: "0x7300", transactions: [{ hash: "0xe4", from: me, to: me, nonce: "0x3", type: "0x4", authorizationList: list }] };
  const budget = { evaluations: 100 };
  const deps: ScanDeps = { chain: "eip155:1", call: reading({ [dPoison]: kitCode(0x5b, 6), [me]: `0xef0100${dPoison.slice(2)}` }), simulate: noSim, families, delegates: new Map(), now: () => 5_000_000, budget };
  const first = await scanBlocks([block], deps);
  assert.equal(mergeEntries(first.entries).get(me)?.k, "poisoner_delegation");
  assert.deepEqual([first.pending.length, first.stats.deferred, budget.evaluations], [1, 1, 0], "the 101st waits, it is not dropped");
  // The budget is the run's: another scan in the same run evaluates nothing more.
  const sameRun = await rescanPending(first.pending, deps);
  assert.deepEqual([sameRun.pending.length, sameRun.entries.length, sameRun.pending[0]?.q], [1, 0, first.pending[0]?.q]);
  // The next run has a budget of its own.
  const later = await rescanPending(sameRun.pending, { ...deps, budget: { evaluations: 100 } });
  assert.deepEqual([later.pending.length, mergeEntries(later.entries).get(me)?.k], [0, "poisoner_delegation"]);
});

test("cron: a flood of delegations to a threat is worked off at the chain's budget, the rest queued, with no hole and bounded KV operations", async () => {
  const kv = memoryKv();
  kv.data.set(KW.registry, JSON.stringify({ updated_at: "2026-10-15", families: [KIT, fam("poisoner-q", "poisoner", POISONER)] }));
  kv.data.set(KW.cursor("eip155:1"), "99");
  kv.data.set(KW.cursor("eip155:8453"), "499");
  const dPoison = addr(0xd0d);
  // 700 look-alikes, each delegating to the poisoner in one batch transaction.
  const keys = Array.from({ length: 700 }, (_, i) => privateKeyToAccount(`0x${(i + 1).toString(16).padStart(64, "0")}`));
  const list = await Promise.all(keys.map(async (k) => {
    const a = await k.signAuthorization({ address: dPoison as `0x${string}`, chainId: 1, nonce: 0 });
    return { chainId: "0x1", address: dPoison, nonce: "0x0", yParity: `0x${(a.yParity ?? 0).toString(16)}`, r: a.r, s: a.s } as RawAuthorization;
  }));
  const authorities = new Set(keys.map((k) => k.address.toLowerCase()));
  // 100 of them were flagged before: they need no write, and do not count against the cap.
  for (const k of keys.slice(0, 100)) kv.data.set(KW.address(k.address.toLowerCase()), JSON.stringify({ k: "poisoner_delegation", c: "eip155:1", f: "poisoner-q", t: 1, d: dPoison }));
  const stub = chainStub({ blocks: { 100: [{ hash: "0xf00d", from: addr(0x9), to: addr(0x9), nonce: "0x0", type: "0x4", authorizationList: list }] }, code: (a) => (a === dPoison ? POISONER : authorities.has(a) ? `0xef0100${dPoison.slice(2)}` : "0x") });
  const flaggedNow = () => keys.filter((k) => kv.data.has(KW.address(k.address.toLowerCase()))).length;

  const first = (await runKitWatch({ RATE: kv }, { fetchImpl: stub, now: T })) as KitWatchStats;
  const eth = first.chains["eip155:1"] as ChainStats;
  // Ethereum's budget is 400 evaluations: 100 already flagged + 300 new; 300 wait in the queue.
  assert.deepEqual([flaggedNow(), eth.writes_today, eth.pending, eth.gaps_total ?? 0], [400, 300, 300, 0]);
  assert.ok(kv.reads + kv.puts.length < 600, `KV operations in the run: ${kv.reads + kv.puts.length}`);

  const second = (await runKitWatch({ RATE: kv }, { fetchImpl: stub, now: T + 60_000 })) as KitWatchStats;
  const eth2 = second.chains["eip155:1"] as ChainStats;
  assert.deepEqual([flaggedNow(), eth2.writes_today, eth2.pending, eth2.gaps_total ?? 0, eth2.flagged.poisoner_delegation], [700, 600, 0, 0, 600]);
  assert.equal(coverageOf(second).gaps, undefined, "no hole: the flood was worked off, not dropped");
});

test("cron: a queued read the run could not evaluate is not counted as recovered", async () => {
  const kv = seeded();
  const nowS = T / 1000;
  const dFwd = addr(0xd9);
  const me = signer.address.toLowerCase();
  kv.data.set(KW.delegates("eip155:1"), JSON.stringify({ [dFwd]: { class: "unprobed", at: nowS - 100, bytes: 120, code_kind: "tiny" } }));
  const queued: PendingRead = { authorization: { delegate: dFwd, tx: "0xe5", block: 95, raw: await auth(dFwd) }, t: 0x6000, q: nowS - 100 };
  kv.data.set(KW.pending("eip155:1"), JSON.stringify([queued]));
  // The chain stub answers no simulation: the delegate cannot be probed this run.
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ code: (a) => (a === me ? `0xef0100${dFwd.slice(2)}` : "0x") }), now: T })) as KitWatchStats;
  assert.deepEqual([st.chains["eip155:1"]?.recovered, st.chains["eip155:1"]?.pending], [0, 1]);
});

test("cron: the queue is retried by cost: at most 100 reads a run, a threat's authorizations within the budget, and settled delegates' at no cost", async () => {
  const kv = seeded();
  const nowS = T / 1000;
  const dSettled = addr(0xa51);
  const dThreat = addr(0xa52);
  const me = signer.address.toLowerCase();
  kv.data.set(KW.delegates("eip155:1"), JSON.stringify({ [dSettled]: { class: "not_forwarding", at: nowS - 60, probes: 3 }, [dThreat]: { class: "poisoner", family: "poisoner-r", at: nowS - 60 } }));
  const creation = (i: number): PendingRead => ({ creation: { address: addr(0x40000 + i), deployer: addr(0x50000 + i), tx: `0x${i.toString(16)}`, block: 95 }, t: 0x6000, q: nowS - 300 });
  const authorization = async (delegate: string, nonce: number): Promise<PendingRead> => {
    const a = await signer.signAuthorization({ address: delegate as `0x${string}`, chainId: 1, nonce });
    return { authorization: { delegate, tx: `0xa${nonce}`, block: 96, raw: { chainId: "0x1", address: delegate, nonce: `0x${nonce.toString(16)}`, yParity: `0x${(a.yParity ?? 0).toString(16)}`, r: a.r, s: a.s } }, t: 0x6000, q: nowS - 200 };
  };
  const queue = [...Array.from({ length: 150 }, (_, i) => creation(i)), ...(await Promise.all(Array.from({ length: 10 }, (_, i) => authorization(dSettled, i)))), ...(await Promise.all(Array.from({ length: 5 }, (_, i) => authorization(dThreat, 20 + i))))];
  kv.data.set(KW.pending("eip155:1"), JSON.stringify(queue));
  const log: string[] = [];
  // The creations' code still cannot be read (an outage); the poisoner's look-alike is delegated to it.
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ code: (a) => (a === me ? `0xef0100${dThreat.slice(2)}` : a.startsWith("0x00000000000000000000000000000000000") ? undefined : "0x"), log }), now: T })) as KitWatchStats;
  // Distinct addresses: the RPC layer asks each endpoint in turn for what the last one left unanswered.
  const creationReads = new Set(log.filter((l) => l.startsWith("code 0x000000000000000000000000000000000004"))).size;
  assert.equal(creationReads, 100, "100 queued reads retried, not 150");
  assert.equal(JSON.parse(kv.data.get(KW.address(me)) as string).k, "poisoner_delegation", "the threat's authorizations were evaluated");
  assert.deepEqual([st.chains["eip155:1"]?.pending, st.chains["eip155:1"]?.recovered, st.chains["eip155:1"]?.abandoned ?? 0], [150, 15, 0], "the settled delegate's 10 cost nothing; the 150 reads wait");
});

test("cron: a segment whose blocks no endpoint serves ends the run's scan there: earlier segments are kept, the next run resumes, nothing is skipped", async () => {
  const kv = seeded();
  // Base: cursor 409, head 800 − 100 confirmations, in segments of 100 blocks; blocks from 640 on cannot be fetched this run.
  const stuck = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head: 800, missing: (n) => n >= 640 && n < 1000 }), now: T })) as KitWatchStats;
  const base = stuck.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([base.cursor, base.gaps_total ?? 0], [609, 0], "two segments kept, no hole");
  // Every endpoint was asked; the two that serve evaluations last.
  assert.match(base.error ?? "", /^Error: blocks 640-640 unavailable \((?:[a-z0-9.-]+: incomplete; ){7}mainnet\.base\.org: incomplete; base-rpc\.publicnode\.com: incomplete\)$/);
  assert.equal(stuck.chains["eip155:1"]?.error, undefined, "the other chain is untouched");
  assert.equal(coverageOf(stuck).complete_through["eip155:8453"], 609);
  const view = kitWatchStatus(stuck, Date.parse(stuck.updated_at)) as { chains: Record<string, Record<string, unknown>> };
  assert.equal(view.chains["eip155:8453"]?.status, "error");

  const resumed = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head: 800 }), now: T + 60_000 })) as KitWatchStats;
  const base2 = resumed.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([base2.cursor, base2.error, base2.gaps_total ?? 0, base2.scanned_blocks], [700, undefined, 0, 291], "resumed at 610: every block from 410 to 700 scanned once");
});

test("blocks: an endpoint that answers 429 is not asked again in the run; when all are limited the fetch fails at once", async () => {
  const asked: string[] = [];
  const limiting = new Set(["blastapi"]);
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    asked.push(host(url));
    if ([...limiting].some((name) => url.includes(name))) return new Response("slow down", { status: 429 });
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:1", { fetchImpl, blockBatch: 1, scanEndpoints: ETH_SCAN });
  await rpc.eachBlocks(100, 103, () => undefined);
  // Block 100 alone, then 101-103 in one batch (small blocks grow it): BlastAPI is asked once.
  assert.deepEqual(asked, ["eth-mainnet.public.blastapi.io", "mainnet.gateway.tenderly.co", "mainnet.gateway.tenderly.co"]);
  asked.length = 0;
  limiting.add("tenderly").add("publicnode");
  const batch = rpc.blockBatchSize();
  await assert.rejects(rpc.eachBlocks(104, 110, () => undefined), /^Error: blocks 104-110 unavailable \(mainnet\.gateway\.tenderly\.co: HTTP 429; eth-mainnet\.public\.blastapi\.io: HTTP 429 earlier in this run; ethereum-rpc\.publicnode\.com: HTTP 429\)$/);
  assert.deepEqual(asked, ["mainnet.gateway.tenderly.co", "ethereum-rpc.publicnode.com"], "nothing more for BlastAPI, and no smaller retries");
  assert.equal(rpc.blockBatchSize(), batch, "a rate limit does not shrink the batch");
});

test("head: the higher of two endpoints' answers, so one that stopped following the chain holds no run back", async () => {
  // 2026-11-08 review: since each run's rotation starts at the minute, the head came from a different
  // endpoint each minute, and one stuck behind the chain (1rpc.io's Base endpoint on 2026-11-05) made
  // one run in five scan nothing while its lag read 0.
  const heads: Record<string, number | "down"> = { "base.rpc.blxrbdn.com": 0x100 };
  const asked: string[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    asked.push(host(url));
    const answer = heads[host(url)] ?? 0x180;
    if (answer === "down") return new Response("unavailable", { status: 503 });
    return headReply(init, answer);
  }) as unknown as typeof fetch;
  const scanEndpoints = SCAN_ENDPOINTS["eip155:8453"] as readonly string[];
  for (let turn = 0; turn < scanEndpoints.length; turn++) {
    asked.length = 0;
    assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl, turn }).head(), 0x180, `turn ${turn}`);
    assert.equal(asked.length, 2, "two endpoints, one request each");
  }
  // One endpoint down: one more of the rotation is asked, so the stale one is still outvoted; every one down: its error.
  heads["base-mainnet.public.blastapi.io"] = "down";
  asked.length = 0;
  assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl, turn: 1 }).head(), 0x180, "down, stale, then one more");
  assert.deepEqual(asked, ["base-mainnet.public.blastapi.io", "base.rpc.blxrbdn.com", "api.zan.top"]);
  for (const url of scanEndpoints) heads[host(url)] = "down";
  await assert.rejects(kitWatchRpc("eip155:8453", { fetchImpl, turn: 0 }).head(), /: HTTP 503$/u);
  await assert.rejects(kitWatchRpc("eip155:8453", { fetchImpl, scanEndpoints: ["https://base.rpc.blxrbdn.com"] }).head(), /^Error: base\.rpc\.blxrbdn\.com: HTTP 503$/u, "a single endpoint: its own error");
});

test("head: rate-limited endpoints and the last fallback are not asked while two of the rotation answer, and a hung one costs seconds, not its timeout (2026-11-09 review)", async () => {
  const scanEndpoints = SCAN_ENDPOINTS["eip155:8453"] as readonly string[];
  const evaluation = new Set([...(RPC_ENDPOINTS["eip155:8453"] ?? []), ...(SIMULATION_ENDPOINTS["eip155:8453"] ?? [])].map(host));
  // Every endpoint but the first two of the turn answers 429: the head takes two requests, as before the 2026-11-08 change.
  const asked: string[] = [];
  const limited = (async (url: string, init: RequestInit) => {
    asked.push(host(url));
    if (asked.length > 2) return new Response("slow down", { status: 429 });
    return headReply(init, 0x180);
  }) as unknown as typeof fetch;
  assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl: limited, turn: 0 }).head(), 0x180);
  assert.equal(asked.length, 2);
  // The two of the turn down: the rest in order, the evaluation endpoints last, until one answers.
  asked.length = 0;
  const firstTwoDown = (async (url: string, init: RequestInit) => {
    asked.push(host(url));
    if (asked.length <= 2) return new Response("unavailable", { status: 503 });
    return headReply(init, 0x180);
  }) as unknown as typeof fetch;
  assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl: firstTwoDown, turn: 0 }).head(), 0x180);
  assert.equal(asked.length, 3);
  assert.ok(!evaluation.has(asked[2] as string), "a rotating endpoint before the evaluation ones");
  // One of the two hangs: the other's answer is taken after the grace, long before the timeout.
  const hung = host(scanEndpoints[1] as string);
  const hanging = (async (url: string, init: RequestInit) => {
    if (host(url) !== hung) return headReply(init, 0x180);
    return new Promise<Response>((_, reject) => init.signal?.addEventListener("abort", () => reject(init.signal?.reason)));
  }) as unknown as typeof fetch;
  const started = Date.now();
  assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl: hanging, turn: 0, timeoutMs: 5000, headGraceMs: 50 }).head(), 0x180);
  assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`);
  // One answers and the other fails at once: the third, asked with a head in hand, gets the grace
  // too (2026-11-10 review: it got its whole timeout).
  const rotating = scanEndpoints.filter((u) => !evaluation.has(host(u)));
  const thirdHangs = (async (url: string, init: RequestInit) => {
    if (url === rotating[1]) return new Response("unavailable", { status: 503 });
    if (url === rotating[2]) return new Promise<Response>((_, reject) => init.signal?.addEventListener("abort", () => reject(init.signal?.reason)));
    return headReply(init, 0x180);
  }) as unknown as typeof fetch;
  const begun = Date.now();
  assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl: thirdHangs, turn: 0, timeoutMs: 5000, headGraceMs: 50 }).head(), 0x180);
  assert.ok(Date.now() - begun < 2000, `took ${Date.now() - begun} ms`);
});

test("cron: a head past the chain moves nothing: the watch skips ahead only to a block it fetched (2026-11-09 review)", async () => {
  // One endpoint answers a head far past Base's (another chain's, say) while the watch is behind by
  // more than its skip-ahead bound. Before, the cursor jumped past blocks that do not exist yet and
  // every later run scanned nothing with lag 0; now the run records an error and the next resumes.
  const real = 300_000;
  const kv = seeded();
  kv.data.set(KW.cursor("eip155:8453"), String(real - 100 - 1_000));
  const honest = chainStub({ head: real, missing: (n) => n > real });
  const first = (await runKitWatch({ RATE: kv }, { fetchImpl: honest, now: T })) as KitWatchStats;
  const cursor = (first.chains["eip155:8453"] as ChainStats).cursor;
  assert.equal(cursor, real - 100 - 100);
  const bad = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head: 400_000_000, missing: (n) => n > real }), now: T + 60_000 })) as KitWatchStats;
  const before = bad.chains["eip155:8453"] as ChainStats;
  assert.match(before.error ?? "", /not skipping ahead to an unconfirmed head/u);
  assert.deepEqual([before.cursor, before.gaps_total ?? 0], [cursor, 0], "the cursor did not move, and no hole");
  const next = (await runKitWatch({ RATE: kv }, { fetchImpl: honest, now: T + 120_000 })) as KitWatchStats;
  const after = next.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([after.error, after.cursor, after.gaps_total ?? 0], [undefined, real - 100, 0]);
  // A head that does exist still skips ahead, with its hole counted.
  const far = seeded();
  far.data.set(KW.cursor("eip155:8453"), String(real - 100 - 108_500));
  const skipped = (await runKitWatch({ RATE: far }, { fetchImpl: chainStub({ head: real, missing: (n) => n > real }), now: T })) as KitWatchStats;
  assert.deepEqual([skipped.chains["eip155:8453"]?.error, skipped.chains["eip155:8453"]?.gaps_total], [undefined, 1]);
});

test("cron: an endpoint serving another chain moves nothing either: only another endpoint's block confirms a head (2026-11-10 review)", async () => {
  // The 2026-11-09 guard took the head's block from any endpoint, so one routed to another chain (its
  // head, 400,000,000, and its blocks) still moved Base's cursor past the chain, from up to date.
  const real = 300_000;
  const evaluation = new Set([...(RPC_ENDPOINTS["eip155:8453"] ?? []), ...(SIMULATION_ENDPOINTS["eip155:8453"] ?? [])]);
  const rotating = (SCAN_ENDPOINTS["eip155:8453"] as readonly string[]).filter((u) => !evaluation.has(u));
  const honest = chainStub({ head: real, missing: (n) => n > real });
  const foreign = chainStub({ head: 400_000_000 });
  const kv = seeded();
  kv.data.set(KW.cursor("eip155:8453"), String(real - 100 - 1_000));
  const first = (await runKitWatch({ RATE: kv }, { fetchImpl: honest, now: T })) as KitWatchStats;
  const cursor = (first.chains["eip155:8453"] as ChainStats).cursor;
  // The next run's head goes first to the endpoint of its minute: that one serves the other chain.
  const now = T + 60_000;
  const misrouted = rotating[Math.floor(now / 60_000) % rotating.length] as string;
  const fetchImpl = ((url: string, init: RequestInit) => (url === misrouted ? foreign : honest)(url, init)) as unknown as typeof fetch;
  const bad = ((await runKitWatch({ RATE: kv }, { fetchImpl, now })) as KitWatchStats).chains["eip155:8453"] as ChainStats;
  assert.match(bad.error ?? "", /not skipping ahead to an unconfirmed head: block 399999900 not served by an endpoint other than the head's/u);
  assert.ok(!(bad.error ?? "").includes(new URL(misrouted).hostname), "the head's endpoint is not asked to confirm it");
  assert.deepEqual([bad.cursor, bad.gaps_total ?? 0], [cursor, 0], "the cursor did not move, and no hole");
  const next = ((await runKitWatch({ RATE: kv }, { fetchImpl: honest, now: now + 60_000 })) as KitWatchStats).chains["eip155:8453"] as ChainStats;
  assert.deepEqual([next.error, next.cursor, next.gaps_total ?? 0], [undefined, real - 100, 0]);
});

test("blocks: an endpoint routed to another chain serves none of this chain's blocks, and is asked nothing more in the run (2026-11-11 review)", async () => {
  // Before this fix the scan checked only each block's number: Arbitrum's blocks, numbered past Base's,
  // were scanned as Base's (a third of a run's blocks), and a kit deployed in one of them went unseen.
  const misrouted = "https://base.gateway.tenderly.co";
  const asked: string[] = [];
  const fetchImpl = (async (url: string, init: RequestInit) => {
    asked.push(host(url));
    const req = JSON.parse(String(init.body)) as Req[];
    const foreign = url === misrouted;
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_chainId" ? (foreign ? "0xa4b1" : "0x2105") : { number: r.params[0], timestamp: "0x1", transactions: [foreign ? "0xf0" : "0xba"] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:8453", { fetchImpl, blockBatch: 3, batch: 3, turn: 0 });
  const blocks = await rpc.blocks(1000, 1029);
  assert.deepEqual(blocks.map((b) => Number.parseInt(b.number, 16)), Array.from({ length: 30 }, (_, i) => 1000 + i));
  assert.ok(blocks.every((b) => b.transactions[0] === "0xba"), "every block from an endpoint of this chain");
  assert.equal(asked.filter((h) => h === host(misrouted)).length, 1, "the chain check, then nothing");
  // Its head is no answer either: the head is the others'.
  const heads = (async (url: string, init: RequestInit) => headReply(init, url === misrouted ? 400_000_000 : 0x180, url === misrouted ? 42161 : 8453)) as unknown as typeof fetch;
  for (let turn = 0; turn < 7; turn++) assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl: heads, turn }).head(), 0x180, `turn ${turn}`);
});

test("cron: a chain's first run takes its cursor from this chain's head, not from an endpoint routed to another (2026-11-11 review)", async () => {
  // With no cursor stored the run starts from the head and confirms nothing: before this fix an
  // endpoint routed to another chain set Base's cursor to 399,999,900, and every later run scanned nothing.
  const real = 300_000;
  const evaluation = new Set([...(RPC_ENDPOINTS["eip155:8453"] ?? []), ...(SIMULATION_ENDPOINTS["eip155:8453"] ?? [])]);
  const rotating = (SCAN_ENDPOINTS["eip155:8453"] as readonly string[]).filter((u) => !evaluation.has(u));
  const misrouted = rotating[Math.floor(T / 60_000) % rotating.length] as string;
  const honest = chainStub({ head: real, missing: (n) => n > real });
  const foreign = chainStub({ head: 400_000_000, chainId: 42161 });
  const fetchImpl = ((url: string, init: RequestInit) => (url === misrouted ? foreign : honest)(url, init)) as unknown as typeof fetch;
  const kv = memoryKv();
  kv.data.set(KW.registry, JSON.stringify({ updated_at: "2026-10-02", families: [KIT] }));
  const base = ((await runKitWatch({ RATE: kv }, { fetchImpl, now: T })) as KitWatchStats).chains["eip155:8453"] as ChainStats;
  assert.equal(base.error, undefined);
  assert.ok(base.cursor > 0 && base.cursor <= real - 100, `cursor ${base.cursor}`);
  assert.equal(base.head, real - 100);
});

test("blocks: an endpoint that hangs leaves the run after two timeouts, and its turn goes to the next endpoint (2026-11-11 review)", async () => {
  // Before this fix each batch a hanging endpoint led waited out its share of the budget, about 9 s in
  // the cron: some 30 batches a Base run, as long as the lease.
  const hung = "https://base.gateway.tenderly.co";
  let hangs = 0;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    if (url === hung) {
      hangs++;
      return new Promise<Response>((_, reject) => init.signal?.addEventListener("abort", () => reject(init.signal?.reason)));
    }
    const req = JSON.parse(String(init.body)) as Req[];
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_chainId" ? "0x2105" : { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  // AbortSignal.timeout's timer does not hold the event loop open: this one does, while requests hang.
  const alive = setInterval(() => undefined, 100);
  try {
    const rpc = kitWatchRpc("eip155:8453", { fetchImpl, batch: 1, turn: 0, timeoutMs: 1000 });
    const blocks = await rpc.blocks(1000, 1029);
    assert.equal(blocks.length, 30, "every block, from the others");
    assert.equal(hangs, 2);
    await assert.rejects(kitWatchRpc("eip155:8453", { fetchImpl, batch: 1, timeoutMs: 1000, scanEndpoints: [hung] }).blocks(1, 1), /base\.gateway\.tenderly\.co: timeout after/u);
  } finally {
    clearInterval(alive);
  }
});

test("blocks and head: an endpoint that names no chain (an error, null, a number) is no answer, and is asked again at its next turn (2026-11-12 review)", async () => {
  // Before this fix an endpoint routed to Arbitrum that answered the chain id with an error once was
  // taken as checked for the run: 6 of 30 Base blocks came from it, and the cursor moved past Base
  // blocks never read.
  const misrouted = "https://base.gateway.tenderly.co";
  const unnamed: Array<(id: number) => unknown> = [
    (id) => ({ jsonrpc: "2.0", id, error: { code: -32005, message: "rate limited" } }),
    (id) => ({ jsonrpc: "2.0", id, result: null }),
    (id) => ({ jsonrpc: "2.0", id, result: 42161 }),
    (id) => ({ jsonrpc: "2.0", id, result: "0xa4b1zz" }),
  ];
  for (const [i, chainAnswer] of unnamed.entries()) {
    const asked: string[] = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      const req = JSON.parse(String(init.body)) as Req[];
      const foreign = url === misrouted;
      if (foreign) asked.push(req.map((r) => r.method).join(","));
      return new Response(JSON.stringify(req.map((r) => (r.method === "eth_chainId" ? (foreign ? chainAnswer(r.id) : { jsonrpc: "2.0", id: r.id, result: "0x2105" }) : { jsonrpc: "2.0", id: r.id, result: r.method === "eth_blockNumber" ? (foreign ? "0x17d78400" : "0x180") : { number: r.params[0], timestamp: "0x1", transactions: [foreign ? "0xf0" : "0xba"] } }))));
    }) as unknown as typeof fetch;
    const blocks = await kitWatchRpc("eip155:8453", { fetchImpl, blockBatch: 3, batch: 3, turn: 0 }).blocks(1000, 1029);
    assert.deepEqual(blocks.map((b) => Number.parseInt(b.number, 16)), Array.from({ length: 30 }, (_, j) => 1000 + j), `variant ${i}`);
    assert.ok(blocks.every((b) => b.transactions[0] === "0xba"), `variant ${i}: every block from an endpoint that named this chain`);
    assert.ok(asked.length > 1 && asked.every((m) => m === "eth_chainId"), `variant ${i}: asked its chain at each turn, never for blocks (${asked.join(" | ")})`);
    for (let turn = 0; turn < 7; turn++) assert.equal(await kitWatchRpc("eip155:8453", { fetchImpl, turn }).head(), 0x180, `variant ${i}, turn ${turn}: its head is no answer`);
  }
  await assert.rejects(kitWatchRpc("eip155:8453", { fetchImpl: (async (_url: string, init: RequestInit) => new Response(JSON.stringify((JSON.parse(String(init.body)) as Req[]).map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_chainId" ? null : "0x180" }))))) as unknown as typeof fetch, scanEndpoints: [misrouted] }).head(), /^Error: base\.gateway\.tenderly\.co: names no chain$/u);
});

test("blocks: an endpoint that names its chain and then hangs on blocks leaves the run after two timeouts (2026-11-12 review)", async () => {
  // The 2026-11-11 test's two hangs were both chain checks.
  const hung = "https://base.gateway.tenderly.co";
  let hangs = 0;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req[];
    if (url === hung && req.some((r) => r.method === "eth_getBlockByNumber")) {
      hangs++;
      return new Promise<Response>((_, reject) => init.signal?.addEventListener("abort", () => reject(init.signal?.reason)));
    }
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_chainId" ? "0x2105" : { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const alive = setInterval(() => undefined, 100);
  try {
    const blocks = await kitWatchRpc("eip155:8453", { fetchImpl, batch: 1, turn: 0, timeoutMs: 1000 }).blocks(1000, 1029);
    assert.equal(blocks.length, 30, "every block, from the others");
    assert.equal(hangs, 2);
  } finally {
    clearInterval(alive);
  }
});

test("scan endpoints: those that serve paid evaluations come last, after every one that does not", async () => {
  const { SCAN_ENDPOINTS, RPC_ENDPOINTS, SIMULATION_ENDPOINTS } = await import("../src/rpc.js");
  for (const [chain, list] of Object.entries(SCAN_ENDPOINTS)) {
    const evaluation = new Set([...(RPC_ENDPOINTS[chain] ?? []), ...(SIMULATION_ENDPOINTS[chain] ?? [])]);
    const firstEvaluation = list.findIndex((u) => evaluation.has(u));
    assert.ok(firstEvaluation > 0, `${chain}: at least one endpoint that serves no evaluation, first`);
    assert.ok(list.slice(firstEvaluation).every((u) => evaluation.has(u)), `${chain}: nothing after the evaluation endpoints`);
    assert.equal(new Set(list).size, list.length, `${chain}: no duplicates`);
  }
});

test("a delegate that had no code is classified again: its verdict expires after a day, and a family deployed at its address replaces it", async () => {
  const kv = seeded();
  const nowS = T / 1000;
  const dEmpty = addr(0xe0e);
  const dOld = addr(0xe0f);
  // KIT_ADDRESS is DEPLOYER's CREATE at nonce 0 (kitCreation, block 100): judged "not a threat" while it had no code.
  kv.data.set(KW.delegates("eip155:1"), JSON.stringify({
    [dEmpty]: { class: "not_forwarding", at: nowS - 90_000, code_kind: "none", probes: 3 },
    [dOld]: { class: "not_forwarding", at: nowS - 90_000, code_kind: "logic", bytes: 400, probes: 3 },
    [KIT_ADDRESS]: { class: "not_forwarding", at: nowS - 60, code_kind: "none", probes: 3 },
  }));
  kv.data.set(KW.registry, JSON.stringify({ updated_at: "2026-10-16", families: [KIT, fam("sweeper-k", "sweeper", DRAINER)] }));
  await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ blocks: kitCreation, code: (a) => (a === KIT_ADDRESS ? DRAINER : "0x") }), now: T });
  const after = JSON.parse(kv.data.get(KW.delegates("eip155:1")) as string) as Record<string, DelegateVerdict>;
  assert.equal(after[dEmpty], undefined, "a day-old no-code verdict expires: the delegate is read again when seen");
  assert.equal(after[dOld]?.class, "not_forwarding", "a delegate with code keeps its verdict for 30 days");
  assert.deepEqual([after[KIT_ADDRESS]?.class, after[KIT_ADDRESS]?.family], ["sweeper", "sweeper-k"], "a sweeper deployed at the address replaces the old verdict");
});

// --- v0.6.21: forwarding generalizes only to small forwarders, old verdicts included --------

const LARGE_FWD = `0x6080604052${"63aabbccdd14".repeat(200)}00`; // 1,206 bytes of logic
const SMALL_FWD = `0x6080604052${"63aabbccdd16".repeat(20)}00`; // 126 bytes of logic
const designator = (d: string) => `0xef0100${d.slice(2)}`;
// Public test keys (Hardhat accounts 2 and 3).
const second = privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a");
const third = privateKeyToAccount("0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6");
async function authBy(account: typeof signer, delegate: string): Promise<RawAuthorization> {
  const a = await account.signAuthorization({ address: delegate as `0x${string}`, chainId: 1, nonce: 0 });
  return { chainId: "0x1", address: delegate, nonce: "0x0", yParity: `0x${(a.yParity ?? 0).toString(16)}`, r: a.r, s: a.s };
}
const legacyForwarder = (family: string): DelegateVerdict => ({ class: "forwarder", family, at: 1, probes: 1 });

test("scan: a forwarding verdict from before v0.6.0 (no code recorded) is settled by its code: larger code flags no one, a small forwarder keeps flagging", async () => {
  const [dLarge, dSmall, dDark] = [addr(0x610), addr(0x611), addr(0x612)];
  const [me, you, them] = [signer, second, third].map((a) => a.address.toLowerCase()) as [string, string, string];
  const block: RawBlock = { number: "0x60", timestamp: "0x7200", transactions: [{ hash: "0xf6", from: addr(0x777), to: addr(0x777), nonce: "0x0", type: "0x4", authorizationList: [await authBy(signer, dLarge), await authBy(second, dSmall), await authBy(third, dDark)] }] };
  const code: Record<string, string> = { [dLarge]: LARGE_FWD, [dSmall]: SMALL_FWD, [me]: designator(dLarge), [you]: designator(dSmall), [them]: designator(dDark) };
  // dDark's code cannot be read.
  const call = async (reqs: Reads) => reqs.map((r) => (r.method === "eth_getCode" && r.params[0] !== dDark ? (code[r.params[0] as string] ?? "0x") : undefined));
  const delegates = new Map<string, DelegateVerdict>([[dLarge, legacyForwarder("fwd-at-large")], [dSmall, legacyForwarder("fwd-at-small")], [dDark, legacyForwarder("fwd-at-dark")]]);
  const res = await scanBlocks([block], { chain: "eip155:1", call, simulate: noSim, families: indexFamilies(null), delegates, now: () => 5000 });
  assert.deepEqual([...mergeEntries(res.entries).keys()], [you], "only the small forwarder's account is flagged");
  assert.deepEqual(delegates.get(dLarge), { class: "not_forwarding", at: 5000, probes: 1, bytes: 1206, code_kind: "logic", family: "fwd-at-large" });
  assert.deepEqual(delegates.get(dSmall), { ...legacyForwarder("fwd-at-small"), bytes: 126, code_kind: "logic" });
  // An unreadable delegate keeps its old verdict, which flags no one, and its authorization waits.
  assert.deepEqual(delegates.get(dDark), legacyForwarder("fwd-at-dark"));
  assert.deepEqual(res.pending.map((p) => p.authorization?.delegate), [dDark]);
});

test("cron: old forwarding verdicts are settled a few a run, by their code; an unreadable one waits", async () => {
  const [d1, d2, d3, d4, d5] = [0x621, 0x622, 0x623, 0x624, 0x625].map(addr) as [string, string, string, string, string];
  const settledSmall: DelegateVerdict = { class: "forwarder", family: "fwd-x", at: 1, bytes: 126, code_kind: "logic" };
  const benign: DelegateVerdict = { class: "not_forwarding", at: 1, probes: 3, bytes: 4000, code_kind: "logic" };
  const delegates = new Map<string, DelegateVerdict>([[d1, legacyForwarder("f1")], [d2, legacyForwarder("f2")], [d3, legacyForwarder("f3")], [d4, settledSmall], [d5, benign]]);
  const reads: string[][] = [];
  const call = async (reqs: Reads) => {
    reads.push(reqs.map((r) => r.params[0] as string));
    return reqs.map((r) => (r.params[0] === d2 ? undefined : r.params[0] === d1 ? LARGE_FWD : SMALL_FWD));
  };
  assert.equal(await settleForwarders(delegates, call, 7000, 2), 1);
  assert.equal(delegates.get(d1)?.class, "not_forwarding");
  assert.deepEqual(delegates.get(d2), legacyForwarder("f2"), "unreadable: unchanged, and tried again next run");
  assert.equal(await settleForwarders(delegates, call, 7000), 1);
  assert.deepEqual(delegates.get(d3), { ...legacyForwarder("f3"), bytes: 126, code_kind: "logic" });
  assert.deepEqual(reads, [[d1, d2], [d2, d3]], "settled verdicts and the others are never read");
  assert.deepEqual([delegates.get(d4), delegates.get(d5)], [settledSmall, benign]);
  // Deployed code cannot vanish: no code, a designator or a malformed answer is a bad read, and waits.
  // A proxy's own code never generalizes.
  for (const [code, after] of [["0x", "forwarder"], [designator(d1), "forwarder"], ["0xzz", "forwarder"], [`0x363d3d373d3d3d363d73${"ab".repeat(20)}5af43d82803e903d91602b57fd5bf3`, "not_forwarding"]] as const) {
    const one = new Map<string, DelegateVerdict>([[d1, legacyForwarder("f1")]]);
    await settleForwarders(one, async (reqs: Reads) => reqs.map(() => code), 7000);
    assert.equal(one.get(d1)?.class, after, code.slice(0, 12));
  }
});

test("scan: a forwarder family is known on sight only for code forwarding generalizes to; other code is probed like any delegate", async () => {
  const fp = (code: string) => codeFacts(code).fingerprint as string;
  const learned = (id: string, code: string, recorded: boolean): Family => ({ id, class: "forwarder", exact: [fp(code)], skeleton: [], sources: ["behaviour:auto-forward"], ...(recorded ? { bytes: codeFacts(code).bytes, code_kind: "logic" } : {}) });
  const dNew = addr(0x630);
  const me = signer.address.toLowerCase();
  const block = async (): Promise<RawBlock> => ({ number: "0x61", timestamp: "0x7300", transactions: [{ hash: "0xf7", from: DEPLOYER, to: null, nonce: "0x0" }, { hash: "0xf8", from: addr(0x777), to: addr(0x777), nonce: "0x0", type: "0x4", authorizationList: [await authBy(signer, dNew)] }] });
  for (const recorded of [false, true]) {
    // A family learned before v0.6.0 for larger code: a new delegate and a new deployment running it.
    const families = indexFamilies({ updated_at: "", families: [learned("fwd-large", LARGE_FWD, recorded)] });
    const delegates = new Map<string, DelegateVerdict>();
    const call = reading({ [dNew]: LARGE_FWD, [KIT_ADDRESS]: LARGE_FWD, [me]: designator(dNew) });
    const res = await scanBlocks([await block()], { chain: "eip155:1", call, simulate: noSim, families, delegates, now: () => 6000 });
    assert.equal(res.entries.length, 0, `recorded ${recorded}`);
    assert.equal(delegates.get(dNew)?.class, "unprobed", "probed (no simulation here: it waits), never a forwarder by family");
    assert.equal(delegates.get(KIT_ADDRESS), undefined, "a deployment of it is no forwarder either");
  }
  // A small forwarder's family is known on sight, with its code recorded.
  const families = indexFamilies({ updated_at: "", families: [learned("fwd-small", SMALL_FWD, true)] });
  const delegates = new Map<string, DelegateVerdict>();
  const res = await scanBlocks([await block()], { chain: "eip155:1", call: reading({ [dNew]: SMALL_FWD, [KIT_ADDRESS]: SMALL_FWD, [me]: designator(dNew) }), simulate: noSim, families, delegates, now: () => 6000 });
  assert.deepEqual([...mergeEntries(res.entries).keys()], [me]);
  assert.deepEqual([delegates.get(dNew)?.class, delegates.get(dNew)?.code_kind, delegates.get(KIT_ADDRESS)?.code_kind], ["forwarder", "logic", "logic"]);
});

test("families: a learned forwarder family without its code takes it from a settled verdict", () => {
  const fam = (id: string, extra: Partial<Family> = {}): Family => ({ id, class: "forwarder", exact: [`fp-${id}`], skeleton: [], sources: ["behaviour:auto-forward"], ...extra });
  const learned = [fam("fwd-a"), fam("fwd-b", { bytes: 126, code_kind: "logic" }), fam("fwd-c")];
  const verdicts: DelegateVerdict[] = [{ class: "not_forwarding", at: 1, probes: 1, bytes: 1206, code_kind: "logic", family: "fwd-a" }, { class: "forwarder", family: "fwd-c", at: 1 }];
  assert.equal(backfillFamilies(learned, verdicts), true);
  assert.deepEqual(learned, [fam("fwd-a", { bytes: 1206, code_kind: "logic" }), fam("fwd-b", { bytes: 126, code_kind: "logic" }), fam("fwd-c")], "fwd-c: no verdict recorded its code yet");
  assert.equal(backfillFamilies(learned, verdicts), false);
  // A proxy running a family's code carries its id with its own code: it never speaks for the family.
  const proxied = [fam("fwd-p")];
  assert.equal(backfillFamilies(proxied, [{ class: "not_forwarding", at: 1, probes: 1, bytes: 45, code_kind: "delegating", family: "fwd-p" }]), false);
  assert.deepEqual(proxied, [fam("fwd-p")]);
});

test("entries: the probed account's own forwarding entry, or one from another delegate, replaces a shared one of the same rank", () => {
  const e = (f: string, d: string, k: WatchEntry["k"] = "forwarding_delegation"): WatchEntry => ({ k, c: "eip155:8453", f, t: 1, d });
  const shared = e("fwd-at-large", addr(0x680));
  assert.equal(replacesEntry(shared, e("fwd-acct-000000000680", addr(0x680))), true, "the re-probe of the same delegate saw this account forward");
  assert.equal(replacesEntry(shared, e("fwd-small", addr(0x681))), true, "the account delegates elsewhere now");
  assert.equal(replacesEntry(shared, e("fwd-at-large", addr(0x680))), false, "the same evidence again");
  assert.equal(replacesEntry(e("fwd-acct-000000000680", addr(0x680)), e("fwd-small", addr(0x681))), false, "the account's own entry always counts: it stays");
  assert.equal(replacesEntry(shared, e("sweeper-k", addr(0x682), "sweeper_delegation")), true, "a stronger kind");
  assert.equal(replacesEntry(e("sweeper-k", addr(0x682), "sweeper_delegation"), shared), false, "a weaker kind");
  assert.equal(replacesEntry(e("poisoner-x", addr(0x683), "poisoner_delegation"), e("poisoner-y", addr(0x684), "poisoner_delegation")), false, "other kinds keep the first sighting");
});

test("lookup: a forwarding entry holds only while its delegate's verdict generalizes; the probed account's own entry always does", async () => {
  const kv = memoryKv();
  const [dOld, dSettled, dSmall, dGone] = [0x641, 0x642, 0x643, 0x644].map(addr) as [string, string, string, string];
  kv.data.set(KW.delegates("eip155:8453"), JSON.stringify({ [dOld]: legacyForwarder("fwd-at-old"), [dSettled]: { class: "not_forwarding", at: 1, probes: 1, bytes: 1206, code_kind: "logic" }, [dSmall]: { class: "forwarder", family: "fwd-s", at: 1, bytes: 126, code_kind: "logic" } }));
  const entry = (k: WatchEntry["k"], d: string, f = "fwd-x"): WatchEntry => ({ k, c: "eip155:8453", f, t: 1, d });
  const entries: Record<string, WatchEntry> = {
    [addr(0x651)]: entry("forwarding_delegation", dOld),
    [addr(0x652)]: entry("forwarding_delegation", dSettled),
    [addr(0x653)]: entry("forwarding_delegation", dSmall),
    [addr(0x654)]: entry("forwarding_delegation", dGone),
    [addr(0x655)]: entry("forwarding_delegation", dSettled, "fwd-acct-0000000006"),
    [addr(0x656)]: entry("sweeper_delegation", dOld, "sweeper-k"),
  };
  for (const [a, e] of Object.entries(entries)) kv.data.set(KW.address(a), JSON.stringify(e));
  const found = await kitWatchLookup({ RATE: kv })?.addresses(Object.keys(entries), "eip155:1");
  assert.deepEqual([...(found?.keys() ?? [])].sort(), [addr(0x653), addr(0x655), addr(0x656)]);
});

test("lookup: a verdict missing from a cached copy is read again once the copy is a minute old; a failed read keeps the entries", async () => {
  const realNow = Date.now;
  const base = realNow() + 3_600_000; // past any copy cached by earlier tests
  let now = base;
  Date.now = () => now;
  try {
    const kv = memoryKv();
    const dNew = addr(0x690);
    const fresh: WatchEntry = { k: "forwarding_delegation", c: "eip155:8453", f: "fwd-n", t: 1, d: dNew };
    kv.data.set(KW.address(addr(0x691)), JSON.stringify(fresh));
    kv.data.set(KW.delegates("eip155:8453"), JSON.stringify({}));
    const look = () => kitWatchLookup({ RATE: kv })?.addresses([addr(0x691)], "eip155:8453");
    assert.equal((await look())?.size, 0, "no verdict: the entry does not count");
    // The cron learns the forwarder and records the entry in the same run.
    kv.data.set(KW.delegates("eip155:8453"), JSON.stringify({ [dNew]: { class: "forwarder", family: "fwd-n", at: 1, bytes: 126, code_kind: "logic" } }));
    now = base + 30_000;
    assert.equal((await look())?.size, 0, "a copy under a minute old is used as it is");
    now = base + 90_000;
    assert.equal((await look())?.size, 1, "read again: it counts");

    // The verdicts cannot be read: the shared entry is kept, and so is the rest of the lookup.
    now = base + 3_600_000;
    const down = memoryKv();
    down.data.set(KW.address(addr(0x691)), JSON.stringify(fresh));
    down.data.set(KW.address(addr(0x692)), JSON.stringify({ k: "poisoner_delegation", c: "eip155:8453", f: "poisoner-x", t: 1, d: addr(0x693) }));
    const get = down.get;
    down.get = (async (key: string | string[], ...rest: unknown[]) => {
      if (key === KW.delegates("eip155:8453")) throw new Error("kv down");
      return (get as (...a: unknown[]) => unknown)(key, ...rest);
    }) as KVNamespace["get"];
    const kept = await kitWatchLookup({ RATE: down })?.addresses([addr(0x691), addr(0x692)], "eip155:8453");
    assert.deepEqual([...(kept?.keys() ?? [])].sort(), [addr(0x691), addr(0x692)]);
  } finally {
    Date.now = realNow;
  }
});

test("cron: an old forwarding verdict is settled on the next run, and its learned family takes its code", async () => {
  const kv = seeded();
  const dLarge = addr(0x660);
  const family: Family = { id: "fwd-large", class: "forwarder", exact: [codeFacts(LARGE_FWD).fingerprint as string], skeleton: [], sources: ["behaviour:auto-forward"] };
  kv.data.set(KW.learned, JSON.stringify([family]));
  kv.data.set(KW.delegates("eip155:1"), JSON.stringify({ [dLarge]: legacyForwarder("fwd-large") }));
  const fetchImpl = chainStub({ code: (a) => (a === dLarge ? LARGE_FWD : "0x") });
  await runKitWatch({ RATE: kv }, { fetchImpl, now: T });
  const verdict = (JSON.parse(kv.data.get(KW.delegates("eip155:1")) as string) as Record<string, DelegateVerdict>)[dLarge];
  assert.deepEqual([verdict?.class, verdict?.bytes, verdict?.code_kind], ["not_forwarding", 1206, "logic"]);
  assert.deepEqual(JSON.parse(kv.data.get(KW.learned) as string), [{ ...family, bytes: 1206, code_kind: "logic" }]);
  // Nothing left to record: the next run writes no families.
  const writes = kv.puts.filter((k) => k === KW.learned).length;
  await runKitWatch({ RATE: kv }, { fetchImpl, now: T + 60_000 });
  assert.equal(kv.puts.filter((k) => k === KW.learned).length, writes);
});

test("scan: of a delegate whose re-probe can flag only the probed account, only the probe's candidates are kept (the 2026-10-30 Base flood)", () => {
  const [benign, threat] = [addr(0x670), addr(0x671)];
  const nowS = 10_000_000;
  const due: DelegateVerdict = { class: "not_forwarding", at: nowS - 7 * 3600, probes: 1, bytes: 4292, code_kind: "logic" };
  const delegates = new Map<string, DelegateVerdict>([[benign, due], [threat, { class: "forwarder", family: "fwd-t", at: 1, bytes: 126, code_kind: "logic" }]]);
  const tuples = (d: string, n: number, salt: number): RawAuthorization[] => Array.from({ length: n }, (_, i) => ({ chainId: "0x1", address: d, nonce: `0x${i.toString(16)}`, yParity: "0x0", r: `0x${(i + salt).toString(16).padStart(64, "0")}`, s: `0x${"22".repeat(32)}` }));
  const block: RawBlock = { number: "0x70", timestamp: "0x7400", transactions: [{ hash: "0xf9", from: addr(0x777), to: addr(0x777), nonce: "0x0", type: "0x4", authorizationList: [...tuples(benign, MAX_AUTHORIZATIONS_PER_SCAN, 1), ...tuples(threat, 800, 1_000_000)] }] };
  const act = addBlocks(newActivity(), [block], "eip155:1", settledDelegates(delegates, nowS), sampledDelegates(delegates, nowS));
  assert.deepEqual([act.authorizations.length, act.settled, act.dropped], [PROBE_CANDIDATES + 800, MAX_AUTHORIZATIONS_PER_SCAN - PROBE_CANDIDATES, 0]);
  // Before, the benign delegate's authorizations filled the bound and the threat's 800 were holes.
  assert.equal(addBlocks(newActivity(), [block], "eip155:1", settledDelegates(delegates, nowS)).dropped, 800);
  const sampled = (v: DelegateVerdict) => sampledDelegates(new Map([[benign, v]]), nowS)(benign);
  assert.equal(sampled(due), true);
  assert.equal(sampled({ ...due, code_kind: "delegating", bytes: 45 }), true, "a proxy never generalizes");
  assert.equal(sampled({ ...due, bytes: 900 }), false, "small code: a re-probe may make it a forwarder for all its accounts");
  const { code_kind: _kind, ...unrecorded } = due;
  assert.equal(sampled(unrecorded), false, "code not recorded");
  assert.equal(sampled({ ...due, code_kind: "none", bytes: 0 }), false, "code may yet be deployed");
  assert.equal(sampled({ ...due, at: nowS - 60 }), false, "no re-probe due: settled instead");
  assert.equal(sampled({ class: "unprobed", at: nowS, bytes: 4292, code_kind: "logic" }), false);
});

test("cron: Base at 200 ms blocks (Denim, 2026-11-05): a run catches up 900 blocks with no hole, and skips ahead only past 6 hours", async () => {
  const head = 200_000;
  const kv = seeded();
  // 2,000 blocks behind (under 7 minutes at 300 blocks a minute): the run reads 900 of them, no hole.
  kv.data.set(KW.cursor("eip155:8453"), String(head - 100 - 2_000));
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head }), now: T })) as KitWatchStats;
  const base = st.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([base.cursor, base.scanned_blocks, base.gaps_total ?? 0], [head - 100 - 1_100, 900, 0]);

  // More than 108,000 blocks (6 h) behind: the watch skips ahead and records one hole.
  const far = seeded();
  far.data.set(KW.cursor("eip155:8453"), String(head - 100 - 108_500));
  const st2 = (await runKitWatch({ RATE: far }, { fetchImpl: chainStub({ head }), now: T })) as KitWatchStats;
  const base2 = st2.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([base2.gaps_total, base2.unbroken_since, base2.cursor], [1, head - 100 - 108_000 + 1, head - 100 - 108_000 + 900]);
});

test("cron: Base's scans keep their time bounds at 200 ms blocks: at most 6 probes per 100 blocks (20 s), as per 10 blocks before Denim (2026-11-06 review)", async () => {
  const head = 1_000_000;
  const first = head - 100 - 900 + 1;
  // One new delegate a block, each authority delegated to it: every one is due a probe.
  const authorities = new Map<string, string>();
  const blocks: Record<number, RawBlock["transactions"]> = {};
  for (let i = 0; i < 900; i++) {
    const signer = privateKeyToAccount(`0x${(i + 1).toString(16).padStart(64, "a")}`);
    const delegate = addr(0x100000 + i);
    const a = await signer.signAuthorization({ address: delegate as `0x${string}`, chainId: 8453, nonce: 0 });
    authorities.set(signer.address.toLowerCase(), delegate);
    blocks[first + i] = [{ hash: `0x${(first + i).toString(16)}`, from: signer.address, to: signer.address, nonce: "0x0", type: "0x4", authorizationList: [{ chainId: "0x2105", address: delegate, nonce: "0x0", yParity: `0x${(a.yParity ?? 0).toString(16)}`, r: a.r, s: a.s }] }] as RawBlock["transactions"];
  }
  const kv = seeded();
  kv.data.set(KW.cursor("eip155:8453"), String(first - 1));
  const log: string[] = [];
  const code = (a: string) => (authorities.has(a) ? `0xef0100${authorities.get(a)?.slice(2)}` : `0x6080604052${a.slice(2)}5b00`);
  const st = (await runKitWatch({ RATE: kv }, { fetchImpl: chainStub({ head, blocks, code, log }), now: T })) as KitWatchStats;
  assert.equal(st.chains["eip155:8453"]?.scanned_blocks, 900);
  // Nine segments of 100 blocks: 54 probes (the old plan's 90 blocks, nine segments of 10, made as many); 533 before this fix.
  assert.equal(log.filter((m) => m === "eth_simulateV1").length, 54);
});

test("blocks: a batch rotates over the endpoints that accept its size, in even turns (2026-11-06 review)", async () => {
  const served = new Map<string, number>();
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 8453);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    served.set(host(url), (served.get(host(url)) ?? 0) + 1);
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:8453", { fetchImpl, blockBatch: 10 });
  for (let n = 1000; n < 1120; n += 10) await rpc.eachBlocks(n, n + 9, () => undefined);
  // dRPC, meowrpc and Sentio take at most 3, 5 and 5 calls a batch: before this fix their turns went to the next endpoint.
  assert.deepEqual(Object.fromEntries(served), { "base.gateway.tenderly.co": 3, "base-mainnet.public.blastapi.io": 3, "base.rpc.blxrbdn.com": 3, "api.zan.top": 3 });
});

test("blocks: an endpoint limited by HTTP 429 leaves the rotation, so the others share its turns evenly (2026-11-07 review)", async () => {
  const served = new Map<string, number>();
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 8453);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    if (host(url) === "base.gateway.tenderly.co") return new Response("slow down", { status: 429 });
    served.set(host(url), (served.get(host(url)) ?? 0) + 1);
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:8453", { fetchImpl, blockBatch: 10 });
  for (let n = 1000; n < 1300; n += 10) await rpc.eachBlocks(n, n + 9, () => undefined);
  // Before this fix the limited endpoint kept its turns and handed each to the next one.
  assert.deepEqual(Object.fromEntries(served), { "base-mainnet.public.blastapi.io": 10, "base.rpc.blxrbdn.com": 10, "api.zan.top": 10 });
});

test("blocks: the first turn is the caller's (the cron passes the minute), so Ethereum's one batch a run reaches every rotating endpoint (2026-11-07 review)", async () => {
  const first = new Set<string>();
  for (let minute = 0; minute < 12; minute++) {
    const hosts: string[] = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      const req = JSON.parse(String(init.body)) as Req[];
      if (req.length > 1 || req[0]?.method === "eth_getBlockByNumber") hosts.push(host(url));
      return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_chainId" ? "0x1" : { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
    }) as unknown as typeof fetch;
    const rpc = kitWatchRpc("eip155:1", { fetchImpl, blockBatch: 5, scanEndpoints: ETH_SCAN, turn: minute });
    await rpc.eachBlocks(100, 104, () => undefined);
    if (hosts[0]) first.add(hosts[0]);
  }
  // publicnode serves evaluations, so it is a last resort, outside the rotation. With every run
  // starting at turn 0, the one batch always went to tenderly.
  assert.deepEqual([...first].sort(), ["eth-mainnet.public.blastapi.io", "mainnet.gateway.tenderly.co"]);
});

test("blocks: an endpoint that answers a 5xx status twice leaves the rotation for the run (2026-12-04 review)", async () => {
  // Before this fix only HTTP 429 and two timeouts took an endpoint out: one that was down kept
  // every turn and handed each to the next endpoint, which then served two shares.
  const served = new Map<string, number>();
  let refused = 0;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 8453);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    if (host(url) === "base.rpc.blxrbdn.com") {
      refused++;
      return new Response("No server is available to handle this request", { status: 503 });
    }
    served.set(host(url), (served.get(host(url)) ?? 0) + 1);
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:8453", { fetchImpl, blockBatch: 10 });
  for (let n = 1000; n < 1300; n += 10) await rpc.eachBlocks(n, n + 9, () => undefined);
  assert.equal(refused, 2, "asked twice, then no more");
  const shares = [...served.values()];
  assert.deepEqual([...served.keys()].sort(), ["api.zan.top", "base-mainnet.public.blastapi.io", "base.gateway.tenderly.co"]);
  assert.equal(shares.reduce((a, b) => a + b, 0), 30, "every batch served");
  assert.ok(Math.max(...shares) - Math.min(...shares) <= 2, `the others share its turns (${shares.join(", ")}); before, ZAN served 15 of 30`);
  // When the only endpoints left are down, the fetch fails at once and says why.
  const down = (async (_url: string, init: RequestInit) => chainCheck(init, 8453) ?? new Response("busy", { status: 502 })) as unknown as typeof fetch;
  const alone = kitWatchRpc("eip155:8453", { fetchImpl: down, blockBatch: 2, scanEndpoints: ["https://base.rpc.blxrbdn.com"] });
  // The pair is split first (a 5xx to a smaller request starts the count again); two single blocks refused end it.
  await assert.rejects(alone.eachBlocks(1, 2, () => undefined), /^Error: blocks 1-1 unavailable \(base\.rpc\.blxrbdn\.com: HTTP 502\)$/u);
  await assert.rejects(alone.eachBlocks(1, 2, () => undefined), /^Error: blocks 1-1 unavailable \(base\.rpc\.blxrbdn\.com: HTTP 502\)$/u);
  await assert.rejects(alone.eachBlocks(1, 2, () => undefined), /^Error: blocks 1-1 unavailable \(base\.rpc\.blxrbdn\.com: HTTP 502 twice in a row in this run\)$/u);
});

test("blocks: a 5xx that refuses a batch's size, or one between answers, does not take the endpoint out (2026-12-05 review)", async () => {
  // Before this fix two 5xx anywhere in a run did: an endpoint that answers HTTP 500 to a large
  // batch (dRPC) was dropped at the second split, where v0.6.30 went on to read every block from it.
  const sizes: string[] = [];
  const bySize = (async (_url: string, init: RequestInit) => {
    const checked = chainCheck(init, 8453);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    sizes.push(`${req.length}:${req.length > 3 ? 500 : 200}`);
    if (req.length > 3) return new Response("batch too large", { status: 500 });
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const got: number[] = [];
  await kitWatchRpc("eip155:8453", { fetchImpl: bySize, blockBatch: 10, scanEndpoints: ["https://unlisted-limit.example"] }).eachBlocks(1, 20, (blocks) => void got.push(...blocks.map((b) => Number.parseInt(b.number, 16))));
  assert.deepEqual(got, Array.from({ length: 20 }, (_, i) => 1 + i), "every block, in order");
  assert.deepEqual(sizes, ["10:500", "5:500", ...Array.from({ length: 10 }, () => "2:200")], "10 and 5 are refused, 2 gets through, and the batch stays there");
  // A 5xx now and then, with answers in between: the only endpoint is kept for the whole run.
  let asked = 0;
  const flaky = (async (_url: string, init: RequestInit) => {
    const checked = chainCheck(init, 8453);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    asked++;
    if (asked === 3 || asked === 40) return new Response("bad gateway", { status: 502 });
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  let blocks = 0;
  await kitWatchRpc("eip155:8453", { fetchImpl: flaky, blockBatch: 10, scanEndpoints: ["https://only.example"] }).eachBlocks(1, 300, (batch) => void (blocks += batch.length));
  assert.equal(blocks, 300, "before, the second 502 ended the scan at the 200th block or so");
  // The same size refused twice in a row, with other endpoints serving: out for the run, as before.
  const turns = new Map<string, number>();
  const down = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    turns.set(host(url), (turns.get(host(url)) ?? 0) + 1);
    if (host(url) === "mainnet.gateway.tenderly.co") return new Response("down", { status: 503 });
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:1", { fetchImpl: down, blockBatch: 5, scanEndpoints: ETH_SCAN });
  for (let n = 100; n < 200; n += 5) await rpc.eachBlocks(n, n + 4, () => undefined);
  assert.equal(turns.get("mainnet.gateway.tenderly.co"), 2, "asked twice, then no more");
  // Two 5xx to requests of one size with an answer in between: the endpoint keeps its turns.
  let blast = 0;
  const twice = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    if (host(url) === "eth-mainnet.public.blastapi.io" && (++blast === 2 || blast === 4)) return new Response("bad gateway", { status: 502 });
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const kept = kitWatchRpc("eip155:1", { fetchImpl: twice, blockBatch: 5, scanEndpoints: ETH_SCAN });
  for (let n = 100; n < 200; n += 5) await kept.eachBlocks(n, n + 4, () => undefined);
  assert.ok(blast > 6, `still asked after its second 502 (${blast} requests)`);
  // An endpoint that refused a batch's size twice in a row is out for that size only. When the
  // others are then rate-limited, the split batch is still offered to it: before, it was out for
  // the run, every endpoint counted as limited, and the scan stopped without a split, run after run.
  const sent: string[] = [];
  let tenderly = 0;
  const mixed = (async (url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    const ok = () => new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
    if (host(url) === "eth-mainnet.public.blastapi.io") {
      sent.push(`${req.length}:${req.length > 3 ? 500 : 200}`);
      return req.length > 3 ? new Response("batch too large", { status: 500 }) : ok();
    }
    return host(url) === "mainnet.gateway.tenderly.co" && ++tenderly <= 3 ? ok() : new Response("rate limited", { status: 429 });
  }) as unknown as typeof fetch;
  const read: number[] = [];
  await kitWatchRpc("eip155:1", { fetchImpl: mixed, blockBatch: 10, scanEndpoints: ETH_SCAN }).eachBlocks(100, 199, (blocks) => void read.push(...blocks.map((b) => Number.parseInt(b.number, 16))));
  assert.deepEqual(read, Array.from({ length: 100 }, (_, i) => 100 + i), "every block, in order");
  assert.deepEqual(sent.slice(0, 4), ["10:500", "10:500", "5:500", "2:200"], "refused at 10 twice, then offered the split batches");
  assert.ok(sent.slice(4).every((s) => s === "2:200"), sent.join(" "));
  // An answer to a chain id or to a head's confirmation ends the count as well: a 5xx before it and one after are not two in a row.
  for (const first of ["id", "header"] as const) {
    const seen = { id: 0, header: 0, blocks: 0 };
    const tens: number[] = [];
    const between = (async (url: string, init: RequestInit) => {
      const req = JSON.parse(String(init.body)) as Req[];
      const kind = req[0]?.method === "eth_chainId" ? "id" : req[0]?.params[1] === false ? "header" : "blocks";
      if (host(url) === "eth-mainnet.public.blastapi.io") {
        const nth = ++seen[kind];
        if (kind === "blocks") tens.push(req.length);
        if (nth === 1 && (kind === first || kind === "blocks")) return new Response("down", { status: 503 });
      }
      return chainCheck(init, 1) ?? new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
    }) as unknown as typeof fetch;
    const rpc = kitWatchRpc("eip155:1", { fetchImpl: between, blockBatch: 10, scanEndpoints: ETH_SCAN });
    if (first === "header") for (const n of [100, 101]) await rpc.confirm(n);
    await rpc.eachBlocks(100, 199, () => undefined);
    assert.deepEqual([seen.id, seen.header], first === "id" ? [2, 0] : [1, 2], `a 503 to its first ${first} request, an answer to the next`);
    assert.ok(tens.length > 2 && tens.every((n) => n === 10), `after a 503 to its ${first} request, an answer, and one 503 to 10 blocks, it is asked for 10 again (${tens.join(",")})`);
  }
  // An endpoint that is down is asked down to a single block, twice, and then no more. Each refusal's body is cancelled, not left open.
  let open = 0;
  const large = (async (_url: string, init: RequestInit) => chainCheck(init, 1) ?? new Response(new ReadableStream({ start: () => void open++, cancel: () => void open-- }), { status: 503 })) as unknown as typeof fetch;
  const errors: string[] = [];
  let requests = 0;
  const counted = (async (url: string, init: RequestInit) => {
    if (!chainCheck(init, 1)) requests++;
    return large(url, init);
  }) as unknown as typeof fetch;
  const sole = kitWatchRpc("eip155:1", { fetchImpl: counted, blockBatch: 4, batch: 4, scanEndpoints: ["https://eth-mainnet.public.blastapi.io"] });
  for (let i = 0; i < 4; i++) await sole.eachBlocks(100, 103, () => undefined).catch((err: unknown) => void errors.push(String(err)));
  assert.equal(requests, 4, "4 blocks, 2, 1 and 1 again");
  assert.equal(open, 0, "no refusal's body is left open");
  assert.deepEqual(errors, [
    "Error: blocks 100-100 unavailable (eth-mainnet.public.blastapi.io: HTTP 503)",
    "Error: blocks 100-100 unavailable (eth-mainnet.public.blastapi.io: HTTP 503)",
    "Error: blocks 100-100 unavailable (eth-mainnet.public.blastapi.io: HTTP 503 twice in a row in this run)",
    "Error: blocks 100-100 unavailable (eth-mainnet.public.blastapi.io: HTTP 503 twice in a row in this run)",
  ]);
});

test("blocks: an answer past the size cap is dropped unread and the batch is split; no endpoint leaves the run for it (2026-12-04 review)", async () => {
  // Before this fix the whole body was read: one of hundreds of MB ended the isolate, and the lease stayed held for 5 minutes.
  const sizes: number[] = [];
  let pulled = 0;
  const endless = () =>
    new ReadableStream<Uint8Array>({
      pull(controller) {
        pulled++;
        controller.enqueue(new Uint8Array(1024).fill(0x20));
      },
    });
  const fetchImpl = (async (_url: string, init: RequestInit) => {
    const checked = chainCheck(init, 1);
    if (checked) return checked;
    const req = JSON.parse(String(init.body)) as Req[];
    sizes.push(req.length);
    if (req.length > 2) return new Response(endless());
    return new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  const rpc = kitWatchRpc("eip155:1", { fetchImpl, blockBatch: 4, scanEndpoints: ETH_SCAN, maxBodyBytes: 5000 });
  const got: number[] = [];
  await rpc.eachBlocks(100, 109, (blocks) => void got.push(...blocks.map((b) => Number.parseInt(b.number, 16))));
  assert.deepEqual(got, Array.from({ length: 10 }, (_, i) => 100 + i), "every block, in order");
  assert.deepEqual(sizes, [4, 4, 4, 2, 2, 2, 2, 2], "4 is too large at all three endpoints; 2 gets through, and all three are still asked");
  assert.ok(pulled <= 3 * 8, `each oversized body is left after about 5 KB (${pulled} chunks of 1 KB read in all)`);
  // A single block past the cap fails, and says so; a declared length past it is not read at all.
  const declared = { pulled: 0, cancelled: 0 };
  const unread = () =>
    new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          declared.pulled++;
          controller.enqueue(new Uint8Array(1024).fill(0x20));
        },
        cancel: () => void declared.cancelled++,
      },
      { highWaterMark: 0 },
    );
  const huge = (async (url: string, init: RequestInit) => chainCheck(init, 1) ?? (url.includes("tenderly") ? new Response(unread(), { headers: { "content-length": "6000" } }) : new Response(endless()))) as unknown as typeof fetch;
  await assert.rejects(kitWatchRpc("eip155:1", { fetchImpl: huge, blockBatch: 1, scanEndpoints: ETH_SCAN, maxBodyBytes: 5000 }).eachBlocks(100, 100, () => undefined), /^Error: blocks 100-100 unavailable \((?:[a-z0-9.-]+: answer over 5000 bytes(?:; )?){3}\)$/u);
  assert.deepEqual(declared, { pulled: 0, cancelled: 1 }, "no chunk of the body with a declared length is read, and it is cancelled");
});

test("cron: a chain's error keeps what every endpoint answered, the longest reasons included (2026-12-04 review)", async () => {
  // Nine endpoints that each answered `HTTP 429 earlier in this run` take about 500 characters; 400 cut them.
  const kv = seeded();
  const stub = chainStub({ head: 800 });
  const base = SCAN_ENDPOINTS["eip155:8453"] ?? [];
  // One endpoint serves Base's blocks up to 499 and is rate-limited after; every other one is rate-limited from the start.
  const limited = (async (url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req | Req[];
    const blocks = Array.isArray(req) ? req.filter((r) => r.method === "eth_getBlockByNumber" && r.params[1] === true).map((r) => Number.parseInt(String(r.params[0]), 16)) : [];
    if (CHAIN_OF_URL.get(url) === 8453 && blocks.length && (url !== base[0] || blocks.some((n) => n >= 500))) return new Response("rate limited", { status: 429 });
    return stub(url, init);
  }) as unknown as typeof fetch;
  const stats = (await runKitWatch({ RATE: kv }, { fetchImpl: limited, now: T })) as KitWatchStats;
  const error = stats.chains["eip155:8453"]?.error ?? "";
  assert.match(error, /^Error: blocks \d+-\d+ unavailable \(.*\)$/u, "the whole reason, to its closing bracket");
  assert.equal(error.split("; ").length, base.length, "one reason per endpoint");
  assert.equal(error.split("HTTP 429 earlier in this run").length - 1, base.length - 1);
  assert.ok(error.length > 400 && error.length <= 700, `${error.length} characters`);
});

test("reads: a chain id, a head and a code read have caps of their own, far under a block answer's (2026-12-05 review)", async () => {
  // Before this fix every request read up to the blocks' 32 MB, though a head is a few dozen bytes.
  const padded = (req: Req[], bytes: number) => new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_chainId" ? "0x1" : "0x64", pad: "a".repeat(Math.ceil(bytes / req.length)) }))));
  const heads = (async (_url: string, init: RequestInit) => padded(JSON.parse(String(init.body)) as Req[], ID_BYTES_MAX)) as unknown as typeof fetch;
  await assert.rejects(kitWatchRpc("eip155:1", { fetchImpl: heads, scanEndpoints: ETH_SCAN, headGraceMs: 0 }).head(), new RegExp(`: answer over ${ID_BYTES_MAX} bytes$`, "u"));
  const ids = (async (_url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req[];
    return req.length === 1 && req[0]?.method === "eth_chainId" ? padded(req, ID_BYTES_MAX) : new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], timestamp: "0x1", transactions: [] } }))));
  }) as unknown as typeof fetch;
  await assert.rejects(kitWatchRpc("eip155:1", { fetchImpl: ids, blockBatch: 1, scanEndpoints: ETH_SCAN }).eachBlocks(100, 100, () => undefined), new RegExp(`^Error: blocks 100-100 unavailable \\((?:[a-z0-9.-]+: answer over ${ID_BYTES_MAX} bytes(?:; )?){3}\\)$`, "u"));
  // A code read past its cap is left, and the next endpoint is asked.
  let asked = 0;
  const codes = (async (_url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req[];
    return asked++ === 0 ? padded(req, CALL_BYTES_MAX) : new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: "0x6001" }))));
  }) as unknown as typeof fetch;
  assert.deepEqual(await kitWatchRpc("eip155:1", { fetchImpl: codes }).call([{ method: "eth_getCode", params: [addr(1), "latest"] }]), ["0x6001"]);
  assert.equal(asked, 2);
  // So is the block that confirms a head (asked for without its transactions).
  const headers = (async (_url: string, init: RequestInit) => {
    const req = JSON.parse(String(init.body)) as Req[];
    return req[0]?.method === "eth_chainId" ? padded(req, 0) : new Response(JSON.stringify(req.map((r) => ({ jsonrpc: "2.0", id: r.id, result: { number: r.params[0], pad: "a".repeat(CALL_BYTES_MAX) } }))));
  }) as unknown as typeof fetch;
  await assert.rejects(kitWatchRpc("eip155:1", { fetchImpl: headers, scanEndpoints: ETH_SCAN }).confirm(100), new RegExp(`^Error: block 100 not served by an endpoint other than the head's \\((?:[a-z0-9.-]+: answer over ${CALL_BYTES_MAX} bytes(?:; )?)+\\)$`, "u"));
  assert.ok(ID_BYTES_MAX < CALL_BYTES_MAX);
});

test("blocks: where the runtime fills a buffer the body is read FILL_BYTES at a time, a character split between two reads survives, and the cap still holds (2026-12-05)", async () => {
  // Before this fix the body was read as the network delivered it, a few KB per read: in production
  // a run's CPU went to about three times what it was (v0.6.31).
  const asked: number[] = [];
  let allocated = 0;
  let cancelled = 0;
  /**
   * A body as workerd gives it: `readAtLeast` takes the view's buffer (it is detached) and hands
   * the bytes back over a new one; the end is told with the last bytes, or after them.
   */
  const filling = (bytes: Uint8Array, end: "with" | "after") => {
    let offset = 0;
    let handed: ArrayBuffer | undefined;
    const body = {
      getReader: (options?: { mode?: string }) => {
        assert.equal(options?.mode, "byob");
        return {
          readAtLeast: async (min: number, view: Uint8Array) => {
            assert.equal(view.byteLength, min, "the view is the size asked for");
            asked.push(min);
            if (view.buffer !== handed) allocated++;
            const part = bytes.subarray(offset, offset + min);
            view.set(part);
            offset += part.byteLength;
            const taken = structuredClone(view.buffer as ArrayBuffer, { transfer: [view.buffer as ArrayBuffer] });
            handed = taken;
            return { done: end === "with" ? offset >= bytes.byteLength : part.byteLength === 0, value: new Uint8Array(taken, 0, part.byteLength) };
          },
          cancel: async () => void cancelled++,
          releaseLock: () => assert.fail("a reader that fills is kept"),
        };
      },
    };
    return { ok: true, status: 200, headers: new Headers(), body } as unknown as Response;
  };
  const answer = (id: number, extra: string) => JSON.stringify([{ jsonrpc: "2.0", id, result: { number: "0x64", timestamp: "0x1", transactions: [], extra } }]);
  const lead = new TextEncoder().encode(answer(1, "")).byteLength - '"}}]'.length;
  const extra = `${"a".repeat(FILL_BYTES - 1 - lead)}é${"b".repeat(100)}`;
  for (const end of ["with", "after"] as const) {
    asked.length = 0;
    allocated = 0;
    const fetchImpl = (async (_url: string, init: RequestInit) => chainCheck(init, 1) ?? filling(new TextEncoder().encode(answer((JSON.parse(String(init.body)) as Req[])[0]?.id ?? 0, extra)), end)) as unknown as typeof fetch;
    const got: unknown[] = [];
    await kitWatchRpc("eip155:1", { fetchImpl, blockBatch: 1, scanEndpoints: ETH_SCAN }).eachBlocks(100, 100, (blocks) => void got.push(...blocks));
    assert.equal((got[0] as { extra?: string } | undefined)?.extra, extra, `the two bytes of "é" arrive in different reads (end told ${end} the last bytes)`);
    assert.deepEqual(asked, Array.from({ length: end === "with" ? 2 : 3 }, () => FILL_BYTES), "a body of 64 KiB and a little is two reads, not one per network chunk");
    assert.equal(allocated, 1, "and one buffer serves them all: each read is given the one the last handed back");
  }
  // The cap: one byte past it is all that is asked for, and the rest is left.
  asked.length = 0;
  const huge = (async (_url: string, init: RequestInit) => chainCheck(init, 1) ?? filling(new Uint8Array(1_000_000).fill(0x20), "with")) as unknown as typeof fetch;
  await assert.rejects(kitWatchRpc("eip155:1", { fetchImpl: huge, blockBatch: 1, scanEndpoints: ETH_SCAN, maxBodyBytes: 5000 }).eachBlocks(100, 100, () => undefined), /^Error: blocks 100-100 unavailable \((?:[a-z0-9.-]+: answer over 5000 bytes(?:; )?){3}\)$/u);
  assert.deepEqual(asked, [5001, 5001, 5001], "5,001 bytes from each of the three endpoints");
  assert.equal(cancelled, 3, "and each body is cancelled");
  // A cap that is not a multiple of the read: the last read asks only for what is left of it, plus one.
  asked.length = 0;
  const under = (async (_url: string, init: RequestInit) => chainCheck(init, 1) ?? filling(new TextEncoder().encode(answer((JSON.parse(String(init.body)) as Req[])[0]?.id ?? 0, extra)), "with")) as unknown as typeof fetch;
  await kitWatchRpc("eip155:1", { fetchImpl: under, blockBatch: 1, scanEndpoints: ETH_SCAN, maxBodyBytes: FILL_BYTES + 500 }).eachBlocks(100, 100, () => undefined);
  assert.deepEqual(asked, [FILL_BYTES, 501]);
});

test("cron: a run that has lasted its time budget starts no further segment: earlier ones are kept, the next run resumes, nothing is skipped (2026-12-04 review)", async () => {
  // Before this fix a run had no time bound of its own: endpoints answering slowly but validly are
  // never dropped, so it could outlast its lease, and a second run then scanned the same blocks.
  const kv = seeded();
  const stub = chainStub({ head: 800 });
  let elapsed = 0;
  // Base: cursor 409, head 800 less 100 confirmations, in segments of 100 blocks; the budget runs out while the second one (510 to 609) is fetched.
  const slow = (async (url: string, init: RequestInit) => {
    if (CHAIN_OF_URL.get(url) === 8453 && String(init.body).includes('"0x1fe"')) elapsed = RUN_BUDGET_MS;
    return stub(url, init);
  }) as unknown as typeof fetch;
  const cut = (await runKitWatch({ RATE: kv }, { fetchImpl: slow, now: T, clock: () => elapsed })) as KitWatchStats;
  const base = cut.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([base.cursor, base.gaps_total ?? 0, base.error], [609, 0, `this chain's share of the run's time budget (${RUN_BUDGET_MS / 1000} s) was spent before block 610`], "the segment under way is finished and kept, no hole");
  assert.equal(cut.chains["eip155:1"]?.error, undefined, "the chain scanned before it is untouched");
  assert.equal(coverageOf(cut).complete_through["eip155:8453"], 609);
  assert.ok(RUN_BUDGET_MS < LEASE_MS);

  const resumed = (await runKitWatch({ RATE: kv }, { fetchImpl: stub, now: T + 60_000 })) as KitWatchStats;
  const base2 = resumed.chains["eip155:8453"] as ChainStats;
  assert.deepEqual([base2.cursor, base2.error, base2.gaps_total ?? 0, base2.scanned_blocks], [700, undefined, 0, 291], "resumed at 610: every block from 410 to 700 scanned once");
});

test("cron: a chain that is slow leaves the other its share of the run's time, and no block is fetched past the run's limit (2026-12-05 review)", async () => {
  // Before this fix the run had one budget and Ethereum went first: with Ethereum's endpoints slow,
  // Base started no segment, run after run. And the budget only kept segments from starting: the one
  // under way (10 batches of up to 15 s, more once split) could outlast the lease.
  const stub = chainStub({ head: 800 });
  const at = (chain: number, block: string, ms: number, clock: { ms: number }) =>
    (async (url: string, init: RequestInit) => {
      if (CHAIN_OF_URL.get(url) === chain && String(init.body).includes(`"${block}"`)) clock.ms = ms;
      return stub(url, init);
    }) as unknown as typeof fetch;
  const run = async (kv: ReturnType<typeof seeded>, fetchImpl: typeof fetch, clock: { ms: number }, now = T) => {
    const stats = (await runKitWatch({ RATE: kv }, { fetchImpl, now, clock: () => clock.ms })) as KitWatchStats;
    return { stats, eth: stats.chains["eip155:1"] as ChainStats, base: stats.chains["eip155:8453"] as ChainStats };
  };
  // Ethereum: cursor 99, blocks 100 to 114 in segments of 10. Base: 410 to 700 in segments of 100.
  // Ethereum's share (half the budget) runs out during its first segment: that one is kept, the second is not started, and Base has the rest.
  const half = { ms: 0 };
  const shared = await run(seeded(), at(1, "0x64", RUN_BUDGET_MS / 2, half), half);
  assert.deepEqual([shared.eth.cursor, shared.eth.error], [109, `this chain's share of the run's time budget (${RUN_BUDGET_MS / 2000} s) was spent before block 110`]);
  assert.deepEqual([shared.base.cursor, shared.base.error, shared.base.gaps_total ?? 0], [700, undefined, 0], "Base scans every block due");

  // Ethereum's first batch lasts the whole budget: its segment ends there, with the blocks of that
  // batch scanned and kept (given up, a chain whose endpoints are slow would stay at the same block
  // run after run), and Base still gets its share.
  const kv = seeded();
  const whole = { ms: 0 };
  const starved = await run(kv, at(1, "0x64", RUN_BUDGET_MS, whole), whole);
  assert.deepEqual([starved.eth.cursor, starved.eth.gaps_total ?? 0, starved.eth.scanned_blocks, starved.eth.error], [101, 0, 2, `blocks 102-109 not fetched: the run had lasted ${RUN_LIMIT_MS / 2000} s, this chain's limit`], "the cursor is at the last block fetched");
  assert.equal(coverageOf(starved.stats).complete_through["eip155:1"], 101);
  assert.deepEqual([starved.base.cursor, starved.base.error, starved.base.gaps_total ?? 0], [700, undefined, 0], "before, Base was asked for no block");
  const next = await run(kv, stub, { ms: 0 }, T + 60_000);
  assert.deepEqual([next.eth.cursor, next.eth.error, next.eth.gaps_total ?? 0, next.eth.scanned_blocks], [116, undefined, 0, 17], "the next run goes on from there: every block from 100 to 116 once, no hole");

  // The run's limit passes while Base's second segment is fetched: no further batch is asked for, what was fetched is kept, the next run resumes there.
  const kv2 = seeded();
  const late = { ms: 0 };
  const cut = await run(kv2, at(8453, "0x1fe", RUN_LIMIT_MS, late), late);
  const reached = cut.base.cursor ?? 0;
  assert.ok(reached >= 510 && reached < 609, `the batch that held block 510 is the last (cursor ${reached})`);
  assert.deepEqual([cut.base.gaps_total ?? 0, cut.base.scanned_blocks, cut.base.error], [0, reached - 409, `blocks ${reached + 1}-609 not fetched: the run had lasted ${RUN_LIMIT_MS / 1000} s, this chain's limit`]);
  assert.equal(coverageOf(cut.stats).complete_through["eip155:8453"], reached);
  const resumed = await run(kv2, stub, { ms: 0 }, T + 60_000);
  assert.deepEqual([resumed.base.cursor, resumed.base.error, resumed.base.gaps_total ?? 0, resumed.base.scanned_blocks], [700, undefined, 0, 291], "every block from 410 to 700 scanned once");

  // Just under the limit, the last chain's segment under way is finished and kept: it has no chain after it to leave time for.
  const near = { ms: 0 };
  const kept = await run(seeded(), at(8453, "0x1fe", RUN_LIMIT_MS - 1, near), near);
  assert.deepEqual([kept.base.cursor, kept.base.gaps_total ?? 0, kept.base.error], [609, 0, `this chain's share of the run's time budget (${RUN_BUDGET_MS / 1000} s) was spent before block 610`]);

  // The limit already passed when a chain's turn comes (the head lookup hung): nothing is fetched, nothing is skipped.
  const gone = { ms: 0 };
  const hung = (async (url: string, init: RequestInit) => {
    if (String(init.body).includes("eth_blockNumber")) gone.ms = RUN_LIMIT_MS;
    return stub(url, init);
  }) as unknown as typeof fetch;
  const none = await run(seeded(), hung, gone);
  assert.deepEqual([none.eth.cursor, none.eth.error], [99, `this chain's share of the run's time budget (${RUN_BUDGET_MS / 2000} s) was spent before block 100`]);
  assert.deepEqual([none.base.cursor, none.base.gaps_total ?? 0, none.base.error], [409, 0, `blocks 410-509 not fetched: the run had lasted ${RUN_LIMIT_MS / 1000} s, this chain's limit`]);
  assert.ok(RUN_BUDGET_MS < RUN_LIMIT_MS && RUN_LIMIT_MS < LEASE_MS);
});
