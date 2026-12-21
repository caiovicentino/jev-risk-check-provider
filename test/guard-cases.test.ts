// eval/guard.ts reads its cases by hash. On 2026-12-21 Blockscout answered all 284 with a Cloudflare
// challenge, and the run wrote a report of zeros with status 0 (eval/guard-cases.ts).
import { test } from "node:test";
import assert from "node:assert";
import { BLOCKSCOUT, MIN_FETCHED_PER_CENT, fetchTx, requireCases, type CaseDeps } from "../eval/guard-cases.js";

const HASH = "0xa9af1e2c640c38712a305805f8665a4073b75ff405e63c69931ce0739c0a0a63";
const FROM = "0x1111111111111111111111111111111111111111";
const TO = "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45";
const RPC_A = "https://rpc-a.example";
const RPC_B = "https://rpc-b.example";
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const challenge = () => new Response("<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>", { status: 403, headers: { "cf-mitigated": "challenge" } });
const explorerTx = { hash: HASH, from: { hash: FROM }, to: { hash: TO }, value: "1500000000000000000", raw_input: "0x095ea7b3" };
const nodeTx = { hash: HASH, from: FROM, to: TO.toLowerCase(), value: "0x14d1120d7b160000", input: "0x095ea7b3" };
const result = (tx: unknown) => json({ jsonrpc: "2.0", id: 1, result: tx });

type Answer = (() => Response) | Error;
function world(o: { blockscout: Answer[]; rpc?: Record<string, Answer> }) {
  const events: string[] = [];
  let asked = 0;
  const give = (a: Answer | undefined): Response => {
    if (a === undefined) throw new Error("not to be asked");
    if (a instanceof Error) throw a;
    return a();
  };
  const deps: CaseDeps = {
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.startsWith(BLOCKSCOUT)) {
        events.push(`GET ${url} ${new Headers(init?.headers).get("user-agent")}`);
        return give(o.blockscout[asked++]);
      }
      events.push(`POST ${url} ${String(init?.body)}`);
      return give(o.rpc?.[url]);
    }) as unknown as typeof fetch,
    rpcUrls: [RPC_A, RPC_B],
    sleep: async (ms) => void events.push(`sleep ${ms}`),
  };
  return { deps, events };
}
const GET = `GET ${BLOCKSCOUT}/transactions/${HASH} x402check-eval/guard`;
const call = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionByHash", params: [HASH] });

test("Blockscout's answer is the case, and no node is asked", async () => {
  const w = world({ blockscout: [() => json(explorerTx)] });
  assert.deepEqual(await fetchTx(HASH, w.deps), { from: FROM, to: TO, value: "1500000000000000000", input: "0x095ea7b3" });
  assert.deepEqual(w.events, [GET]);
  // A creation has no `to` to check: it is no case, and that is Blockscout's answer.
  const creation = world({ blockscout: [() => json({ ...explorerTx, to: null })] });
  assert.equal(await fetchTx(HASH, creation.deps), null);
  assert.deepEqual(creation.events, [GET]);
  const bare = world({ blockscout: [() => json({ from: { hash: FROM }, to: { hash: TO } })] });
  assert.deepEqual(await fetchTx(HASH, bare.deps), { from: FROM, to: TO, value: "0", input: "0x" });
});

test("a challenged Blockscout hands the case to a node, with the value in decimal as Blockscout writes it", async () => {
  const w = world({ blockscout: [challenge], rpc: { [RPC_A]: () => result(nodeTx) } });
  assert.deepEqual(await fetchTx(HASH, w.deps), { from: FROM, to: TO.toLowerCase(), value: "1500000000000000000", input: "0x095ea7b3" });
  assert.deepEqual(w.events, [GET, `POST ${RPC_A} ${call}`]);
  for (const [name, blockscout] of [
    ["HTTP 500", [() => new Response("", { status: 500 })]],
    ["HTTP 404", [() => json({ message: "Not found" }, 404)]],
    ["an answer with no sender", [() => json({ message: "ok" })]],
    ["null", [() => json(null)]],
    ["four answers of 429", [() => json({}, 429), () => json({}, 429), () => json({}, 429), () => json({}, 429)]],
    ["four failures", [new TypeError("fetch failed"), new TypeError("fetch failed"), () => new Response("<html>"), new TypeError("fetch failed")]],
  ] as Array<[string, Answer[]]>) {
    const other = world({ blockscout, rpc: { [RPC_A]: () => result(nodeTx) } });
    assert.deepEqual(await fetchTx(HASH, other.deps), { from: FROM, to: TO.toLowerCase(), value: "1500000000000000000", input: "0x095ea7b3" }, name);
    assert.equal(other.events.at(-1), `POST ${RPC_A} ${call}`, name);
  }
});

test("Blockscout is asked again after a 429 or a failure, four times at most, with a wait between", async () => {
  const w = world({ blockscout: [() => json({}, 429), new TypeError("fetch failed"), () => json({}, 429), () => json(explorerTx)] });
  assert.deepEqual(await fetchTx(HASH, w.deps), { from: FROM, to: TO, value: "1500000000000000000", input: "0x095ea7b3" });
  assert.deepEqual(w.events, [GET, "sleep 1500", GET, "sleep 800", GET, "sleep 4500", GET]);
  const limited = world({ blockscout: [() => json({}, 429), () => json({}, 429), () => json({}, 429), () => json({}, 429), () => json(explorerTx)], rpc: { [RPC_A]: () => result(nodeTx) } });
  await fetchTx(HASH, limited.deps);
  assert.deepEqual(limited.events, [GET, "sleep 1500", GET, "sleep 3000", GET, "sleep 4500", GET, "sleep 6000", `POST ${RPC_A} ${call}`]);
});

test("a node's answer is a case only when it is this transaction, whole", async () => {
  // The next node is asked when one fails, answers an error, or answers another transaction or none.
  for (const [name, first] of [
    ["HTTP 429", () => new Response("", { status: 429 })],
    ["an error", () => json({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "limit exceeded" } })],
    ["no such transaction", () => result(null)],
    ["another transaction", () => result({ ...nodeTx, hash: `0x${"b".repeat(64)}` })],
    ["a transaction that names no hash", () => result({ from: FROM, to: TO, value: "0x0", input: "0x" })],
    ["a failure", new TypeError("fetch failed")],
  ] as Array<[string, Answer]>) {
    const w = world({ blockscout: [challenge], rpc: { [RPC_A]: first, [RPC_B]: () => result({ ...nodeTx, hash: HASH.toUpperCase().replace("0X", "0x") }) } });
    assert.deepEqual(await fetchTx(HASH, w.deps), { from: FROM, to: TO.toLowerCase(), value: "1500000000000000000", input: "0x095ea7b3" }, name);
    assert.deepEqual(w.events, [GET, `POST ${RPC_A} ${call}`, `POST ${RPC_B} ${call}`], name);
  }
  const none = world({ blockscout: [challenge], rpc: { [RPC_A]: () => result(null), [RPC_B]: new TypeError("fetch failed") } });
  assert.equal(await fetchTx(HASH, none.deps), null);
  for (const [name, tx] of [
    ["a creation", { ...nodeTx, to: null }],
    ["no sender", { ...nodeTx, from: undefined }],
    ["a sender that is no address", { ...nodeTx, from: "0x1234" }],
    ["a value in decimal", { ...nodeTx, value: "1500000000000000000" }],
    ["an empty value", { ...nodeTx, value: "0x" }],
    ["no value", { ...nodeTx, value: undefined }],
    ["input that is not hex", { ...nodeTx, input: "0xzz" }],
    ["no input", { ...nodeTx, input: undefined }],
  ] as Array<[string, unknown]>) {
    const w = world({ blockscout: [challenge], rpc: { [RPC_A]: () => result(tx) } });
    assert.equal(await fetchTx(HASH, w.deps), null, name);
    assert.deepEqual(w.events, [GET, `POST ${RPC_A} ${call}`], `${name}: a whole answer that is no case is not asked of the next node`);
  }
  const zero = world({ blockscout: [challenge], rpc: { [RPC_A]: () => result({ ...nodeTx, value: "0x0", input: "0x" }) } });
  assert.deepEqual(await fetchTx(HASH, zero.deps), { from: FROM, to: TO.toLowerCase(), value: "0", input: "0x" });
});

test("a run that read too few of its cases writes no report", () => {
  assert.equal(MIN_FETCHED_PER_CENT, 90);
  for (const [fetched, total] of [[284, 284], [256, 284], [9, 10], [1, 1]] as const) assert.doesNotThrow(() => requireCases(fetched, total), `${fetched} of ${total}`);
  for (const [fetched, total] of [[0, 284], [255, 284], [8, 10], [0, 1], [0, 0]] as const) {
    assert.throws(() => requireCases(fetched, total), new Error(`only ${fetched} of ${total} transactions could be read (at least 90% are needed): no report is written`), `${fetched} of ${total}`);
  }
});
