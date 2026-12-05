import { BATCH_LIMITS, endpointsFor, READ_ENDPOINTS, RPC_ENDPOINTS, rpcWithFallback, SCAN_ENDPOINTS, SIMULATION_ENDPOINTS } from "./rpc.js";
import type { BatchCall } from "./code-fingerprint.js";
import type { RawBlock, SimulateCall, WatchChain } from "./kit-watch.js";

// JSON-RPC adapters for the kit watch, shared by the Worker cron and the Node scripts.

type RpcItem = { id: number; result?: unknown; error?: unknown };
type RpcRequest = { method: string; params: unknown[] };

export type KitWatchRpc = {
  /** Batched reads in request order; an item no endpoint answered is undefined. */
  call: BatchCall;
  simulate: SimulateCall;
  head: () => Promise<number>;
  /** Throws unless an endpoint other than the ones that named the last head serves this block. */
  confirm: (block: number) => Promise<void>;
  /** Full blocks (transactions included), in order; a missing block throws (the cursor must not skip it). */
  blocks: (from: number, to: number) => Promise<RawBlock[]>;
  /**
   * The same, handed over batch by batch, so that each batch's bodies can be dropped once it is processed.
   * Resolves to the last block handed over: `to`, or an earlier one (`from - 1` for none) when `halt` said to stop.
   */
  eachBlocks: (from: number, to: number, onBatch: (blocks: RawBlock[]) => void, halt?: () => boolean) => Promise<number>;
  /** The block batch the next request would ask for (follows the blocks' size): the cron keeps it for its next run. */
  blockBatchSize: () => number;
};

/** Reads per request. */
const READ_CHUNK = 50;
/** Requests one endpoint may get per chunk: a small-batch tier fills small holes only. */
const MAX_REQUESTS_PER_ENDPOINT = 4;
/**
 * Block JSON asked for per request. A parsed full block takes several times its JSON in memory and
 * the isolate has 128 MB, so the batch follows the size of the blocks just fetched.
 */
const BLOCK_BYTES_TARGET = 2_000_000;
/**
 * The largest block answer read. An Ethereum block is at most 8 MiB of RLP (EIP-7934: 10 MiB less
 * a margin of 2), about 17 MB as JSON, so a single block always fits; an answer past this is
 * dropped unread, since a body of hundreds of MB (a hostile or broken endpoint's) would end the
 * isolate with the lease held (2026-12-04 review). The cap bounds the bytes, not what they parse
 * into: a body within it made of nothing but empty arrays still takes several times the isolate's
 * memory (2026-12-05 review), which only an endpoint that is hostile, not one that is broken, sends.
 */
export const BODY_BYTES_MAX = 16 * BLOCK_BYTES_TARGET;
/**
 * The largest answer read to the other requests (2026-12-05 review: they shared the blocks' cap).
 * A chain id and a head are a few dozen bytes. A request of 50 code reads is 2.5 MB when every
 * contract is at the size limit (24,576 bytes, twice that as hex), and a block without its
 * transactions is their hashes.
 */
export const ID_BYTES_MAX = 65_536;
export const CALL_BYTES_MAX = 4 * BLOCK_BYTES_TARGET;

/**
 * Bytes asked of the body per read where the runtime can fill a buffer (`readAtLeast`, workerd).
 * A plain reader hands the body over as the network delivered it, a few KB at a time, and each read
 * is a turn of the event loop: about 300 blocks a minute on Base cost a run about three times the
 * CPU that way (v0.6.31, measured in production on 2026-12-05).
 */
export const FILL_BYTES = 65_536;

type BodyRead = { done: boolean; value?: Uint8Array | undefined };
type BodyReader = { read: () => Promise<BodyRead>; cancel: () => Promise<void> };
type FillingReader = { readAtLeast?: (min: number, view: Uint8Array) => Promise<BodyRead>; cancel: () => Promise<void>; releaseLock: () => void };

/**
 * A reader of `body` that fills up to `want()` bytes per read where the runtime can, and the plain
 * reader elsewhere. The filling reader reuses one buffer: a read's bytes are gone at the next read.
 */
function bodyReader(body: ReadableStream<Uint8Array>, want: () => number): BodyReader {
  let filling: FillingReader | undefined;
  try {
    filling = body.getReader({ mode: "byob" }) as unknown as FillingReader;
  } catch {
    filling = undefined;
  }
  const fill = filling?.readAtLeast?.bind(filling);
  if (filling && fill) {
    let buffer: ArrayBufferLike | undefined;
    return {
      read: async () => {
        const size = want();
        const read = await fill(size, new Uint8Array(buffer ?? new ArrayBuffer(FILL_BYTES), 0, size));
        // The read hands its buffer back under the bytes; one of another size is not taken for the next.
        buffer = read.value?.buffer.byteLength === FILL_BYTES ? read.value.buffer : undefined;
        return read;
      },
      cancel: () => filling.cancel(),
    };
  }
  filling?.releaseLock();
  return body.getReader();
}

/** The body as text, read in chunks; null once it passes `max` bytes (the rest is not downloaded). */
async function readBody(res: Response, max: number): Promise<string | null> {
  if (Number(res.headers.get("content-length") ?? 0) > max) {
    await res.body?.cancel().catch(() => undefined);
    return null;
  }
  if (!res.body) return res.text();
  const decoder = new TextDecoder();
  let text = "";
  let bytes = 0;
  const reader = bodyReader(res.body, () => Math.min(FILL_BYTES, max - bytes + 1));
  for (;;) {
    const { done, value } = await reader.read();
    if (value?.byteLength) {
      bytes += value.byteLength;
      if (bytes > max) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    if (done) break;
  }
  return text + decoder.decode();
}

/**
 * One batch to one endpoint: each item's result in request order (undefined when unanswered) and the
 * JSON's size; null when the call failed, with the reason handed to `onFail` (an HTTP status, a
 * timeout, a body that is not a batch answer or is larger than `maxBytes`).
 */
async function postBatch(doFetch: typeof fetch, url: string, requests: readonly RpcRequest[], timeoutMs: number, onFail?: (reason: string) => void, maxBytes = BODY_BYTES_MAX): Promise<{ results: unknown[]; bytes: number } | null> {
  const started = Date.now();
  try {
    const res = await doFetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(requests.map((r, i) => ({ jsonrpc: "2.0", id: i + 1, ...r }))), signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) {
      // The refusal's body is not read, and not left open either (2026-12-05 review).
      await res.body?.cancel().catch(() => undefined);
      onFail?.(`HTTP ${res.status}`);
      return null;
    }
    const text = await readBody(res, maxBytes);
    if (text === null) {
      onFail?.(`answer over ${maxBytes} bytes`);
      return null;
    }
    const bytes = text.length;
    const json = JSON.parse(text) as unknown;
    if (!Array.isArray(json)) {
      onFail?.("not a batch answer");
      return null;
    }
    const results: unknown[] = Array.from({ length: requests.length }, () => undefined);
    for (const item of json as RpcItem[]) {
      const k = typeof item?.id === "number" ? item.id - 1 : -1;
      if (k >= 0 && k < requests.length && item.error === undefined && item.result !== undefined && item.result !== null) results[k] = item.result;
    }
    return { results, bytes };
  } catch (err) {
    onFail?.((err as { name?: string })?.name === "TimeoutError" ? `timeout after ${Date.now() - started} ms` : String((err as { name?: string })?.name ?? "error"));
    return null;
  }
}

export function kitWatchRpc(chain: WatchChain, opts: { fetchImpl?: typeof fetch; rpc?: Record<string, string>; scan?: Record<string, string>; scanEndpoints?: readonly string[]; timeoutMs?: number; batch?: number; blockBatch?: number | undefined; turn?: number; headGraceMs?: number; maxBodyBytes?: number } = {}): KitWatchRpc {
  const doFetch = opts.fetchImpl ?? ((input: string | URL | Request, init?: RequestInit) => fetch(input, init));
  const readUrls = endpointsFor(chain, READ_ENDPOINTS, opts.rpc);
  const simUrls = endpointsFor(chain, SIMULATION_ENDPOINTS, opts.rpc);
  // `scanEndpoints` replaces the list outright (tests); `scan` puts an operator's URL first.
  const scanUrls = opts.scanEndpoints ? [...opts.scanEndpoints] : endpointsFor(chain, SCAN_ENDPOINTS, opts.scan);
  const timeoutMs = opts.timeoutMs ?? 20000;
  const maxBodyBytes = opts.maxBodyBytes ?? BODY_BYTES_MAX;
  // Base's official RPC refuses batches over 10 calls.
  const maxBatch = opts.batch ?? 10;
  // The first request is small unless an earlier run measured the blocks; later ones follow the measured size.
  let blockBatch = Math.min(maxBatch, Number.isSafeInteger(opts.blockBatch) && (opts.blockBatch as number) >= 1 ? (opts.blockBatch as number) : 2);

  // A read endpoint that failed or left holes is tried after the others for the rest of this run.
  const strikes = new Map<string, number>();
  const strike = (url: string) => strikes.set(url, (strikes.get(url) ?? 0) + 1);
  const byHealth = (urls: readonly string[]) => [...urls].sort((a, b) => (strikes.get(a) ?? 0) - (strikes.get(b) ?? 0));
  // Every request in a chunk shares one time budget; none takes more than 60% of it.
  const timeLeft = (deadline: number) => Math.min(deadline - Date.now(), Math.round(timeoutMs * 0.6));

  // A per-item rate limit or a refused batch loses nothing another endpoint can serve: each
  // endpoint, healthiest first, is sent only the items still unanswered.
  const call: BatchCall = async (requests) => {
    const out: unknown[] = Array.from({ length: requests.length }, () => undefined);
    for (let i = 0; i < requests.length; i += READ_CHUNK) {
      let missing = Array.from({ length: Math.min(READ_CHUNK, requests.length - i) }, (_, k) => i + k);
      const deadline = Date.now() + timeoutMs;
      for (const url of byHealth(readUrls)) {
        const size = BATCH_LIMITS[url] ?? READ_CHUNK;
        for (let s = 0, sent = 0; s < missing.length && sent < MAX_REQUESTS_PER_ENDPOINT && timeLeft(deadline) >= 150; s += size, sent++) {
          const part = missing.slice(s, s + size);
          const answer = await postBatch(doFetch, url, part.map((j) => requests[j] as RpcRequest), timeLeft(deadline), undefined, CALL_BYTES_MAX);
          part.forEach((j, k) => {
            if (answer?.results[k] !== undefined) out[j] = answer.results[k];
          });
          if (!answer || part.some((j) => out[j] === undefined)) strike(url);
          if (!answer) break;
        }
        missing = missing.filter((j) => out[j] === undefined);
        if (!missing.length) break;
      }
    }
    return out;
  };

  const simulate: SimulateCall = async (c, stateOverrides) => {
    const body = { jsonrpc: "2.0", id: 1, method: "eth_simulateV1", params: [{ blockStateCalls: [{ stateOverrides, calls: [c] }], traceTransfers: true, validation: false }, "latest"] };
    const json = (await rpcWithFallback(simUrls, body, timeoutMs, doFetch)) as { result?: Array<{ calls?: Array<{ status?: string; logs?: Array<{ address: string; topics: string[]; data: string }> }> }> };
    return json.result?.[0]?.calls?.[0] ?? null;
  };

  // The head comes from the endpoints in the same rotation, so no one of them takes every request,
  // and it is the higher of two endpoints' answers: one that stopped following the chain (1rpc.io's
  // Base endpoint on 2026-11-05) can neither hold a run's scan back nor show its lag as 0. The two
  // get one request each, and one more of the rotation is asked only when one of them fails; the
  // rest, the evaluation endpoints last, only when neither answers (2026-11-09 review: the second
  // ask went down the whole list, so every rate-limited endpoint and the last fallback got a request
  // each run). Once a head is in hand, an endpoint still asked gets `headGraceMs` more, not the
  // whole timeout (the third one too: 2026-11-10 review). A stale endpoint that answers at once
  // therefore wins over a current one slower than the grace: that run scans nothing, and the next
  // asks two others. An endpoint that names another chain, or none, is no answer (the chain id rides
  // with the head), and a head past the chain is caught where it could do harm: the cron skips ahead
  // only to a block that an endpoint other than the head's serves (`confirm`).
  const headGraceMs = opts.headGraceMs ?? 3000;
  // The endpoints whose answer was the last head (the highest).
  let headFrom: string[] = [];
  const head = async (): Promise<number> => {
    const order = scanOrder();
    // The chain id rides in the same request: a head from another chain, or from one that names none, is no answer.
    const ask = async (url: string, budgetMs = timeoutMs): Promise<number> => {
      let failure = "no answer";
      const answer = await postBatch(doFetch, url, [{ method: "eth_chainId", params: [] }, { method: "eth_blockNumber", params: [] }], budgetMs, (reason) => void (failure = reason), ID_BYTES_MAX);
      if (!answer) throw new Error(`${new URL(url).hostname}: ${failure}`);
      if (!learnChain(url, answer.results[0])) throw new Error(`${new URL(url).hostname}: names no chain`);
      const other = offChain(url);
      if (other) throw new Error(other);
      const n = Number.parseInt(String(answer.results[1] ?? ""), 16);
      if (!Number.isFinite(n)) throw new Error("bad block number");
      return n;
    };
    const answers: Array<{ url: string; n: number }> = [];
    const errors: unknown[] = [];
    const settle = async (urls: readonly string[]) => {
      let grace: ReturnType<typeof setTimeout> | undefined;
      await new Promise<void>((done) => {
        const wait = () => void (grace ??= setTimeout(done, headGraceMs));
        if (answers.length) wait();
        const asked = urls.map((url) =>
          ask(url).then(
            (n) => {
              answers.push({ url, n });
              wait();
            },
            (err: unknown) => void errors.push(err),
          ),
        );
        void Promise.allSettled(asked).then(() => done());
      });
      clearTimeout(grace);
    };
    await settle(order.slice(0, 2));
    const third = order[2];
    if (answers.length === 1 && errors.length === 1 && third !== undefined && rotating.includes(third)) await settle([third]);
    // Neither answered: the rest in order, the evaluation endpoints last, in one shared budget.
    const deadline = Date.now() + timeoutMs;
    for (const url of answers.length ? [] : order.slice(2)) {
      if (deadline - Date.now() < 150) break;
      const n = await ask(url, timeLeft(deadline)).catch((err: unknown) => void errors.push(err));
      if (n === undefined) continue;
      answers.push({ url, n });
      break;
    }
    if (!answers.length) throw errors[errors.length - 1];
    const max = Math.max(...answers.map((a) => a.n));
    headFrom = answers.filter((a) => a.n === max).map((a) => a.url);
    return max;
  };

  // An endpoint that serves another chain answers a head past this one, and that chain's blocks
  // too (2026-11-10 review): only another endpoint serving the block confirms the head.
  const confirm = async (n: number): Promise<void> => {
    const deadline = Date.now() + timeoutMs;
    const why: string[] = [];
    for (const url of [...rotating, ...lastResort].filter((u) => !headFrom.includes(u))) {
      const host = new URL(url).hostname;
      const held = limited.get(url) ?? offChain(url);
      if (held) {
        why.push(held);
        continue;
      }
      if (deadline - Date.now() < 150) {
        why.push(`${host}: no time left`);
        break;
      }
      if (!(await checkChain(url, timeLeft(deadline), why)) || deadline - Date.now() < 150) continue;
      const budget = timeLeft(deadline);
      const answer = await postBatch(doFetch, url, [{ method: "eth_getBlockByNumber", params: [`0x${n.toString(16)}`, false] }], budget, (reason) => failed(url, reason, budget, why), CALL_BYTES_MAX);
      if (answer) served(url);
      if (Number.parseInt((answer?.results[0] as { number?: string } | undefined)?.number ?? "", 16) === n) return;
      if (answer) why.push(`${host}: no block ${n}`);
    }
    throw new Error(`block ${n} not served by an endpoint other than the head's (${why.join("; ") || "no other endpoint"})`);
  };

  // Every block of the batch from one endpoint, or the next one. Each batch starts at the next
  // endpoint that serves no evaluation, so the volume is spread; the endpoints that serve
  // evaluations stay the last fallback, in order (not reordered by health). A failure states what
  // each endpoint answered (host names only: an operator's URL may hold a key).
  const evaluation = new Set([...(RPC_ENDPOINTS[chain] ?? []), ...(SIMULATION_ENDPOINTS[chain] ?? [])]);
  const rotating = scanUrls.filter((u) => !evaluation.has(u));
  const lastResort = scanUrls.filter((u) => evaluation.has(u));
  // An endpoint that answered 429 is not asked for blocks again in this run: more requests would
  // only prolong its limit. Nor is one that timed out twice with seconds to answer: one that hangs
  // cost each batch it led its whole share of the budget, and a run could last as long as the lease
  // (2026-11-11 review). Nor is one that answered a 5xx status twice in a row to a single request:
  // it is down, and kept every turn only to hand it to the next endpoint, which then served two
  // shares (2026-12-04 review: bloXroute answered HTTP 503 to every request). Two in a row to a
  // batch take it out for batches of that size or more only (`refused`), since some endpoints
  // refuse a large batch that way (dRPC, HTTP 500): the others share its turns at that size, and a
  // split batch is still offered to it. A 5xx to a smaller request than the last starts the count
  // again, and an answer in between ends it (2026-12-05 review: two 5xx anywhere in a run dropped
  // an endpoint that a smaller batch would have used). A 4xx or an oversized answer is not counted:
  // a smaller batch may get through. When every endpoint is limited the scan stops, and the next
  // run resumes.
  const limited = new Map<string, string>();
  const timeouts = new Map<string, number>();
  const unavailable = new Map<string, { count: number; size: number }>();
  const refused = new Map<string, number>();
  const served = (url: string) => void unavailable.delete(url);
  // The largest batch an endpoint is asked for: its known limit, and under what it refused in this run.
  const batchLimit = (url: string) => Math.min(BATCH_LIMITS[url] ?? Number.POSITIVE_INFINITY, (refused.get(url) ?? Number.POSITIVE_INFINITY) - 1);
  const failed = (url: string, reason: string, budgetMs: number, why: string[], size = 1) => {
    const host = new URL(url).hostname;
    why.push(`${host}: ${reason}`);
    if (reason === "HTTP 429") limited.set(url, `${host}: HTTP 429 earlier in this run`);
    // Given a fifth of the timeout or more (3 s in the cron), a timeout is the endpoint's, not a cut budget's.
    if (reason.startsWith("timeout") && budgetMs >= timeoutMs / 5) {
      timeouts.set(url, (timeouts.get(url) ?? 0) + 1);
      if ((timeouts.get(url) as number) >= 2) limited.set(url, `${host}: timed out twice in this run`);
    }
    if (/^HTTP 5\d\d$/u.test(reason)) {
      const before = unavailable.get(url);
      const count = before && size >= before.size ? before.count + 1 : 1;
      unavailable.set(url, { count, size: Math.min(size, before?.size ?? size) });
      if (count >= 2 && size <= 1) limited.set(url, `${host}: ${reason} twice in a row in this run`);
      else if (count >= 2) refused.set(url, Math.min(size, refused.get(url) ?? size));
    }
  };
  // What each endpoint says its chain is, asked once a run (with the head, or before its first
  // blocks). One routed to another chain answers that chain's head and blocks alike: its blocks were
  // scanned as this chain's, and on a chain's first run its head set the cursor (2026-11-11 review).
  // One that names another chain is not asked again in the run. One that does not answer, or names
  // no chain (an error, null, not a number), is asked again at its next turn, and that turn goes to
  // the next endpoint: one on another chain that answered the chain id with an error was taken as
  // checked for the whole run, and its blocks scanned as this chain's (2026-11-12 review).
  const chainNumber = Number(chain.slice(chain.indexOf(":") + 1));
  const chainOf = new Map<string, number>();
  const learnChain = (url: string, result: unknown): boolean => {
    const id = typeof result === "string" && /^0x[0-9a-f]{1,16}$/iu.test(result) ? Number.parseInt(result, 16) : Number.NaN;
    if (!Number.isSafeInteger(id)) return false;
    chainOf.set(url, id);
    return true;
  };
  const offChain = (url: string): string | undefined => {
    const id = chainOf.get(url);
    return id !== undefined && id !== chainNumber ? `${new URL(url).hostname}: serves chain ${id}` : undefined;
  };
  const checkChain = async (url: string, budgetMs: number, why: string[]): Promise<boolean> => {
    if (!chainOf.has(url)) {
      const answer = await postBatch(doFetch, url, [{ method: "eth_chainId", params: [] }], budgetMs, (reason) => failed(url, reason, budgetMs, why), ID_BYTES_MAX);
      if (!answer) return false;
      served(url);
      if (!learnChain(url, answer.results[0])) {
        why.push(`${new URL(url).hostname}: names no chain`);
        return false;
      }
    }
    const other = offChain(url);
    if (other) why.push(other);
    return !other;
  };
  // A batch rotates over the endpoints that accept its size (BATCH_LIMITS) and are not limited, so
  // turns stay even: one that cannot take it would hand its turn to the next, which then takes two.
  // The first turn is the caller's (the cron passes the minute): a run makes few requests, and
  // starting each at the same endpoint would give it every Ethereum batch.
  let turn = Math.max(0, Math.trunc(opts.turn ?? 0));
  const scanOrder = (size = 1): string[] => {
    const able = rotating.filter((u) => !limited.has(u) && !offChain(u) && size <= batchLimit(u));
    const k = able.length ? turn++ % able.length : 0;
    return [...able.slice(k), ...able.slice(0, k), ...rotating.filter((u) => !able.includes(u)), ...lastResort];
  };
  const fetchBlocks = async (numbers: number[]): Promise<{ blocks: RawBlock[]; bytes: number }> => {
    const deadline = Date.now() + timeoutMs;
    const why: string[] = [];
    for (const url of scanOrder(numbers.length)) {
      const host = new URL(url).hostname;
      const held = limited.get(url) ?? offChain(url);
      if (held) {
        why.push(held);
        continue;
      }
      if (timeLeft(deadline) < 150) {
        why.push(`${host}: no time left`);
        break;
      }
      if (numbers.length > batchLimit(url)) continue;
      if (!(await checkChain(url, timeLeft(deadline), why)) || timeLeft(deadline) < 150) continue;
      const budget = timeLeft(deadline);
      const answer = await postBatch(doFetch, url, numbers.map((b) => ({ method: "eth_getBlockByNumber", params: [`0x${b.toString(16)}`, true] })), budget, (reason) => failed(url, reason, budget, why, numbers.length), maxBodyBytes);
      if (answer) served(url);
      const blocks = (answer?.results ?? []) as Array<RawBlock | undefined>;
      if (answer && numbers.every((b, i) => Array.isArray(blocks[i]?.transactions) && Number.parseInt(blocks[i]?.number ?? "", 16) === b)) return { blocks: blocks as RawBlock[], bytes: answer.bytes };
      if (answer) why.push(`${host}: incomplete`);
    }
    throw new Error(`blocks ${numbers[0]}-${numbers[numbers.length - 1]} unavailable (${why.join("; ")})`);
  };

  // A batch no endpoint served in time is split: smaller requests get through where large ones do
  // not (a cron placed far from the RPCs downloads slowly), and the batch stays at most that size for
  // the rest of the run. A single block no endpoint serves ends the fetch: the cursor must not skip it.
  let ceiling = maxBatch;
  const eachBlocks = async (from: number, to: number, onBatch: (blocks: RawBlock[]) => void, halt?: () => boolean): Promise<number> => {
    for (let n = from; n <= to; ) {
      // The caller's time limit: no further batch is asked for, and the caller has every block before this one.
      if (halt?.()) return n - 1;
      const numbers = Array.from({ length: Math.min(blockBatch, to - n + 1) }, (_, i) => n + i);
      let fetched: { blocks: RawBlock[]; bytes: number };
      try {
        fetched = await fetchBlocks(numbers);
      } catch (err) {
        // A single block, or every endpoint rate-limited: a smaller request would fare no better.
        if (numbers.length === 1 || scanUrls.every((u) => limited.has(u) || offChain(u))) throw err;
        ceiling = Math.max(1, Math.floor(numbers.length / 2));
        blockBatch = ceiling;
        continue;
      }
      onBatch(fetched.blocks);
      blockBatch = Math.max(1, Math.min(ceiling, Math.floor((BLOCK_BYTES_TARGET * numbers.length) / Math.max(1, fetched.bytes))));
      n += numbers.length;
    }
    return to;
  };

  const blocks = async (from: number, to: number): Promise<RawBlock[]> => {
    const out: RawBlock[] = [];
    await eachBlocks(from, to, (batch) => void out.push(...batch));
    return out;
  };

  return { call, simulate, head, confirm, blocks, eachBlocks, blockBatchSize: () => blockBatch };
}
