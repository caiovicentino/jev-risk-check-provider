// The model key is checked before it becomes a header value (src/jev.ts, src/token.ts). Under Node,
// fetch names the whole value in its error when a header holds a line break, and JevClient threw that
// error on as "network error: …", which the local server and the evaluations print (2026-12-07 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JevClient, JevUnavailableError } from "../src/jev.js";
import { isOneToken } from "../src/token.js";
import { bearerToken } from "../scripts/bearer.js";

const ANSWER = { model: "jev-1.13.0", answers: {}, usage: { input_tokens: 1, output_tokens: 1 } };

function recorder(): { fetchImpl: typeof fetch; sent: string[] } {
  const sent: string[] = [];
  const fetchImpl = (async (_url: string, init: { headers: Record<string, string> }) => {
    sent.push(init.headers.Authorization ?? "");
    return new Response(JSON.stringify(ANSWER), { status: 200, headers: { "Content-Type": "application/json" } });
  }) as unknown as typeof fetch;
  return { fetchImpl, sent };
}

test("a model key that is not one token is never sent, and its value is in no error", async () => {
  for (const apiKey of ["sk-live-abc\ndef", "sk-live-abc\r\nX-Injected: 1", "sk-live\u0000abc", "sk live abc", "sk-live-ábc", "", "  \n"]) {
    const { fetchImpl, sent } = recorder();
    const started = Date.now();
    const failure = await new JevClient({ apiKey, fetchImpl }).systemOne({}, {}).then(
      () => null,
      (err: unknown) => err,
    );
    assert.ok(failure instanceof JevUnavailableError, JSON.stringify(apiKey));
    assert.match(failure.message, /^the model key is not one token/u);
    for (const part of apiKey.split(/\s+/u).filter((x) => x.length > 3)) assert.ok(!String(failure.stack).includes(part), "the error names no part of the key");
    assert.deepEqual(sent, [], "no request");
    assert.ok(Date.now() - started < 400, "and no retry");
  }
});

test("a model key with space around it is sent trimmed, and a usable key as it is", async () => {
  for (const [apiKey, header] of [
    ["sk-live-abc\n", "Bearer sk-live-abc"],
    ["  sk-live-abc\r\n", "Bearer sk-live-abc"],
    ["test", "Bearer test"],
    ["!~-._+/=", "Bearer !~-._+/="],
  ] as const) {
    const { fetchImpl, sent } = recorder();
    const out = await new JevClient({ apiKey, fetchImpl }).systemOne({}, {});
    assert.equal(out.modelId, "jev-1.13.0");
    assert.deepEqual(sent, [header]);
  }
});

test("one rule for what a header may carry: the scripts' check is the provider's", () => {
  for (const value of ["a", "x402c_" + "a".repeat(43), "!~"]) assert.equal(isOneToken(value), true, value);
  for (const value of ["", " ", "a b", "a\nb", "a\tb", "a\u0000b", "a\u007fb", "ã", "a\u2028b"]) assert.equal(isOneToken(value), false, JSON.stringify(value));
  assert.equal(bearerToken("a\nb", "X", () => undefined), undefined);
  assert.equal(bearerToken(" ab \n", "X", () => undefined), "ab");
  assert.match(readFileSync(new URL("../scripts/bearer.ts", import.meta.url), "utf8"), /if \(isOneToken\(token\)\) return token;/u);
  // JevClient builds its header from the checked key only.
  const source = readFileSync(new URL("../src/jev.ts", import.meta.url), "utf8");
  assert.match(source, /this\.apiKey = isOneToken\(apiKey\) \? apiKey : "";/u);
  assert.equal(source.match(/config\.apiKey/gu)?.length, 1);
});
