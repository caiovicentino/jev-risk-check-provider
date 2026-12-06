// A bearer token from the environment or a file (scripts/bearer.ts): one that cannot be a header
// value is never sent, because Node's fetch prints the whole value in its error (2026-12-06 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { bearerToken } from "../scripts/bearer.js";
import { headCommit } from "../scripts/update-threat-feeds.js";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const BROKEN = ["s3cret-first\ns3cret-second", "s3cret\u0000tail", "s3cret tail", "s3cr\u00e9t", "s3cret\u2603"];

test("bearer token: trimmed when it is one token, and dropped without its value when it is not", () => {
  const said: string[] = [];
  const warn = (line: string) => void said.push(line);
  assert.equal(bearerToken("tok-abcDEF123._~+/=", "T", warn), "tok-abcDEF123._~+/=");
  assert.equal(bearerToken("  x402c_token\n", "T", warn), "x402c_token", "the line break a file ends with");
  for (const none of [undefined, null, "", " \n"]) assert.equal(bearerToken(none, "T", warn), undefined);
  assert.deepEqual(said, [], "no token is not a warning");
  for (const broken of BROKEN) assert.equal(bearerToken(broken, "the token", warn), undefined, JSON.stringify(broken));
  assert.equal(said.length, BROKEN.length);
  for (const line of said) {
    assert.match(line, /^the token is not one token/u);
    assert.doesNotMatch(line, /s3cr/u);
  }
});

test("commit lookup: a token with a line break inside it is not sent, and never printed", async () => {
  // As fetch does: before this fix the header threw `Headers.append: "Bearer s3cret-first\ns3cret-second" is an invalid header value.`,
  // and the script printed that error.
  const sent: Array<string | null> = [];
  const doFetch = (async (_url: string, init?: RequestInit) => {
    sent.push(new Headers(init?.headers).get("authorization"));
    return new Response(JSON.stringify({ sha: SHA, commit: { committer: { date: "2026-12-06T05:00:00Z" } } }));
  }) as unknown as typeof fetch;
  const warned: string[] = [];
  const warn = console.warn;
  console.warn = (...args: unknown[]) => void warned.push(args.join(" "));
  try {
    for (const broken of BROKEN) assert.equal((await headCommit("MetaMask/eth-phishing-detect", broken, doFetch)).sha, SHA, JSON.stringify(broken));
    assert.equal((await headCommit("MetaMask/eth-phishing-detect", "t0ken\n", doFetch)).sha, SHA);
  } finally {
    console.warn = warn;
  }
  assert.deepEqual(sent, [...BROKEN.map(() => null), "Bearer t0ken"]);
  assert.equal(warned.length, BROKEN.length);
  for (const line of warned) {
    assert.match(line, /^MetaMask\/eth-phishing-detect commit lookup: the GitHub token is not one token/u);
    assert.doesNotMatch(line, /s3cr/u);
  }
});

test("bearer token: every script that writes an Authorization header from the environment or a file checks the token first", () => {
  // eval/security-v5.ts accepts only the credit token's exact shape, which is stricter.
  const shaped = /const probeToken = \/\^x402c_\[A-Za-z0-9_-\]\{43\}\$\/\.test\(existing\) \? existing : "";/u;
  const holders: string[] = [];
  for (const dir of ["scripts", "eval"]) {
    for (const name of readdirSync(new URL(`../${dir}/`, import.meta.url)).filter((n) => n.endsWith(".ts"))) {
      const source = readFileSync(new URL(`../${dir}/${name}`, import.meta.url), "utf8");
      if (!source.includes("Authorization: `Bearer ${")) continue;
      holders.push(`${dir}/${name}`);
      assert.ok(name === "security-v5.ts" ? shaped.test(source) : source.includes("bearerToken("), `${dir}/${name}`);
    }
  }
  assert.deepEqual(holders.sort(), ["eval/disconnect.ts", "eval/security-v5.ts", "scripts/daily-check.ts", "scripts/sync-embedded-feeds.ts", "scripts/update-threat-feeds.ts"]);
});
