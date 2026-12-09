// A bearer token from the environment or a file (scripts/bearer.ts): one that cannot be a header
// value is never sent, because Node's fetch prints the whole value in its error (2026-12-06 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { bearerToken, envToken } from "../scripts/bearer.js";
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

test("environment token: a usable one stays, trimmed; one that cannot be sent leaves the environment, for a library or a child that reads it", () => {
  const name = "X402CHECK_TEST_BEARER_TOKEN";
  // The environment cannot hold a NUL: the value ends there.
  const inEnvironment = BROKEN.filter((b) => !b.includes("\u0000"));
  const said: string[] = [];
  const warn = (line: string) => void said.push(line);
  try {
    process.env[name] = " t0ken\n";
    assert.equal(envToken(name, warn), "t0ken");
    assert.equal(process.env[name], "t0ken");
    for (const broken of inEnvironment) {
      process.env[name] = broken;
      assert.equal(envToken(name, warn), undefined, JSON.stringify(broken));
      assert.equal(process.env[name], undefined, JSON.stringify(broken));
    }
    assert.equal(envToken(name, warn), undefined, "not set");
  } finally {
    delete process.env[name];
  }
  assert.equal(said.length, inEnvironment.length);
  for (const line of said) {
    assert.match(line, /^X402CHECK_TEST_BEARER_TOKEN is not one token/u);
    assert.doesNotMatch(line, /s3cr/u);
  }
});

/** Every script file under scripts/, eval/ and demo/, with its source. */
function scriptSources(): Array<{ file: string; source: string }> {
  const out: Array<{ file: string; source: string }> = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(new URL(`../${dir}/`, import.meta.url), { withFileTypes: true })) {
      const file = `${dir}/${entry.name}`;
      if (entry.isDirectory()) walk(file);
      else if (/\.(ts|mts|cts|js|mjs|cjs)$/u.test(entry.name)) out.push({ file, source: readFileSync(new URL(`../${file}`, import.meta.url), "utf8") });
    }
  };
  for (const dir of ["scripts", "eval", "demo"]) walk(dir);
  return out;
}

/**
 * Whether an import line makes its module run. tsx drops an import whose names the file never uses, and a
 * type import, and the module is then never evaluated (2026-12-09 review). `rest` is the file without that line.
 */
function importRuns(line: string, rest: string): boolean {
  if (/^import\s+["']/u.test(line)) return true;
  if (/^import\s+type\b/u.test(line)) return false;
  const names = (line.match(/\{([^}]*)\}/u)?.[1] ?? "")
    .split(",")
    .map((name) => name.trim())
    .filter((name) => name && !/^type\s/u.test(name))
    .map((name) => name.split(/\s+as\s+/u).pop() ?? "");
  return names.some((name) => new RegExp(`(?<![\\w$])${name.replace(/\$/gu, "\\$")}(?![\\w$])`, "u").test(rest));
}

test("bearer token: every script that writes a secret into a header checks it first, and each such header is counted", () => {
  // eval/security-v5.ts accepts only the credit token's exact shape, which is stricter.
  // The token it mints passes the same test before it is sent (2026-12-08 review); it is saved when it is one token, whatever its shape (2026-12-09 review).
  const shaped = /const CREDIT_TOKEN = \/\^x402c_\[A-Za-z0-9_-\]\{43\}\$\/;[\s\S]*const probeToken = CREDIT_TOKEN\.test\(existing\) \? existing : "";[\s\S]*paidFor = \(typeof bought\.json\?\.token === "string" \? bearerToken\(bought\.json\.token, [\s\S]*const minted = CREDIT_TOKEN\.test\(paidFor\) \? paidFor : "";\n\s*const token = probeToken \|\| minted;/u;
  // A header built from a variable: `Bearer ${...}`, "Bearer " + ..., an API key header, a cookie.
  const header = /Bearer\s*(?:\$\{|["'`]\s*\+)|x-api-key|["'`]cookie["'`]|\bcookie\s*:/giu;
  const holders: Record<string, number> = {};
  for (const { file, source } of scriptSources()) {
    const count = source.match(header)?.length ?? 0;
    if (count === 0) continue;
    holders[file] = count;
    assert.ok(file === "eval/security-v5.ts" ? shaped.test(source) : source.includes("bearerToken("), file);
  }
  // A new header in one of these files, or a new file, changes this table: check where its token comes from, then count it here.
  assert.deepEqual(holders, { "eval/disconnect.ts": 2, "eval/security-v5.ts": 3, "scripts/daily-check.ts": 3, "scripts/sync-embedded-feeds.ts": 1, "scripts/update-threat-feeds.ts": 1 });
});

test("model keys: every script that calls the model reads its keys through eval/model-keys.ts", () => {
  for (const { file, source } of scriptSources()) {
    if (file === "eval/model-keys.ts") {
      assert.match(source, /envToken\("TYPESAFE_API_KEY"\)/u);
      assert.match(source, /envToken\("AI_GATEWAY_API_KEY"\)/u);
      // The credential the AI SDK falls back to when there is no gateway key (2026-12-08 review).
      assert.match(source, /envToken\("VERCEL_OIDC_TOKEN"\)/u);
      continue;
    }
    assert.doesNotMatch(source, /process\.env\.(?:TYPESAFE_API_KEY|AI_GATEWAY_API_KEY|VERCEL_OIDC_TOKEN)|process\.env\[["'`](?:TYPESAFE_API_KEY|AI_GATEWAY_API_KEY|VERCEL_OIDC_TOKEN)/u, `${file} reads a model key on its own`);
    if (!/new (?:Gateway)?JevClient\(|from "ai"|import\("ai"\)/u.test(source)) continue;
    // Its first import: imports are evaluated in order, and a module evaluated before it could read a key unchecked.
    const first = source.match(/^import .*$/mu)?.[0] ?? "";
    assert.match(first, /model-keys\.js";$/u, `${file} calls the model and does not import eval/model-keys.ts first`);
    assert.ok(importRuns(first, source.replace(first, "")), `${file} imports eval/model-keys.ts in a form that is dropped when the script is compiled`);
  }
});

test("model keys: an import that the compiler drops does not count as importing the module", () => {
  assert.ok(importRuns('import "./model-keys.js";', ""));
  assert.ok(importRuns('import { gatewayKey } from "./model-keys.js";', "const key = gatewayKey();"));
  assert.ok(importRuns('import { gatewayKey as key, typesafeKey } from "./model-keys.js";', "run(key);"));
  assert.ok(!importRuns('import { gatewayKey } from "./model-keys.js";', "const gatewayKeys = 1;"), "a name that is never used");
  assert.ok(!importRuns('import { gatewayKey as key } from "./model-keys.js";', "gatewayKey();"), "the name it was imported under is what counts");
  assert.ok(!importRuns('import type { Keys } from "./model-keys.js";', "const k: Keys = {};"), "a type import");
  assert.ok(!importRuns('import { type Keys } from "./model-keys.js";', "const k: Keys = {};"), "a type name");
  assert.ok(!importRuns('import {} from "./model-keys.js";', ""));
});
