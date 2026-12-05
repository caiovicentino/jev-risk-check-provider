// The MetaMask feed's upstream commit lookup (scripts/update-threat-feeds.ts): authenticated when a
// token is set, so that it does not share a CI runner's rate limit, and never to another host.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { headCommit } from "../scripts/update-threat-feeds.js";

const SHA = "0123456789abcdef0123456789abcdef01234567";
const commit = () => new Response(JSON.stringify({ sha: SHA, commit: { committer: { date: "2026-12-04T05:00:00Z" } } }));
type Call = { url: string; authorization: string | undefined };
const stub = (answer: (call: Call) => Response) => {
  const calls: Call[] = [];
  const doFetch = (async (url: string, init?: RequestInit) => {
    const call = { url, authorization: (init?.headers as Record<string, string> | undefined)?.Authorization };
    calls.push(call);
    return answer(call);
  }) as unknown as typeof fetch;
  return { calls, doFetch };
};

test("commit lookup: sends the token when one is set, and none otherwise", async () => {
  const withToken = stub(commit);
  assert.deepEqual(await headCommit("MetaMask/eth-phishing-detect", "t0ken", withToken.doFetch), { sha: SHA, date: "2026-12-04" });
  assert.deepEqual(withToken.calls, [{ url: "https://api.github.com/repos/MetaMask/eth-phishing-detect/commits/main", authorization: "Bearer t0ken" }]);
  const without = stub(commit);
  await headCommit("MetaMask/eth-phishing-detect", undefined, without.doFetch);
  assert.deepEqual(without.calls.map((c) => c.authorization), [undefined]);
  await headCommit("MetaMask/eth-phishing-detect", "", without.doFetch);
  assert.equal(without.calls[1]?.authorization, undefined, "an empty token is no token");
  // "No token" is the caller's to say: with GITHUB_TOKEN set in the shell, an omitted one took the environment's (2026-12-05 review).
  const saved = process.env.GITHUB_TOKEN;
  process.env.GITHUB_TOKEN = "from-the-environment";
  try {
    await headCommit("MetaMask/eth-phishing-detect", undefined, without.doFetch);
  } finally {
    if (saved === undefined) delete process.env.GITHUB_TOKEN;
    else process.env.GITHUB_TOKEN = saved;
  }
  assert.equal(without.calls[2]?.authorization, undefined);
  // So each of the script's lookups names the environment's token itself: one that passed none would share the runner's rate limit.
  const source = readFileSync(new URL("../scripts/update-threat-feeds.ts", import.meta.url), "utf8");
  const lookups = [...source.matchAll(/await headCommit\(([^)]*)\)/gu)].map((m) => m[1]);
  assert.deepEqual(lookups, ["MM_REPO, process.env.GITHUB_TOKEN", "FORTA_REPO, process.env.GITHUB_TOKEN", "SS_REPO, process.env.GITHUB_TOKEN"]);
});

test("commit lookup: a token GitHub refuses is dropped and the lookup made once more without it (2026-12-04 review)", async () => {
  // Before this fix an expired token in a maintainer's shell failed a lookup that needs none.
  let cancelled = 0;
  const refusal = () => new Response(new ReadableStream({ cancel: () => void cancelled++ }), { status: 401 });
  const refused = stub((call) => (call.authorization ? refusal() : commit()));
  const warned: string[] = [];
  const warn = console.warn;
  console.warn = (...args: unknown[]) => void warned.push(args.join(" "));
  try {
    assert.equal((await headCommit("MetaMask/eth-phishing-detect", "expired", refused.doFetch)).sha, SHA);
  } finally {
    console.warn = warn;
  }
  assert.deepEqual(refused.calls.map((c) => c.authorization), ["Bearer expired", undefined]);
  assert.equal(cancelled, 1, "the refusal's body is not left open");
  // The refusal is said, without the token: the lookup now shares the address's rate limit (2026-12-05 review).
  assert.deepEqual(warned, ["MetaMask/eth-phishing-detect commit lookup: GitHub refused the token (HTTP 401); asking again without one"]);
  // Any other failure is not retried: a rate limit (403) would only be made worse.
  for (const status of [403, 429, 500]) {
    const failing = stub(() => new Response("no", { status }));
    await assert.rejects(headCommit("MetaMask/eth-phishing-detect", "t0ken", failing.doFetch), new RegExp(`commit lookup: HTTP ${status}$`, "u"));
    assert.equal(failing.calls.length, 1, `HTTP ${status}`);
  }
  // Without a token a 401 is final, and an unexpected SHA never reaches the list URLs.
  const anonymous = stub(() => new Response("no", { status: 401 }));
  await assert.rejects(headCommit("MetaMask/eth-phishing-detect", undefined, anonymous.doFetch), /commit lookup: HTTP 401$/u);
  assert.equal(anonymous.calls.length, 1);
  await assert.rejects(headCommit("MetaMask/eth-phishing-detect", undefined, stub(() => new Response(JSON.stringify({ sha: "main/../x", commit: { committer: { date: "2026-12-04" } } }))).doFetch), /unexpected sha$/u);
});

test("feeds workflow: in the build job, only the step that makes the lookup holds the job's token", () => {
  const workflow = readFileSync(new URL("../.github/workflows/feeds.yml", import.meta.url), "utf8");
  const build = workflow.slice(workflow.indexOf("\n  build:\n"), workflow.indexOf("\n  publish:\n"));
  assert.match(build, /\n {4}permissions:\n {6}contents: read\n/u, "a read-only token");
  const steps = build.split(/\n {6}- /u);
  const holders = steps.filter((s) => s.includes("github.token"));
  assert.equal(holders.length, 1, "one step");
  assert.match(holders[0] as string, /run: npx tsx scripts\/update-threat-feeds\.ts$/u);
  assert.doesNotMatch(holders[0] as string, /update-ofac|npm (?:ci|test)|publish-feeds/u);
});
