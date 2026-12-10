// What a child process wrote is read to its end, within a deadline, and searched for secrets before
// any of it is shown (eval/child-output.ts, used by eval/mcp-pay.ts; 2026-12-10 review).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { endAndWait, holdsSecret } from "../eval/child-output.js";

function start(script: string): { child: ReturnType<typeof spawn>; closed: Promise<void>; output: () => string } {
  const child = spawn(process.execPath, ["-e", script], { stdio: ["pipe", "pipe", "pipe"] });
  let output = "";
  const closed = new Promise<void>((resolve) => child.once("close", () => resolve()));
  child.stdout?.on("data", (chunk: Buffer) => (output += chunk.toString("utf8")));
  child.stderr?.on("data", (chunk: Buffer) => (output += chunk.toString("utf8")));
  return { child, closed, output: () => output };
}

const ready = (run: { output: () => string }): Promise<void> =>
  new Promise((resolve) => {
    const poll = setInterval(() => {
      if (!run.output().includes("ready")) return;
      clearInterval(poll);
      resolve();
    }, 10);
  });

test("child output: a child that stops when its input ends is read to its end, with what it wrote last", async () => {
  const run = start('console.log("ready"); process.stdin.resume(); process.stdin.on("end", () => { console.error("last words"); });');
  await ready(run);
  const started = Date.now();
  await endAndWait(run.child, run.closed, 2_000);
  assert.ok(Date.now() - started < 2_000, "not held until the deadline");
  assert.match(run.output(), /last words/u);
  assert.equal(run.child.signalCode, null, "it was not signalled");
});

test("child output: a child that stays is asked to stop, and one that ignores that is killed", async () => {
  const stays = start('console.log("ready"); setInterval(() => {}, 1000);');
  await ready(stays);
  await endAndWait(stays.child, stays.closed, 200);
  assert.equal(stays.child.signalCode, "SIGTERM");
  const ignores = start('process.on("SIGTERM", () => { console.log("not yet"); }); console.log("ready"); setInterval(() => {}, 1000);');
  await ready(ignores);
  await endAndWait(ignores.child, ignores.closed, 200);
  assert.equal(ignores.child.signalCode, "SIGKILL");
  assert.match(ignores.output(), /not yet/u);
});

test("child output: a child whose streams never close does not hold the run for ever", async () => {
  const signals: (string | undefined)[] = [];
  let ended = 0;
  const child = { stdin: { end: () => void ended++ }, kill: (signal?: string) => signals.push(signal) > 0 };
  const started = Date.now();
  await assert.rejects(endAndWait(child as never, new Promise<void>(() => undefined), 50), /the child did not close within 0\.15 s of its input ending/u);
  assert.ok(Date.now() - started >= 140);
  assert.equal(ended, 1);
  assert.deepEqual(signals, [undefined, "SIGKILL"]);
});

test("child output: a secret is found as it is and as JSON writes it, in any case", () => {
  const key = "AbCdEf0123456789";
  const quoted = 'to"ken\\x';
  assert.equal(holdsSecret(`error: bad key ${key}`, [key]), true);
  assert.equal(holdsSecret(`error: bad key ${key.toUpperCase()}`, [key]), true);
  assert.equal(holdsSecret(JSON.stringify({ text: quoted }), [quoted]), true);
  assert.equal(holdsSecret(`plain ${quoted}`, [quoted]), true);
  assert.equal(holdsSecret("nothing here", [key, quoted]), false);
  assert.equal(holdsSecret("anything", [""]), false, "an unset secret is not found everywhere");
  assert.equal(holdsSecret("", [key]), false);
});

test("child output: eval/mcp-pay.ts searches all the server wrote before it prints or writes any of it", () => {
  const source = readFileSync(new URL("../eval/mcp-pay.ts", import.meta.url), "utf8");
  const answered = source.indexOf('await call(2, "tools/call"');
  const timed = source.indexOf("const durationMs = Date.now() - started;");
  const waited = source.indexOf("await endAndWait(child, closed);");
  const searched = source.indexOf('if (holdsSecret(`${stdout}${stderr}`, [payerKey.slice(2), creditToken])) throw new Error("a secret appeared in the tool output or on stderr");');
  assert.ok(answered > 0 && timed > answered && waited > timed && searched > waited, "answer, its time, the end of the server's output, the search");
  // The payment's time is taken before the server is waited for, and nothing else measures it.
  assert.equal(source.match(/Date\.now\(\) - started/gu)?.length, 1);
  assert.match(source, /duration_ms: durationMs,/u);
  // The close is listened for from the start, and both streams are kept whole.
  assert.match(source, /const closed = new Promise<void>\(\(resolve\) => child\.once\("close", \(\) => resolve\(\)\)\);/u);
  // Nothing is printed, written or thrown with the server's text before the search.
  const shown = /console\.\w+\(|writeFileSync\(|process\.std(?:out|err)\.write\(/gu;
  const early = [...source.matchAll(shown)].filter((m) => (m.index ?? 0) < searched).map((m) => m[0]);
  assert.deepEqual(early, [], "nothing is shown before the search");
  // A line that is not JSON does not stop the reader.
  assert.match(source, /try \{\n\s*message = JSON\.parse\(line\) as RpcMessage;\n\s*\} catch \{\n\s*continue;\n\s*\}/u);
});
