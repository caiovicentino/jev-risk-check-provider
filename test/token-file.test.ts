// Where a token that is about to be paid for is kept (eval/token-file.ts): its place is taken
// before the payment, and what the token file held is moved aside only once a token was bought
// (2026-12-09 review of eval/security-v5.ts).
import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { chmodSync, closeSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { keepWhatWasBought, reserveTokenFile, type TokenPlace } from "../eval/token-file.js";

const TOKEN = `x402c_${"a".repeat(43)}`;

function inFolder(run: (file: string, dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "token-file-"));
  try {
    run(join(dir, "credit-token"), dir);
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
}

test("token file: a new token is saved with mode 600, and nothing else is left", () => {
  inFolder((file, dir) => {
    const place = reserveTokenFile(file);
    assert.deepEqual(readdirSync(dir), ["credit-token.new"]);
    place.keep(TOKEN);
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.deepEqual(readdirSync(dir), ["credit-token"]);
  });
});

test("token file: an empty read-only file or a dangling link in its place does not lose the token", () => {
  inFolder((file) => {
    writeFileSync(file, "", { mode: 0o400 });
    reserveTokenFile(file).keep(TOKEN);
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    assert.equal(statSync(file).mode & 0o777, 0o600, "not the mode of the file it replaced");
  });
  inFolder((file, dir) => {
    symlinkSync(join(dir, "nowhere"), file);
    reserveTokenFile(file).keep(TOKEN);
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    assert.ok(!existsSync(join(dir, "nowhere")), "written in the link's place, not through it");
  });
});

test("token file: what the file held is kept beside the new token, and only once one was bought", () => {
  inFolder((file, dir) => {
    writeFileSync(file, "something else\n");
    const place = reserveTokenFile(file);
    assert.equal(readFileSync(file, "utf8"), "something else\n", "untouched before the purchase");
    place.drop();
    assert.deepEqual(readdirSync(dir), ["credit-token"], "nothing was bought: as it was");
    assert.equal(readFileSync(file, "utf8"), "something else\n");
    reserveTokenFile(file).keep(TOKEN);
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    const aside = readdirSync(dir).filter((name) => /^credit-token\.unread-\d+$/u.test(name));
    assert.equal(aside.length, 1);
    assert.equal(readFileSync(join(dir, aside[0] as string), "utf8"), "something else\n");
    assert.equal(readdirSync(dir).length, 2);
  });
});

test("token file: with nowhere to save a token, it says so before anything is paid for", () => {
  inFolder((file, dir) => {
    chmodSync(dir, 0o500);
    assert.throws(() => reserveTokenFile(file), /EACCES/u);
  });
  inFolder((file) => assert.throws(() => reserveTokenFile(join(file, "missing", "credit-token")), /ENOENT|ENOTDIR/u));
  // A reserved file left by a run that could not finish may hold a token: it is not written over.
  inFolder((file) => {
    writeFileSync(`${file}.new`, `${TOKEN}\n`);
    // The whole message, with both paths: a pattern for "any path" also took words in a path's place (2026-12-16 review).
    assert.throws(() => reserveTokenFile(file), { message: `${file}.new is left from a run that did not finish: move it to ${file} when it holds a whole token, delete it when it is empty or holds a part of one` });
    assert.equal(readFileSync(`${file}.new`, "utf8"), `${TOKEN}\n`);
  });
});

test("token file: a token that could not take its place stays in the reserved file, and the error and the next run say so", () => {
  inFolder((file, dir) => {
    const place = reserveTokenFile(file);
    chmodSync(dir, 0o500);
    assert.throws(() => place.keep(TOKEN), { message: `the token was paid for and is in ${file}.new, which could not take the place of ${file}: move it there by hand` });
    assert.equal(readFileSync(`${file}.new`, "utf8"), `${TOKEN}\n`);
    assert.equal(statSync(`${file}.new`).mode & 0o777, 0o600);
    chmodSync(dir, 0o700);
    assert.throws(() => reserveTokenFile(file), /is left from a run that did not finish/u);
    // Giving the place back now would remove the token that the error says to move by hand (2026-12-13 review).
    assert.throws(() => place.drop(), { message: `${file}.new was already kept or dropped` });
    assert.equal(readFileSync(`${file}.new`, "utf8"), `${TOKEN}\n`, "not written over, not removed");
  });
});

/** Runs `run` with functions of node:fs replaced, also for the module under test: its named imports follow. */
function withFs(patch: Partial<typeof fs>, run: () => void): void {
  const real = Object.fromEntries(Object.keys(patch).map((name) => [name, fs[name as keyof typeof fs]]));
  Object.assign(fs, patch);
  syncBuiltinESMExports();
  try {
    run();
  } finally {
    Object.assign(fs, real);
    syncBuiltinESMExports();
  }
}

test("token file: a token that could not be written or flushed says that it was paid for and what its file holds, and one that was is on disk before it takes its place", () => {
  const failing = (code: string) => (): never => {
    throw Object.assign(new Error(`${code}: simulated`), { code });
  };
  /** A close that closes the descriptor and then fails, so that the test leaves none open. */
  const closeThenFail = (closeFd: typeof fs.closeSync) => (fd: number): void => {
    closeFd(fd);
    failing("EIO")();
  };
  // A disk that fills between the reservation and the purchase's answer: the raw error read as if nothing had been
  // bought, and the next run called the empty file deletable (2026-12-11 review). A flush that fails leaves the token
  // in the file, so its error does not say that it is saved nowhere; and a close that fails as well stands in for
  // neither error (2026-12-12 review). On a disk where both fail, the write's error is the one given: a flush that
  // failed after it would say that the file may hold the whole token (2026-12-13 review).
  const notWritten = (file: string): string => `the token was paid for and could not be written to ${file}.new: it is saved nowhere, and that file holds none of it or a part`;
  const notFlushed = (file: string): string => `the token was paid for and written to ${file}.new, and the write could not be flushed to disk: move that file to ${file} by hand when it holds the whole token`;
  const cases = [
    { steps: ["writeFileSync"], says: notWritten, holds: "" },
    { steps: ["fsyncSync"], says: notFlushed, holds: `${TOKEN}\n` },
    { steps: ["writeFileSync", "fsyncSync"], says: notWritten, holds: "" },
  ] as const;
  for (const { steps, says, holds } of cases) {
    for (const closeFails of [false, true]) {
      inFolder((file, dir) => {
        const closing = closeThenFail(fs.closeSync);
        const place = reserveTokenFile(file);
        let thrown: unknown;
        const failures = Object.fromEntries(steps.map((step, at) => [step, failing(at === 0 ? "ENOSPC" : "EIO")]));
        withFs({ ...failures, ...(closeFails ? { closeSync: closing } : {}) }, () => {
          try {
            place.keep(TOKEN);
          } catch (err) {
            thrown = err;
          }
        });
        const what = `${steps.join(" and ")}${closeFails ? ", and the close fails" : ""}`;
        assert.ok(thrown instanceof Error, what);
        assert.equal(thrown.message, says(file), what);
        assert.equal((thrown.cause as NodeJS.ErrnoException).code, "ENOSPC", `${what}: the cause is the first step that failed`);
        // eval/security-v5.ts prints the error with its cause.
        assert.ok(!inspect(thrown, { depth: 8 }).includes(TOKEN), "the token is in no message, and in no cause");
        assert.deepEqual(readdirSync(dir), ["credit-token.new"], "nothing took the token file's place");
        // The place is not given back either: that would remove a file that may hold the whole token (2026-12-13 review).
        assert.throws(() => place.drop(), { message: `${file}.new was already kept or dropped` });
        assert.equal(readFileSync(`${file}.new`, "utf8"), holds, `${what}: the file holds what the error says`);
        // The whole message here too: `keep()` on a used place could name another file with every test passing (2026-12-17 review).
        assert.throws(() => place.keep(TOKEN), { message: `${file}.new was already kept or dropped` });
        assert.throws(() => reserveTokenFile(file), /is left from a run that did not finish/u);
      });
    }
  }
  // A close that fails after the flush takes nothing from the token: it is on disk, and takes its place.
  inFolder((file, dir) => {
    const closing = closeThenFail(fs.closeSync);
    const place = reserveTokenFile(file);
    withFs({ closeSync: closing }, () => place.keep(TOKEN));
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    assert.deepEqual(readdirSync(dir), ["credit-token"]);
  });
  // Nothing was bought and the close fails: the reserved file still goes, or it would stop the next purchase.
  inFolder((file, dir) => {
    const closing = closeThenFail(fs.closeSync);
    const place = reserveTokenFile(file);
    withFs({ closeSync: closing }, () => place.drop());
    assert.deepEqual(readdirSync(dir), []);
    reserveTokenFile(file).drop();
  });
  // The token is written, flushed and its file closed before the rename: after a crash, the token file is the old
  // one or the whole new one.
  inFolder((file) => {
    const calls: string[] = [];
    const { writeFileSync: write, fsyncSync: flush, closeSync: closeFd, renameSync: rename } = fs;
    const place = reserveTokenFile(file);
    let reserved: unknown;
    withFs(
      {
        writeFileSync: (target, data) => {
          reserved = target;
          calls.push("write");
          write(target, data);
        },
        fsyncSync: (fd) => {
          calls.push(fd === reserved ? "fsync" : "fsync of another file");
          flush(fd);
        },
        closeSync: (fd) => {
          if (fd === reserved) calls.push("close");
          closeFd(fd);
        },
        renameSync: (from, to) => {
          calls.push("rename");
          rename(from, to);
        },
      },
      () => place.keep(TOKEN),
    );
    assert.equal(typeof reserved, "number", "written to the reserved descriptor");
    assert.deepEqual(calls, ["write", "fsync", "close", "rename"]);
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
  });
});

test("token file: a place is used once, and two files moved aside in one millisecond are both kept", () => {
  inFolder((file, dir) => {
    const place = reserveTokenFile(file);
    place.drop();
    // Its file descriptor is closed: a write to that number would land in whatever was opened next.
    const next = openSync(join(dir, "other"), "w");
    try {
      assert.throws(() => place.keep(TOKEN), { message: `${file}.new was already kept or dropped` });
    } finally {
      closeSync(next);
    }
    assert.deepEqual(readdirSync(dir), ["other"]);
    assert.equal(readFileSync(join(dir, "other"), "utf8"), "");
    const kept = reserveTokenFile(file);
    kept.keep(TOKEN);
    assert.throws(() => kept.keep("again"), { message: `${file}.new was already kept or dropped` });
    assert.throws(() => kept.drop(), { message: `${file}.new was already kept or dropped` });
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
  });
  // A place that was given back does not remove the file of that name again: it is another run's reservation by then,
  // and that run's token would be reported in a file that is gone (2026-12-13 review).
  inFolder((file, dir) => {
    const first = reserveTokenFile(file);
    first.drop();
    const second = reserveTokenFile(file);
    assert.throws(() => first.drop(), { message: `${file}.new was already kept or dropped` });
    assert.deepEqual(readdirSync(dir), ["credit-token.new"]);
    second.keep(TOKEN);
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    assert.deepEqual(readdirSync(dir), ["credit-token"]);
  });
  inFolder((file, dir) => {
    const now = Date.now;
    Date.now = () => 1_765_000_000_000;
    try {
      writeFileSync(file, "first\n");
      reserveTokenFile(file).keep("second");
      reserveTokenFile(file).keep(TOKEN);
    } finally {
      Date.now = now;
    }
    assert.equal(readFileSync(file, "utf8"), `${TOKEN}\n`);
    assert.equal(readFileSync(join(dir, "credit-token.unread-1765000000000"), "utf8"), "first\n");
    assert.equal(readFileSync(join(dir, "credit-token.unread-1765000000000-1"), "utf8"), "second\n");
    assert.equal(readdirSync(dir).length, 3);
  });
});

test("token file: what a purchase returns is kept when it is a token, and its place is given back when it is not or when it fails", async () => {
  const fake = (dropFails = false): { place: TokenPlace; calls: string[] } => {
    const calls: string[] = [];
    return {
      calls,
      place: {
        keep: (token) => void calls.push(`keep ${token}`),
        drop: () => {
          calls.push("drop");
          if (dropFails) throw new Error("EACCES");
        },
      },
    };
  };
  const bought = fake();
  assert.equal(await keepWhatWasBought(bought.place, async () => TOKEN), TOKEN);
  assert.deepEqual(bought.calls, [`keep ${TOKEN}`]);
  // A token of another shape was paid for as well (2026-12-09 review).
  const other = fake();
  assert.equal(await keepWhatWasBought(other.place, async () => "tok_v2"), "tok_v2");
  assert.deepEqual(other.calls, ["keep tok_v2"]);
  const nothing = fake();
  assert.equal(await keepWhatWasBought(nothing.place, async () => ""), "");
  assert.deepEqual(nothing.calls, ["drop"]);
  const failed = fake();
  await assert.rejects(keepWhatWasBought(failed.place, async () => Promise.reject(new Error("the purchase failed"))), /the purchase failed/u);
  assert.deepEqual(failed.calls, ["drop"]);
  // A place that cannot be given back hides neither the purchase's error nor the rest of the run.
  const stuck = fake(true);
  await assert.rejects(keepWhatWasBought(stuck.place, async () => Promise.reject(new Error("the purchase failed"))), /the purchase failed/u);
  assert.equal(await keepWhatWasBought(stuck.place, async () => ""), "");
  assert.deepEqual(stuck.calls, ["drop", "drop"]);
  // A keep that fails is not swallowed: the token was paid for.
  // Its place is not given back either: a failure thrown by the fake's drop would be swallowed, so the calls are counted (2026-12-14 review).
  const lostCalls: string[] = [];
  const lost: TokenPlace = {
    keep: () => {
      lostCalls.push("keep");
      throw new Error("move it there by hand");
    },
    drop: () => void lostCalls.push("drop"),
  };
  await assert.rejects(keepWhatWasBought(lost, async () => TOKEN), /move it there by hand/u);
  assert.deepEqual(lostCalls, ["keep"]);
  // With a token to top up there is no place to take.
  assert.equal(await keepWhatWasBought(null, async () => ""), "");
});

test("token file: eval/security-v5.ts buys a pack only with a place for its token, and prints no token", () => {
  const source = readFileSync(new URL("../eval/security-v5.ts", import.meta.url), "utf8");
  // An empty PROBE_CREDIT_TOKEN_FILE is not a path.
  assert.match(source, /const tokenFile = process\.env\.PROBE_CREDIT_TOKEN_FILE \|\| `\$\{homedir\(\)\}\/\.config\/paysol\/x402check-credit-token`;/u);
  // Nothing is bought while the file holds something that is not a credit token, or when its place cannot be reserved.
  assert.match(
    source,
    /try \{\n\s*existing = existsSync\(tokenFile\) \? readFileSync\(tokenFile, "utf8"\)\.trim\(\) : "";\n\s*if \(payFetch && existing && !CREDIT_TOKEN\.test\(existing\)\) blocked = [^\n]*\n\s*else if \(payFetch && !existing\) place = reserveTokenFile\(tokenFile\);\n\s*\} catch \(err\) \{\n\s*blocked = /u,
  );
  assert.match(source, /const paidFor = blocked\n\s*\? ""\n\s*: await keepWhatWasBought\(place, async \(\) => \{\n\s*bought = await call\("POST", "\/v1\/credits", /u);
  // What the purchase returns is the minted token whatever its shape: it was paid for (2026-12-09 review).
  assert.ok(source.includes('        return (typeof bought.json?.token === "string" ? bearerToken(bought.json.token, "the minted token", () => undefined) : undefined) ?? "";\n      });\n'));
  assert.match(source, /if \(blocked\) add\("credits_buy", false, blocked\);\n\s*else if /u);
  // What stopped the purchase reaches the report whole, also with a token file path of 200 characters: the line for a
  // reserved file that was left behind ends with when to delete it (2026-12-13 review).
  const cut = Number(source.match(/blocked = `no pack bought: \$\{String\(err instanceof Error \? err\.message : err\)\.slice\(0, (\d+)\)\}`;/u)?.[1]);
  inFolder((file) => {
    writeFileSync(`${file}.new`, "");
    // The line names the path twice: its length with a path of 200 characters, whatever the length of this folder's.
    assert.throws(
      () => reserveTokenFile(file),
      (err: Error) => err.message.length + 2 * (200 - file.length) <= cut && err.message.endsWith("delete it when it is empty or holds a part of one"),
    );
  });
  assert.equal(source.match(/call\("POST", "\/v1\/credits"/gu)?.length, 1, "one place buys a pack");
  assert.equal(source.match(/reserveTokenFile\(|\.keep\(|\.drop\(/gu)?.length, 1, "the place is kept or given back by keepWhatWasBought alone");
  // A token is written into a header and into its hash, nowhere else.
  const uses = source.match(/\$\{[^}]*\b(?:token|paidFor|probeToken|minted|existing)\b[^}]*\}/gu) ?? [];
  assert.deepEqual(uses.sort(), ['${createHash("sha256").update(token || paidFor).digest("hex").slice(0, 12)}', "${probeToken}", "${probeToken}", "${token}"]);
  assert.equal(source.match(/Bearer \$\{(?:probeToken|token)\}/gu)?.length, 3);
  // A new use of a token changes these counts: check that it reaches no report line, then count it here.
  const code = source
    .split("\n")
    .filter((line) => !line.trim().startsWith("//"))
    .join("\n");
  const count = (name: string): number => code.match(new RegExp(`\\b${name}\\b`, "gu"))?.length ?? 0;
  assert.deepEqual({ existing: count("existing"), probeToken: count("probeToken"), paidFor: count("paidFor"), minted: count("minted"), token: count("token") }, { existing: 7, probeToken: 8, paidFor: 7, minted: 5, token: 19 });
});
