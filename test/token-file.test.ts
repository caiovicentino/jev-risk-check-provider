// Where a token that is about to be paid for is kept (eval/token-file.ts): its place is taken
// before the payment, and what the token file held is moved aside only once a token was bought
// (2026-12-09 review of eval/security-v5.ts).
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { reserveTokenFile } from "../eval/token-file.js";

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
    assert.throws(() => reserveTokenFile(file), /EEXIST/u);
    assert.equal(readFileSync(`${file}.new`, "utf8"), `${TOKEN}\n`);
  });
});
