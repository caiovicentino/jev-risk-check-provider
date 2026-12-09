// Where a token that is about to be paid for will be kept, taken before the payment.
// eval/security-v5.ts buys a credit pack ($0.10) and saves the token it mints. Checking the
// folder alone was not enough (2026-12-09 review): an empty read-only file or a dangling link
// in the token's place let the pack be paid for, and the write then failed. A file that held
// something else was moved aside before the purchase and stayed aside when nothing was bought.
import { closeSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";

export type TokenPlace = {
  /** After the purchase: the token is written to the reserved file, which then takes the token file's place. What that file held is kept beside it. */
  keep(token: string): void;
  /** Nothing was bought: the reserved file goes, and the token file stays as it was. */
  drop(): void;
};

/**
 * Reserves `<file>.new` (mode 600), or throws: when it cannot be created, or one is left from a run
 * that could not finish. Nothing has been paid for yet.
 */
export function reserveTokenFile(file: string): TokenPlace {
  const pending = `${file}.new`;
  const fd = openSync(pending, "wx", 0o600);
  let isOpen = true;
  const close = (): void => {
    if (!isOpen) return;
    isOpen = false;
    closeSync(fd);
  };
  const holdsSomething = (): boolean => {
    try {
      return readFileSync(file, "utf8").trim() !== "";
    } catch (err) {
      return (err as NodeJS.ErrnoException).code !== "ENOENT";
    }
  };
  return {
    keep(token) {
      try {
        writeSync(fd, `${token}\n`);
      } finally {
        close();
      }
      // From here the token is on disk: a rename that fails leaves it in `<file>.new`.
      if (holdsSomething()) renameSync(file, `${file}.unread-${Date.now()}`);
      renameSync(pending, file);
    },
    drop() {
      close();
      unlinkSync(pending);
    },
  };
}
