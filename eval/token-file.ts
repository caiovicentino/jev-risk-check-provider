// Where a token that is about to be paid for will be kept, taken before the payment.
// eval/security-v5.ts buys a credit pack ($0.10) and saves the token it mints. Checking the
// folder alone was not enough (2026-12-09 review): an empty read-only file or a dangling link
// in the token's place let the pack be paid for, and the write then failed. A file that held
// something else was moved aside before the purchase and stayed aside when nothing was bought.
//
// A `<file>.new` that a run leaves behind (it was interrupted during the purchase, or a rename
// failed after it) stops the next run that would mint a token before it buys anything, and is
// never removed here: it may hold a token that was paid for, or belong to a run that is still
// buying. Move it to `<file>` when it holds a whole token, delete it when it is empty or holds a
// part of one (2026-12-10 review).
// A token that could not be written there at all is saved nowhere, and the error says that it was
// paid for: the raw write error read as if nothing had been bought (2026-12-11 review). One that
// was written and could not be flushed may be whole in that file, and its error says that instead;
// a close that fails stands in for neither, takes nothing from a token that was flushed, and does
// not keep the reserved file of a purchase that bought nothing (2026-12-12 review).
// A place is given back once, and never after it was kept: the file of that name may then hold a
// token that was paid for, or be the reservation of a later run (2026-12-13 review).
import { closeSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";

export type TokenPlace = {
  /** After the purchase: the token is written to the reserved file, which then takes the token file's place. What that file held is kept beside it. */
  keep(token: string): void;
  /** Nothing was bought: the reserved file goes, and the token file stays as it was. A place that was kept or dropped is not dropped again, also when its file could not be removed: the next run says what to do with that file. */
  drop(): void;
};

const isThere = (path: string): boolean => {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
};

/**
 * Reserves `<file>.new` (mode 600), or throws: when it cannot be created, or one is left from a run
 * that could not finish. Nothing has been paid for yet.
 */
export function reserveTokenFile(file: string): TokenPlace {
  const pending = `${file}.new`;
  let fd: number;
  try {
    fd = openSync(pending, "wx", 0o600);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
    throw new Error(`${pending} is left from a run that did not finish: move it to ${file} when it holds a whole token, delete it when it is empty or holds a part of one`, { cause: err });
  }
  let isOpen = true;
  // A close that fails is never what went wrong for the caller: it would hide why a token was not saved,
  // stop a flushed token short of its place, or leave the reserved file of a purchase that bought nothing.
  const close = (): void => {
    if (!isOpen) return;
    isOpen = false;
    try {
      closeSync(fd);
    } catch {
      return;
    }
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
      if (!isOpen) throw new Error(`${pending} was already kept or dropped`);
      let lost: Error | undefined;
      try {
        writeFileSync(fd, `${token}\n`);
      } catch (err) {
        lost = new Error(`the token was paid for and could not be written to ${pending}: it is saved nowhere, and that file holds none of it or a part`, { cause: err });
      }
      if (!lost) {
        try {
          fsyncSync(fd);
        } catch (err) {
          lost = new Error(`the token was paid for and written to ${pending}, and the write could not be flushed to disk: move that file to ${file} by hand when it holds the whole token`, { cause: err });
        }
      }
      close();
      if (lost) throw lost;
      // From here the token is on disk: a rename that fails leaves it in `<file>.new`, and says so.
      try {
        if (holdsSomething()) {
          let aside = `${file}.unread-${Date.now()}`;
          for (let n = 1; isThere(aside); n++) aside = `${file}.unread-${Date.now()}-${n}`;
          renameSync(file, aside);
        }
        renameSync(pending, file);
      } catch (err) {
        throw new Error(`the token was paid for and is in ${pending}, which could not take the place of ${file}: move it there by hand`, { cause: err });
      }
    },
    drop() {
      if (!isOpen) throw new Error(`${pending} was already kept or dropped`);
      close();
      unlinkSync(pending);
    },
  };
}

/**
 * A purchase with its token's place. What `purchase` returns is kept when it is a token (any text); the place is
 * given back when it returns "" or throws. A place that cannot be given back does not hide the purchase's error
 * or stop the run: the next run finds `<file>.new` and says what to do with it.
 */
export async function keepWhatWasBought(place: TokenPlace | null, purchase: () => Promise<string>): Promise<string> {
  const giveBack = (): void => {
    try {
      place?.drop();
    } catch {
      return;
    }
  };
  let token: string;
  try {
    token = await purchase();
  } catch (err) {
    giveBack();
    throw err;
  }
  if (token) place?.keep(token);
  else giveBack();
  return token;
}
