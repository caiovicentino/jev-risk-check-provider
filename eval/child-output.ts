// What a child process wrote, read to its end and searched for secrets before any of it is shown.
// eval/mcp-pay.ts drives the built MCP server over stdio with the payer's key and the credit token
// in its environment, and must not print or write either (2026-12-08 and 2026-12-09 reviews).
import type { ChildProcess } from "node:child_process";

/**
 * Ends the child's input and waits until it has closed, which is when both its output streams have
 * been read to their end. A child still open after `graceMs` is asked to stop, after twice that it is
 * killed, and after three times that this throws: a server whose shutdown never finished, or whose own
 * child kept the pipes, left the wait without an end (2026-12-10 review). `closed` is the child's
 * `close` event, listened for since it was spawned.
 */
export async function endAndWait(child: Pick<ChildProcess, "stdin" | "kill">, closed: Promise<void>, graceMs = 5_000): Promise<void> {
  child.stdin?.end();
  const timers = [setTimeout(() => child.kill(), graceMs), setTimeout(() => child.kill("SIGKILL"), graceMs * 2)];
  const tooLate = new Promise<never>((_, reject) => {
    timers.push(setTimeout(() => reject(new Error(`the child did not close within ${(graceMs * 3) / 1000} s of its input ending`)), graceMs * 3));
  });
  try {
    await Promise.race([closed, tooLate]);
  } finally {
    for (const timer of timers) clearTimeout(timer);
  }
}

/** Whether a secret appears in the text, as it is or as JSON writes it, in any letter case. An empty secret is not looked for. */
export function holdsSecret(text: string, secrets: readonly string[]): boolean {
  const lower = text.toLowerCase();
  return secrets
    .filter((secret) => secret !== "")
    .flatMap((secret) => [secret, JSON.stringify(secret).slice(1, -1)])
    .some((secret) => lower.includes(secret.toLowerCase()));
}
