// A bearer token read from the environment or a file, before it becomes a header value.
// Node's fetch names the whole value in its error when a header holds a line break or a NUL
// (`"Bearer <token>" is an invalid header value`), and the scripts print their errors: a token
// pasted with a line break inside it went to the terminal, the daily report or a CI log
// (2026-12-06 review). A token that cannot be a header value is therefore never sent.

import { isOneToken } from "../src/token.js";

/** The token, trimmed, or undefined when there is none or it holds anything but printable ASCII (said without the value). */
export function bearerToken(value: string | null | undefined, name: string, warn: (line: string) => void = console.warn): string | undefined {
  const token = value?.trim();
  if (!token) return undefined;
  if (isOneToken(token)) return token;
  warn(`${name} is not one token (it holds something that is not printable ASCII): not sent`);
  return undefined;
}

/**
 * A token of the environment, checked. One that cannot be sent is removed from the environment too, and a usable one is left
 * there trimmed: a library that reads the variable on its own (the AI SDK reads AI_GATEWAY_API_KEY) and a child process that
 * inherits it get what the script got (2026-12-07 review).
 */
export function envToken(name: string, warn: (line: string) => void = console.warn): string | undefined {
  const token = bearerToken(process.env[name], name, warn);
  if (token) process.env[name] = token;
  else delete process.env[name];
  return token;
}
