// A bearer token read from the environment or a file, before it becomes a header value.
// Node's fetch names the whole value in its error when a header holds a line break or a NUL
// (`"Bearer <token>" is an invalid header value`), and the scripts print their errors: a token
// pasted with a line break inside it went to the terminal, the daily report or a CI log
// (2026-12-06 review). A token that cannot be a header value is therefore never sent.

/** The token, trimmed, or undefined when there is none or it holds anything but printable ASCII (said without the value). */
export function bearerToken(value: string | null | undefined, name: string, warn: (line: string) => void = console.warn): string | undefined {
  const token = value?.trim();
  if (!token) return undefined;
  if (/^[\x21-\x7e]+$/.test(token)) return token;
  warn(`${name} is not one token (a space, a line break or a character outside ASCII inside it): not sent`);
  return undefined;
}
