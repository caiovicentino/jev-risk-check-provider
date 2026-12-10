/**
 * Whether a secret can be a header value as it is: printable ASCII and nothing else. Node's fetch
 * names the whole value in its error when a header holds a line break or a NUL, and that error is
 * printed or logged (2026-12-06 review): such a value is never put in a header.
 */
export function isOneToken(value: string): boolean {
  return /^[\x21-\x7e]+$/.test(value);
}
