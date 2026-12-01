/**
 * Secret matching for reply scrubbing and log redaction (F05-8).
 *
 * `String.includes` / `split` stop comparing at the first differing character, so their running
 * time depends on how much of the secret a text shares. Here every window of the text is compared
 * against the whole secret with no early exit inside a window: the work done depends only on the
 * text and secret lengths, never on their contents. The only data-dependent step is recording a
 * full match, whose position is about to be redacted anyway.
 */
export function secretOccurrences(text: string, secret: string): number[] {
  const positions: number[] = [];
  const n = text.length;
  const m = secret.length;
  if (m === 0 || n < m) return positions;
  for (let i = 0; i <= n - m; i += 1) {
    let diff = 0;
    for (let j = 0; j < m; j += 1) diff |= text.charCodeAt(i + j) ^ secret.charCodeAt(j);
    if (diff === 0) positions.push(i);
  }
  return positions;
}

/**
 * H-L6: the encoded forms a secret can take in a reply body or log line: raw, JSON-string escaped
 * (a value echoed inside a JSON document or a JSON log record), percent-encoded (a URL or query
 * string) and form-encoded. Empty forms are dropped, duplicates collapsed, longest first so a longer
 * encoded form is redacted before a raw form that it may contain.
 */
export function secretForms(secret: string): string[] {
  if (secret.length === 0) return [];
  const forms = new Set<string>([
    secret,
    JSON.stringify(secret).slice(1, -1),
    encodeURIComponent(secret),
    new URLSearchParams([["v", secret]]).toString().slice(2),
  ]);
  for (const form of [...forms]) forms.add(percentLower(form));
  return [...forms].filter((form) => form.length > 0).sort((a, b) => b.length - a.length);
}

/** Percent-escapes are case-insensitive; also match the lower-case hex spelling. */
function percentLower(form: string): string {
  return form.replace(/%[0-9A-F]{2}/g, (escape) => escape.toLowerCase());
}

function allForms(secrets: readonly string[]): string[] {
  const forms = new Set<string>();
  for (const secret of secrets) for (const form of secretForms(secret)) forms.add(form);
  return [...forms].sort((a, b) => b.length - a.length);
}

/** True when any non-empty secret, in any of its encoded forms, occurs in `text`. Every form is scanned in full. */
export function containsSecret(text: string, secrets: readonly string[]): boolean {
  let found = 0;
  for (const form of allForms(secrets)) found |= secretOccurrences(text, form).length > 0 ? 1 : 0;
  return found === 1;
}

/** Replaces every non-overlapping occurrence of each secret, in any of its encoded forms, with `marker`. */
export function redactSecrets(text: string, secrets: readonly string[], marker = "[REDACTED]"): string {
  let out = text;
  for (const secret of allForms(secrets)) {
    const positions = secretOccurrences(out, secret);
    if (positions.length === 0) continue;
    let result = "";
    let cursor = 0;
    for (const position of positions) {
      if (position < cursor) continue;
      result += out.slice(cursor, position) + marker;
      cursor = position + secret.length;
    }
    out = result + out.slice(cursor);
  }
  return out;
}