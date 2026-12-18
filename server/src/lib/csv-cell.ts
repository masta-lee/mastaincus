/** Encode spreadsheet cells without evaluating user-controlled formula text. */
export function csvEscape(value: unknown): string {
  let text = value instanceof Date ? value.toISOString() : String(value ?? '')
  // Keep financial numbers numeric, including negative amounts and Decimal
  // strings. Expressions and whitespace-prefixed values remain literal text.
  const numeric = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(text)
  if (!numeric && (/^[\t\r\n]/.test(text) || /^\s*[=+\-@]/.test(text) || /^[\u0000-\u0020]*[=+\-@]/.test(text))) text = "'" + text
  return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text
}
