export function normalizeExternalHttpUrl(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim() || value.length > 2000 || Array.from(value).some(char => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)) return null
  try {
    const url = new URL(value.trim())
    if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password || url.origin === 'null') return null
    return url.href
  } catch { return null }
}
