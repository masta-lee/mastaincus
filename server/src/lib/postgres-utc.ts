import type { PoolConfig } from 'pg'

// Match PostgreSQL's pg_split_opts: ASCII whitespace separates arguments,
// backslash quotes the next character, and a trailing backslash is discarded.
function postgresOptions(value: string): string[] {
  const arguments_: string[] = []
  let index = 0
  while (index < value.length) {
    while (/[\t\n\v\f\r ]/.test(value[index] || '')) index++
    if (index === value.length) break
    let argument = '', escaped = false
    while (index < value.length) {
      const character = value[index]
      if (/[\t\n\v\f\r ]/.test(character) && !escaped) break
      if (character === '\\' && !escaped) escaped = true
      else { argument += character; escaped = false }
      index++
    }
    if (!argument) throw new Error('POSTGRES_OPTIONS_INVALID')
    arguments_.push(argument)
  }
  return arguments_
}

export function utcPostgresPoolConfig(connectionString: string): Pick<PoolConfig, 'connectionString' | 'options'> {
  let url: URL
  try {
    url = new URL(connectionString)
    if (!['postgres:', 'postgresql:'].includes(url.protocol)) throw new Error()
  } catch { throw new Error('POSTGRES_CONNECTION_INVALID') }
  // node-postgres uses the last URL parameter and lets it override PoolConfig.
  // Resolve it first, retain other startup settings, then set UTC last.
  const supplied = url.searchParams.getAll('options').at(-1)
  if (supplied === undefined) return { connectionString, options: '-c timezone=UTC' }
  const options = [...postgresOptions(supplied), '-c', 'timezone=UTC']
    .map(argument => argument.replace(/[\\\t\n\v\f\r ]/g, character => '\\' + character)).join(' ')
  url.searchParams.delete('options')
  return { connectionString: url.toString(), options }
}
