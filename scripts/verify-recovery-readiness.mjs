// Explicit protected-maintenance checks. Passing these does not enable business traffic.
import assert from 'node:assert/strict'
import { constants, closeSync, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const markerPath = '/var/lib/incudal-backup/recovery-hold.json'
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
const decode = value => new TextDecoder('utf-8', { fatal: true }).decode(value)
const json = value => JSON.parse(Buffer.isBuffer(value) ? decode(value) : value)

export function assertRecoveryMarker(marker) {
  assert.ok(marker && marker.mode === 'restore' && uuid.test(marker.taskId) && marker.batchId === marker.taskId, 'RECOVERY_READINESS_MARKER_INVALID')
}

export function readRecoveryMarker(path = markerPath) {
  for (let parent = dirname(resolve(path)); ; parent = dirname(parent)) {
    const s = lstatSync(parent)
    assert.ok(s.isDirectory() && !s.isSymbolicLink() && s.uid === 0 && !(s.mode & 0o022), 'RECOVERY_READINESS_MARKER_DIRECTORY_UNTRUSTED')
    if (parent === dirname(parent)) break
  }
  const before = lstatSync(path)
  assert.ok(before.isFile() && !before.isSymbolicLink() && before.uid === 0 && before.nlink === 1 && [0o600, 0o640].includes(before.mode & 0o7777) && before.size > 0 && before.size <= 65536, 'RECOVERY_READINESS_MARKER_UNTRUSTED')
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const fields = ['dev', 'ino', 'mode', 'uid', 'gid', 'nlink', 'size', 'mtimeMs', 'ctimeMs']
    for (const item of [fstatSync(fd)]) assert.ok(fields.every(key => before[key] === item[key]), 'RECOVERY_READINESS_MARKER_CHANGED')
    const bytes = readFileSync(fd)
    for (const item of [fstatSync(fd), lstatSync(path)]) assert.ok(fields.every(key => before[key] === item[key]), 'RECOVERY_READINESS_MARKER_CHANGED')
    assert.equal(bytes.length, before.size)
    const marker = json(bytes)
    assertRecoveryMarker(marker)
    return marker
  } finally { closeSync(fd) }
}

export function assertProtectedHealth(body) {
  const health = json(body)
  assert.ok(health?.status === 'ok' && health.recoveryHeld === true && health.businessStartupReady === false, 'RECOVERY_READINESS_HEALTH_NOT_PROTECTED')
}

export function assertBlockedResponse(status, body, headers) {
  assert.equal(String(status), '503', 'RECOVERY_READINESS_EXPECTED_503')
  const reply = json(body)
  assert.ok(reply?.code === 'PLATFORM_RECOVERY_HELD' && typeof reply.error === 'string' && reply.error.length > 0, 'RECOVERY_READINESS_GATE_RESPONSE_INVALID')
  assert.match(headers, /^content-type:\s*application\/json(?:;[^\r\n]*)?\r?$/im)
  assert.match(headers, /^retry-after:\s*60\s*\r?$/im)
  // Cloudflare can echo Upgrade: websocket on the actual 503 response.
  // Only a 101 status completes the handshake; the exact 503 JSON gate still
  // proves rejection. Do not confuse an advertised protocol with admission.
  const upgrades = headers.match(/^upgrade:[^\r\n]*\r?$/gim) || []
  assert.ok(upgrades.length <= 1 && upgrades.every(value => /^upgrade:\s*websocket\s*\r?$/i.test(value)), 'RECOVERY_READINESS_UNEXPECTED_UPGRADE_HEADER')
}

export function assertBlockedWebsocket(raw) {
  const text = Buffer.isBuffer(raw) ? decode(raw) : raw
  const matches = [...text.matchAll(/^HTTP\/[\d.]+ (\d{3})[^\r\n]*\r?\n/gm)]
  assert.ok(matches.length === 1 || matches.length === 2 && matches[0][1] === '200' && /connection established/i.test(matches[0][0]), 'RECOVERY_READINESS_HTTP_RESPONSE_INVALID')
  const final = text.slice(matches.at(-1).index)
  const separator = /\r?\n\r?\n/.exec(final)
  assert.ok(separator, 'RECOVERY_READINESS_HTTP_HEADERS_MISSING')
  assertBlockedResponse(matches.at(-1)[1], final.slice(separator.index + separator[0].length), final.slice(0, separator.index))
}

function boundedRead(path) {
  const s = lstatSync(path)
  assert.ok(s.isFile() && !s.isSymbolicLink() && s.size <= 4 * 1024 * 1024, 'RECOVERY_READINESS_REPLY_INVALID')
  return readFileSync(path)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    readRecoveryMarker()
    const [mode, ...args] = process.argv.slice(2)
    if (mode === 'health' && args.length === 1) assertProtectedHealth(boundedRead(args[0]))
    else if (mode === 'websocket' && args.length === 1) assertBlockedWebsocket(boundedRead(args[0]))
    else if (mode === 'blocked' && args.length === 3) assertBlockedResponse(args[0], boundedRead(args[1]), decode(boundedRead(args[2])))
    else throw Error('RECOVERY_READINESS_ARGUMENTS_INVALID')
    console.log('Recovery protection verified; business traffic remains blocked.')
  } catch {
    console.error('RECOVERY_READINESS_VERIFICATION_FAILED')
    process.exitCode = 1
  }
}
