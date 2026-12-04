import assert from 'node:assert/strict'
import { chmodSync, linkSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { assertBlockedResponse, assertBlockedWebsocket, assertProtectedHealth, assertRecoveryMarker, readRecoveryMarker } from './verify-recovery-readiness.mjs'

const marker = { taskId: '11111111-2222-3333-4444-555555555555', batchId: '11111111-2222-3333-4444-555555555555', mode: 'restore' }
const health = { status: 'ok', recoveryHeld: true, businessStartupReady: false }
const body = JSON.stringify({ code: 'PLATFORM_RECOVERY_HELD', error: 'Platform recovery awaits administrator reconciliation' })
const headers = 'HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\nRetry-After: 60\r\n'
const raw = headers + '\r\n' + body
let checks = 0
const pass = fn => { fn(); checks++ }
const reject = fn => { assert.throws(fn); checks++ }
pass(() => assertRecoveryMarker(marker))
pass(() => assertProtectedHealth(JSON.stringify(health)))
pass(() => assertBlockedResponse('503', body, headers))
pass(() => assertBlockedWebsocket(raw))
pass(() => assertBlockedWebsocket('HTTP/1.1 200 Connection established\r\n\r\n' + raw))
pass(() => assertBlockedWebsocket(Buffer.from(raw.replaceAll('\r\n', '\n'))))
pass(() => assertBlockedWebsocket(headers + 'Upgrade: websocket\r\n\r\n' + body))
pass(() => assertBlockedWebsocket('HTTP/1.1 200 Connection Established\r\n\r\n' + headers + 'Upgrade: websocket\r\n\r\n' + body))
for (const patch of [{ mode: 'backup' }, { batchId: 'different' }, { taskId: 123 }, { taskId: 'bad' }]) reject(() => assertRecoveryMarker({ ...marker, ...patch }))
for (const patch of [{ status: 'failed' }, { recoveryHeld: false }, { recoveryHeld: 'true' }, { businessStartupReady: true }, { businessStartupReady: 'false' }]) reject(() => assertProtectedHealth(JSON.stringify({ ...health, ...patch })))
for (const value of ['{}', '{', 'null', '[]', Buffer.from([255])]) reject(() => assertProtectedHealth(value))
for (const status of [200, 101, 401, 502, '5030']) reject(() => assertBlockedResponse(status, body, headers))
for (const value of ['{}', 'not-json', JSON.stringify({ code: 'PLATFORM_STARTING', error: 'starting' }), JSON.stringify({ code: 'PLATFORM_RECOVERY_HELD' })]) reject(() => assertBlockedResponse('503', value, headers))
for (const value of [headers.replace('60', '5'), headers.replace('application/json', 'text/html'), headers + 'Upgrade: h2c\r\n']) reject(() => assertBlockedResponse('503', body, value))
for (const value of ['', 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n', raw.replace('503 Service', '502 Service'), raw.replace(body, '<html>proxy error</html>'), raw + '\nHTTP/1.1 503 spoofed\n\n{}', 'HTTP/1.1 200 OK\r\n\r\n' + raw]) reject(() => assertBlockedWebsocket(value))
let nativeFileChecks = 0
if (process.platform === 'linux' && process.getuid() === 0) {
  const root = resolve(mkdtempSync(join(tmpdir(), 'incudal-recovery-readiness-')))
  // The native marker checker refuses a writable ancestor; use a root-owned
  // directory below /root for the actual POSIX file controls, never the live marker.
  const nativeRoot = '/root/' + basename(root)
  assert.equal(dirname(nativeRoot), '/root')
  mkdirSync(nativeRoot, { mode: 0o700 })
  try {
    const file = join(nativeRoot, 'hold.json')
    writeFileSync(file, JSON.stringify(marker), { mode: 0o600 })
    pass(() => assert.deepEqual(readRecoveryMarker(file), marker)); nativeFileChecks++
    chmodSync(file, 0o640); pass(() => assert.deepEqual(readRecoveryMarker(file), marker)); nativeFileChecks++
    chmodSync(file, 0o660); reject(() => readRecoveryMarker(file)); nativeFileChecks++
    chmodSync(file, 0o600)
    symlinkSync(file, join(nativeRoot, 'link.json')); reject(() => readRecoveryMarker(join(nativeRoot, 'link.json'))); nativeFileChecks++
    linkSync(file, join(nativeRoot, 'hardlink.json')); reject(() => readRecoveryMarker(file)); nativeFileChecks++
  } finally {
    assert.ok(dirname(nativeRoot) === '/root' && basename(nativeRoot).startsWith('incudal-recovery-readiness-'))
    rmSync(nativeRoot, { recursive: true })
    assert.ok(dirname(root) === resolve(tmpdir()) && basename(root).startsWith('incudal-recovery-readiness-'))
    rmSync(root, { recursive: true })
  }
}
console.log('PASS recovery readiness controls', checks, 'native root file controls', nativeFileChecks, '(normal WebSocket admission is separate from verified recovery rejection)')
