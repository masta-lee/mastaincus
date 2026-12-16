import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import ssh2 from 'ssh2'
import { seedGatewayHostEndpoint, probeGatewayHost, sshFingerprint, validateGatewayResponse } from '../src/services/onboarding-ssh.js'

let checks = 0
const equal = (actual: unknown, expected: unknown, message?: string) => { checks++; assert.deepEqual(actual, expected, message) }
const nodeId = randomUUID(), peer = Buffer.alloc(32, 7).toString('base64'), gatewayKey = ssh2.utils.generateKeyPairSync('ed25519')
const directory = await mkdtemp(join(tmpdir(), 'incudal-management-network-'))
const keyPath = join(directory, 'management.private.key')
await writeFile(keyPath, gatewayKey.private, { mode: 0o600 })
let reply: any = { nodeId, endpointSeeded: true, keysAndRoutesPreserved: true }, capability: unknown = 1
const requests: Array<{ command: string; body: any }> = [], connections = new Set<ssh2.Connection>()
const server = new ssh2.Server({ hostKeys: [gatewayKey.private] }, connection => {
  connections.add(connection); connection.on('close', () => connections.delete(connection)); connection.on('error', () => {})
  connection.on('authentication', context => context.method === 'publickey' && context.username === 'root' ? context.accept() : context.reject())
  connection.on('ready', () => connection.on('session', accept => accept().on('exec', (accept, _reject, info) => {
    const channel = accept(); let body = ''
    channel.on('data', (data: Buffer) => { body += data.toString() })
    channel.on('end', () => {
      requests.push({ command: info.command, body: body ? JSON.parse(body) : null })
      channel.write(JSON.stringify(info.command === 'status' ? { managementNetworkProbeVersion: capability } : reply))
      channel.exit(0); channel.end()
    })
  })))
})
server.listen(0, '127.0.0.1'); await once(server, 'listening')
Object.assign(process.env, { ONBOARDING_GATEWAY_HOST: '127.0.0.1', ONBOARDING_GATEWAY_PORT: String((server.address() as { port: number }).port),
  ONBOARDING_GATEWAY_KEY_PATH: keyPath, ONBOARDING_WG_ENDPOINT: 'gateway.example.com:51820' })
const parsed = ssh2.utils.parseKey(gatewayKey.private)
assert.ok(!(parsed instanceof Error) && !Array.isArray(parsed))
process.env.ONBOARDING_GATEWAY_FINGERPRINT = sshFingerprint(parsed.getPublicSSH())
const seed = { nodePublicKey: peer, managementIp: '10.253.240.2', publicIp: '8.8.4.4', listenPort: 40774 }
const probe = { sshPort: 22, sshFingerprint: 'SHA256:' + 'a'.repeat(43), nodePublicKey: peer, networkContinuity: true as const }
try {
  equal((await seedGatewayHostEndpoint(nodeId, seed)).endpointSeeded, true)
  equal(requests.at(-1)!.command, `endpoint ${nodeId}`)
  const request = requests.at(-1)!.body
  equal(Object.keys(request).sort(), ['expiresAt', 'listenPort', 'managementIp', 'nodePublicKey', 'publicIp'])
  assert.ok(request.expiresAt > Date.now() && request.expiresAt <= Date.now() + 45000)
  reply = { ...reply, endpointSeeded: false }; equal((await seedGatewayHostEndpoint(nodeId, seed)).endpointSeeded, false)
  for (const invalid of [{ ...reply, nodeId: randomUUID() }, { ...reply, endpointSeeded: 1 }, { ...reply, keysAndRoutesPreserved: false },
    { ...reply, extra: true }, { nodeId }]) {
    reply = invalid; checks++; await assert.rejects(seedGatewayHostEndpoint(nodeId, seed), /GATEWAY_RESPONSE_INVALID/)
  }
  const beforeInvalid = requests.length
  for (const change of [{ listenPort: 0 }, { listenPort: 65536 }, { listenPort: 1.5 }, { publicIp: '127.0.0.1' }, { publicIp: '169.254.169.254' },
    { managementIp: 'invalid' }, { nodePublicKey: 'invalid' }]) { checks++; await assert.rejects(seedGatewayHostEndpoint(nodeId, { ...seed, ...change }), /GATEWAY_RESPONSE_INVALID/) }
  equal(requests.length, beforeInvalid, 'invalid endpoint input does not even open a gateway command')
  reply = { nodeId, sshIdentityVerified: true, keysAndRoutesPreserved: true, listenPortPinned: true, newUdpPathVerified: true }
  equal(await probeGatewayHost(nodeId, probe), undefined)
  equal(requests.at(-1)!.command, `probe ${nodeId}`)
  for (const change of [{ listenPortPinned: false }, { newUdpPathVerified: false }, { newUdpPathVerified: 1 }, { nodeId: randomUUID() }, { extra: true }]) {
    const original = reply; reply = { ...reply, ...change }; checks++; await assert.rejects(probeGatewayHost(nodeId, probe), /GATEWAY_RESPONSE_INVALID/); reply = original
  }
  for (const old of [undefined, 0, true, '1']) {
    capability = old; const before = requests.filter(item => item.command.startsWith('probe ')).length
    checks++; await assert.rejects(probeGatewayHost(nodeId, probe), /HARDENING_KERNEL_CHANNEL_UPGRADE_REQUIRED/)
    equal(requests.filter(item => item.command.startsWith('probe ')).length, before, 'old or malformed capability never runs the probe')
  }
  const base = { publicKey: peer, controlIp: '10.253.240.1', network: '10.253.240.0/20', managementSshPublicKey: gatewayKey.public,
    endpointSeedVersion: 1, listenPortProtocolVersion: 1, managementNetworkProbeVersion: 1 }
  const accepted = validateGatewayResponse(base, 'gateway.example.com:51820', 'gateway.example.com')
  equal(accepted.endpointSeedVersion, 1); equal(accepted.listenPortProtocolVersion, 1); equal(accepted.managementNetworkProbeVersion, 1)
  for (const field of ['endpointSeedVersion', 'listenPortProtocolVersion', 'managementNetworkProbeVersion']) for (const value of [0, true, '1']) {
    checks++; assert.throws(() => validateGatewayResponse({ ...base, [field]: value }, 'gateway.example.com:51820', 'gateway.example.com'), /GATEWAY_RESPONSE_INVALID/)
  }
  for (const [file, suite] of [['test-host-gateway-dns.py', 'PortStateTests'], ['test-onboarding-gateway.py', 'EndpointSeedTests'], ['test-onboarding-gateway.py', 'ManagementPacketTests'], ['test-onboarding-gateway.py', 'PinnedHostKeyTests'], ['test-onboarding-gateway.py', 'ManagementReadyTests'], ['test-onboarding-gateway.py', 'ManagementProcessTests'], ['test-onboarding-gateway.py', 'ManagementNetworkTests']]) {
    const result = spawnSync(process.platform === 'win32' ? 'python' : 'python3', ['../scripts/' + file, suite], { encoding: 'utf8', windowsHide: true, timeout: 30000 })
    equal(result.status, 0, result.stdout + result.stderr); console.log(`${file} ${suite}: ${result.stderr.trim()}`)
  }
  console.log(`PASS ${checks} management network transport/capability/input/receipt controls, plus durable port and endpoint state tests; only local SSH fixtures used`)
} finally {
  for (const connection of connections) connection.end()
  await new Promise<void>(resolve => server.close(() => resolve()))
  await rm(directory, { recursive: true, force: true })
}
