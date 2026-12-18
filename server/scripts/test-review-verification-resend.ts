import assert from 'node:assert/strict'
import { randomUUID, X509Certificate } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer as createHttpsServer } from 'node:https'
import { tmpdir } from 'node:os'
import { join, resolve, sep } from 'node:path'
import type { Socket } from 'node:net'
import { createServer } from 'node:tls'
import Fastify from 'fastify'
import type { Prisma } from '@prisma/client'

const database = new URL(process.env.DATABASE_URL || '')
assert.ok(['postgresql:', 'postgres:'].includes(database.protocol) && ['127.0.0.1', 'localhost', '[::1]'].includes(database.hostname) &&
  /^\/[a-zA-Z0-9_]+_pool_test$/.test(database.pathname) && !database.search && !database.hash)
process.env.JWT_SECRET ||= 'verification-resend-fixture-only'
const { prisma, closePrismaDatabase } = await import('../src/db/prisma.js')
const { default: routes } = await import('../src/routes/verification.js')
const { default: notificationRoutes } = await import('../src/routes/notifications.js')
const { clearTransporterCache } = await import('../src/lib/mailer.js')
const { invalidateAllConfigCache } = await import('../src/lib/config-cache.js')
const { claimOperationVerificationRequirement, isOperationVerified, cleanupExpiredVerifications } = await import('../src/lib/operation-verification.js')
const { sendVerificationNotification } = await import('../src/lib/notifier.js')
const { accountOperationVerificationBinding, notificationOperationVerificationBinding } = await import('../src/db/operation-verification-binding.js')
const { loadAuthorizedOperationVerificationResource } = await import('../src/db/operation-verification-resource-authorization.js')
const { createInstanceTask, validateDestructiveTaskExecution, getInstanceTaskById, getActiveTaskForInstance, getUserInstanceTasks, cancelInstanceTask } = await import('../src/db/instance-tasks.js')
const { executeTask } = await import('../src/workers/instanceTaskWorker.js')
const { getHostHealth } = await import('../src/lib/incus/host-health.js')
const { closeAllClients } = await import('../src/lib/incus/incus-pool.js')
const { transferHostIdentity } = await import('../src/lib/transfer-host-identity.js')
const {sealNotificationConfig,openNotificationConfig}=await import('../src/lib/notification-config.js')
const {encryptSensitiveData}=await import('../src/lib/security.js')
const tag = 'verification-resend-' + randomUUID().slice(0, 8), messages: string[] = [], sockets = new Set<Socket>()
const originalFetch = globalThis.fetch
let materialRemote: ReturnType<typeof createHttpsServer> | undefined
let materialTemp: string | undefined
let delivery: 'accepted' | 'held' | 'rejected' = 'accepted'
const held: Array<{ message: string; finish: () => void }> = []
const mailRoot=await mkdtemp(join(tmpdir(),'verification-smtp-')),mailKey=join(mailRoot,'key.pem'),mailCert=join(mailRoot,'cert.pem')
execFileSync(process.env.REVIEW_OPENSSL||(process.platform==='win32'?'C:/Program Files/Git/usr/bin/openssl.exe':'openssl'),['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-keyout',mailKey,'-out',mailCert],{stdio:'pipe',windowsHide:true})
const certificate=await readFile(mailCert,'utf8'),{rootCertificates}=await import('node:tls'),nodemailer=(await import('nodemailer')).default
const originalTransport=nodemailer.createTransport.bind(nodemailer)
nodemailer.createTransport=((options:any)=>originalTransport({...options,tls:{...options.tls,ca:[...rootCertificates,certificate]}}))as typeof nodemailer.createTransport
const smtp = createServer({key:await readFile(mailKey),cert:certificate},socket => {
  sockets.add(socket); socket.on('close', () => sockets.delete(socket)); socket.setEncoding('utf8'); socket.write('220 isolated SMTP\r\n')
  let buffer = '', data = false, message = ''
  socket.on('data', chunk => {
    buffer += chunk
    while (buffer.includes('\r\n')) {
      const end = buffer.indexOf('\r\n'), line = buffer.slice(0, end); buffer = buffer.slice(end + 2)
      if (data) {
        if (line !== '.') { message += line + '\r\n'; continue }
        data = false
        const completed = message; message = ''
        if (delivery === 'held') held.push({ message: completed, finish: () => { messages.push(completed); socket.write('250 queued\r\n') } })
        else if (delivery === 'rejected') socket.write('550 fixture rejects delivery\r\n')
        else { messages.push(completed); socket.write('250 queued\r\n') }
        continue
      }
      if (/^EHLO|^HELO/.test(line)) socket.write('250-isolated\r\n250 AUTH PLAIN\r\n')
      else if (/^AUTH/.test(line)) socket.write('235 authenticated\r\n')
      else if (/^DATA/.test(line)) { data = true; socket.write('354 send mail\r\n') }
      else if (/^QUIT/.test(line)) socket.end('221 bye\r\n')
      else socket.write('250 ok\r\n')
    }
  })
})
await new Promise<void>(resolve => smtp.listen(0, '127.0.0.1', resolve))
const config = { smtp_enabled: 'true', smtp_host: '127.0.0.1', smtp_port: String((smtp.address() as { port: number }).port),
  smtp_secure: 'true', smtp_username: 'isolated', smtp_password: encryptSensitiveData('isolated-password'), smtp_from_email: 'sender@example.test' }
const saved = await prisma.systemConfig.findMany({ where: { key: { in: Object.keys(config) } } })
const users = await Promise.all(['a', 'b'].map(letter => prisma.user.create({ data: {
  username: `${tag}-${letter}`, passwordHash: 'unusable-fixture', email: `${tag}-${letter}@example.test`
} })))
const resourceHost = await prisma.host.create({ data: {
  userId: users[0].id, name: `${tag}-host`, url: 'https://127.0.0.1:1'
} })
const fixtureImage = await prisma.systemImage.create({ data: { name: tag, remoteAlias: `${tag}/debian`, icon: 'debian', instanceType: 'both' } })
const resourceInstances = await Promise.all(Array.from({ length: 9 }, (_, index) => prisma.instance.create({ data: {
  userId: users[0].id, hostId: resourceHost.id, name: `${tag}-resource-${index}`, incusId: `${tag}-resource-${index}`,
  image: fixtureImage.remoteAlias, cpu: 100, memory: 128, disk: 1, status: 'stopped'
} })))
const firstResourceId = resourceInstances[0].id
const resourceSnapshot = await prisma.snapshot.create({ data: {
  instanceId: firstResourceId, name: tag, incusName: tag
} })
const resourceBackup = await prisma.backup.create({ data: {
  instanceId: firstResourceId, name: tag, incusName: tag, status: 'ready'
} })
const admissionStorage = await prisma.storageConfig.create({ data: { userId: users[0].id, name: tag, type: 'WEBDAV', host: 'https://1.1.1.1' } })
let actor = users[0]
let sessionId = tag, issuedAt = Math.floor(Date.now() / 1000) + 1
const currentActor = () => ({ id: actor.id, sid: sessionId, iat: issuedAt })
const app = Fastify()
app.decorate('authenticate', async request => { request.user = { id: actor.id, username: actor.username, role: 'user', sid: sessionId, iat: issuedAt } })
const request = () => app.inject({ method: 'POST', url: '/verification/request', payload: { operationType: 'disable_2fa' } })
app.post('/fixture/claim-resource', async () => claimOperationVerificationRequirement(actor.id, 'reinstall_instance', firstResourceId, currentActor()))
app.post<{ Body: { taskType: 'rebuild' | 'recreate'; entry?: 'user' | 'host' } }>('/fixture/admission', async (request, reply) => {
  try {
    const task = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
      taskType: request.body.taskType, imageAlias: fixtureImage.remoteAlias, sensitiveAuthorization: { actor: currentActor(), entry: request.body.entry ?? 'user',
        expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId, expectedHostIdentity: transferHostIdentity(resourceHost) } })
    return reply.code(202).send({ id: task.id })
  } catch (error) {
    if (error instanceof Error && 'code' in error) return reply.code('statusCode' in error ? Number(error.statusCode) : 409).send({ code: error.code })
    return reply.code(409).send({ code: 'INSTANCE_TASK_CONFLICT' })
  }
})
app.post<{ Body: { id: number } }>('/fixture/execution', async (request, reply) => {
  const task = await prisma.instanceTask.findUniqueOrThrow({ where: { id: request.body.id } })
  try { await validateDestructiveTaskExecution(task); return { accepted: true } }
  catch { return reply.code(409).send({ accepted: false }) }
})
const record = () => prisma.operationVerification.findFirstOrThrow({ where: { userId: actor.id, operationType: 'disable_2fa' }, orderBy: { createdAt: 'desc' } })
const codeFor = (email: string) => {
  const message = [...messages].reverse().find(value => value.includes('To: ' + email)); assert.ok(message)
  const decoded = message.replace(/=\r\n/g, '').replace(/=([0-9A-F]{2})/g, (_, value: string) => String.fromCharCode(parseInt(value, 16)))
  const code = decoded.match(/>\s*(\d{6})\s*</)?.[1]; assert.ok(code); return code
}
async function queuedRequest(mutate: (tx: Prisma.TransactionClient) => Promise<unknown>, run = request,
  materialLock?: { keyId: number } | { commandId: number } | { imageId: number } | { hostId: number }) {
  let release!: () => void, ready!: (pid: number) => void, rejectReady!: (err: unknown) => void
  const hold = new Promise<void>(resolve => { release = resolve })
  const started = new Promise<number>((resolve, reject) => { ready = resolve; rejectReady = reject })
  const blocker = prisma.$transaction(async tx => {
    if (materialLock && 'keyId' in materialLock) await tx.$queryRaw`SELECT id FROM ssh_keys WHERE id = ${materialLock.keyId} FOR UPDATE`
    else if (materialLock && 'commandId' in materialLock) await tx.$queryRaw`SELECT id FROM custom_init_commands WHERE id = ${materialLock.commandId} FOR UPDATE`
    else if (materialLock && 'imageId' in materialLock) await tx.$queryRaw`SELECT id FROM system_images WHERE id = ${materialLock.imageId} FOR UPDATE`
    else if (materialLock) await tx.$queryRaw`SELECT id FROM hosts WHERE id = ${materialLock.hostId} FOR UPDATE`
    else await tx.$queryRaw`SELECT id FROM users WHERE id = ${actor.id} FOR UPDATE`
    await mutate(tx)
    const [row] = await tx.$queryRaw<Array<{ pid: number }>>`SELECT pg_backend_pid() AS pid`
    ready(row.pid); await hold
  }, { timeout: 15000 })
  void blocker.catch(rejectReady)
  const pid = await started
  let settled = false, blocked = false
  const pending = run().then(response => { settled = true; return response })
  try {
    const end = Date.now() + 3500
    while (!settled && Date.now() < end) {
      const [row] = await prisma.$queryRaw<Array<{ count: bigint }>>`SELECT count(*) FROM pg_stat_activity WHERE ${pid} = ANY(pg_blocking_pids(pid))`
      if (Number(row.count)) { blocked = true; break }
      await new Promise(resolve => setTimeout(resolve, 20))
    }
  } finally { release(); await blocker }
  return { blocked, response: await pending }
}
let failure: unknown
try {
  for (const [key, value] of Object.entries(config)) await prisma.systemConfig.upsert({ where: { key }, create: { key, value }, update: { value } })
  invalidateAllConfigCache(); clearTransporterCache(); await app.register(routes, { prefix: '/verification' })
  await app.register(notificationRoutes, { prefix: '/notifications' })
  const addPersonalChannel = () => app.inject({ method: 'POST', url: '/notifications/', payload: {
    type: 'email', name: tag + '-current-write', config: { email: actor.email }
  } })
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
  const bannedChannelCreateStatus: number = (await addPersonalChannel()).statusCode
  assert.equal(bannedChannelCreateStatus, 401, 'personal channel creation must recheck current account status instead of trusting the earlier authenticated actor')
  assert.equal(await prisma.notificationChannel.count({ where: { userId: actor.id } }), 0)
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
  await prisma.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
  assert.equal((await addPersonalChannel()).statusCode, 401)
  assert.equal(await prisma.notificationChannel.count({ where: { userId: actor.id } }), 0)
  await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
  for (const mode of ['banned', 'session', 'account'] as const) {
    const queued = await queuedRequest(tx => mode === 'banned' ? tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
      : tx.tokenInvalidation.create({ data: { userId: actor.id, sessionId: mode === 'session' ? sessionId : '__USER_LEVEL__', invalidatedAt: issuedAt } }), addPersonalChannel)
    assert.equal(queued.blocked, true, 'notification inserts must wait for the current account lock')
    assert.equal(queued.response.statusCode, 401)
    assert.equal(await prisma.notificationChannel.count({ where: { userId: actor.id } }), 0)
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
    await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
  }
  const personalCreated = await addPersonalChannel()
  assert.equal(personalCreated.statusCode, 201)
  const personalWriteId: number = personalCreated.json().channel.id
  const personalWrite = await prisma.notificationChannel.findUniqueOrThrow({ where: { id: personalWriteId } })
  const writePersonal = (mode: 'patch' | 'delete' | 'toggle') => app.inject(mode === 'patch'
    ? { method: 'PATCH', url: `/notifications/${personalWriteId}`, payload: { name: tag + '-changed', config: { email: 'changed@example.test' } } }
    : { method: mode === 'delete' ? 'DELETE' : 'POST', url: `/notifications/${personalWriteId}${mode === 'toggle' ? '/toggle' : ''}` })
  for (const operation of ['patch', 'delete', 'toggle'] as const) {
    for (const authorization of ['banned', 'session', 'account', 'owner', 'global', 'alert'] as const) {
      const queued = await queuedRequest(tx => authorization === 'banned'
        ? tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
        : authorization === 'session' || authorization === 'account'
          ? tx.tokenInvalidation.create({ data: { userId: actor.id, sessionId: authorization === 'session' ? sessionId : '__USER_LEVEL__', invalidatedAt: issuedAt } })
          : tx.notificationChannel.update({ where: { id: personalWriteId }, data: authorization === 'owner' ? { userId: users[1].id }
            : authorization === 'global' ? { isGlobal: true } : { alertCategory: 'ticket' } }), () => writePersonal(operation))
      assert.equal(queued.blocked, true, `${operation}/${authorization} must wait for current write authorization`)
      assert.equal(queued.response.statusCode, ['owner', 'global', 'alert'].includes(authorization) ? 403 : 401)
      assert.equal(queued.response.json().code, ['owner', 'global', 'alert'].includes(authorization) ? 'FORBIDDEN' : 'AUTHENTICATION_STATE_CHANGED')
      const unchanged = await prisma.notificationChannel.findUniqueOrThrow({ where: { id: personalWriteId } })
      assert.equal(unchanged.name, personalWrite.name)
      assert.deepEqual(unchanged.config, personalWrite.config)
      assert.equal(unchanged.enabled, personalWrite.enabled)
      await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
      await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
      await prisma.notificationChannel.update({ where: { id: personalWriteId }, data: { userId: actor.id, isGlobal: false, alertCategory: null } })
    }
  }
  const changedChannelType = await queuedRequest(tx => tx.notificationChannel.update({ where: { id: personalWriteId },
    data: { type: 'telegram', config: sealNotificationConfig({ botToken: 'fixture-channel-type', chatId: '123' }) } }), () => writePersonal('patch'))
  assert.equal(changedChannelType.blocked, true)
  assert.equal(changedChannelType.response.statusCode, 409, 'configuration validated for an old channel type must not overwrite a different current type')
  await prisma.notificationChannel.update({ where: { id: personalWriteId }, data: { type: 'email', config: sealNotificationConfig({ email: actor.email }) } })
  const toggleReplies = await Promise.all(Array.from({ length: 8 }, () => writePersonal('toggle')))
  assert.ok(toggleReplies.every(response => response.statusCode === 200))
  assert.equal(toggleReplies.filter(response => response.json().enabled).length, 4)
  assert.equal((await prisma.notificationChannel.findUniqueOrThrow({ where: { id: personalWriteId } })).enabled, true)
  assert.equal((await writePersonal('patch')).statusCode, 200)
  assert.deepEqual(openNotificationConfig((await prisma.notificationChannel.findUniqueOrThrow({ where: { id: personalWriteId } })).config), { email: 'changed@example.test' })
  assert.equal((await writePersonal('delete')).statusCode, 200)
  assert.equal(await prisma.notificationChannel.count({ where: { userId: { in: users.map(user => user.id) } } }), 0)
  console.log('PASS personal notification writes recheck current status/session/ownership/scope after real account-lock waits; type changes reject and eight toggles apply once each')
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
  await assert.rejects(createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
    taskType: 'rebuild', imageAlias: fixtureImage.remoteAlias, sensitiveAuthorization: { actor: currentActor(), entry: 'user',
      expectedOwnerId: actor.id, expectedIncusId: resourceInstances[0].incusId, expectedHostIdentity: transferHostIdentity(resourceHost) }
  }), error => error instanceof Error && 'code' in error && error.code === 'AUTHENTICATION_STATE_CHANGED',
  'rebuild admission must reject a revoked current actor before creating a destructive task')
  assert.equal(await prisma.instanceTask.count({ where: { instanceId: firstResourceId } }), 0)
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
  const admissionRequest = (taskType: 'rebuild' | 'recreate', entry: 'user' | 'host' = 'user') =>
    app.inject({ method: 'POST', url: '/fixture/admission', payload: { taskType, entry } })
  for (const taskType of ['rebuild', 'recreate'] as const) {
    const operationType = taskType === 'rebuild' ? 'reinstall_instance' : 'recreate_instance'
    const admissionChannel = await prisma.notificationChannel.create({ data: { userId: actor.id, type: 'email', name: tag + '-admission',
      config: sealNotificationConfig({ email: actor.email }) } })
    const authorized = await prisma.$transaction(tx => loadAuthorizedOperationVerificationResource(tx, currentActor(), operationType, firstResourceId))
    if (authorized.kind !== 'allowed') throw new Error('admission grant fixture unavailable')
    const admissionGrant = await prisma.operationVerification.create({ data: { userId: actor.id, operationType, resourceId: firstResourceId,
      resourceType: notificationOperationVerificationBinding(currentActor(), admissionChannel, authorized.binding), code: 'fixture-admission-only',
      channel: 'email', verified: true, verifiedAt: new Date(), expiresAt: new Date(Date.now() + 600_000) } })
    for (const mode of ['banned', 'session', 'owner', 'incus', 'host', 'status', 'upload', 'restore', 'transfer'] as const) {
      const queued = await queuedRequest(tx => mode === 'banned' ? tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
        : mode === 'session' ? tx.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
          : mode === 'owner' ? tx.instance.update({ where: { id: firstResourceId }, data: { userId: users[1].id } })
            : mode === 'incus' ? tx.instance.update({ where: { id: firstResourceId }, data: { incusId: resourceInstances[0].incusId + '-replaced' } })
              : mode === 'host' ? tx.host.update({ where: { id: resourceHost.id }, data: { url: 'https://127.0.0.1:2' } })
                : mode === 'status' ? tx.instance.update({ where: { id: firstResourceId }, data: { status: taskType === 'rebuild' ? 'running' : 'suspended' } })
                  : mode === 'upload' ? tx.backupUploadTask.create({ data: { userId: actor.id, hostId: resourceHost.id, instanceId: firstResourceId, backupId: resourceBackup.id, storageConfigId: admissionStorage.id } })
                    : mode === 'restore' ? tx.restoreTask.create({ data: { userId: actor.id, hostId: resourceHost.id, instanceId: firstResourceId,
                      originalInstanceName: resourceInstances[0].name, originalIncusId: resourceInstances[0].incusId } })
                      : tx.instanceTransfer.create({ data: { instanceId: firstResourceId, fromUserId: actor.id, toUserId: users[1].id, snapshot: {} } }),
        () => admissionRequest(taskType))
      // Resource changes can be refused before needing the blocked account.
      if (['banned', 'session', 'upload', 'restore', 'transfer'].includes(mode)) assert.equal(queued.blocked, true)
      assert.ok(queued.response.statusCode >= 400, `${taskType}/${mode} must not create a destructive task`)
      assert.ok((await prisma.operationVerification.findUniqueOrThrow({ where: { id: admissionGrant.id } })).verifiedAt)
      assert.equal(await prisma.instanceTask.count({ where: { instanceId: firstResourceId } }), 0)
      await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
      await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
      await prisma.instance.update({ where: { id: firstResourceId }, data: { userId: users[0].id, incusId: resourceInstances[0].incusId, status: 'stopped' } })
      await prisma.host.update({ where: { id: resourceHost.id }, data: { url: resourceHost.url } })
      await prisma.backupUploadTask.deleteMany({ where: { instanceId: firstResourceId } })
      await prisma.restoreTask.deleteMany({ where: { instanceId: firstResourceId } })
      await prisma.instanceTransfer.deleteMany({ where: { instanceId: firstResourceId } })
    }
    const admissionTrigger = 'admission_' + randomUUID().replaceAll('-', '')
    try {
      await prisma.$executeRawUnsafe(`CREATE FUNCTION ${admissionTrigger}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.instance_id = ${firstResourceId} THEN RAISE EXCEPTION 'fixture-admission-insert-failed'; END IF; RETURN NEW; END $$`)
      await prisma.$executeRawUnsafe(`CREATE TRIGGER ${admissionTrigger} BEFORE INSERT ON instance_tasks FOR EACH ROW EXECUTE FUNCTION ${admissionTrigger}()`)
      assert.equal((await admissionRequest(taskType)).statusCode, 409)
      assert.ok((await prisma.operationVerification.findUniqueOrThrow({ where: { id: admissionGrant.id } })).verifiedAt)
    } finally {
      await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${admissionTrigger} ON instance_tasks`)
      await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${admissionTrigger}()`)
    }
    const admitted = await Promise.all(Array.from({ length: 8 }, () => admissionRequest(taskType)))
    assert.equal(admitted.filter(response => response.statusCode === 202).length, 1)
    assert.equal(await prisma.instanceTask.count({ where: { instanceId: firstResourceId } }), 1)
    assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: admissionGrant.id } })).verifiedAt, null)
    await prisma.instanceTask.deleteMany({ where: { instanceId: firstResourceId } })
    await prisma.operationVerification.delete({ where: { id: admissionGrant.id } })
    await prisma.notificationChannel.delete({ where: { id: admissionChannel.id } })
    actor = users[1]
    assert.equal((await admissionRequest(taskType)).statusCode, 403)
    assert.equal((await admissionRequest(taskType, 'host')).statusCode, 403)
    await prisma.user.update({ where: { id: actor.id }, data: { role: 'admin' } })
    assert.equal((await admissionRequest(taskType)).statusCode, 403, 'administrator cannot use the owner-only user entry')
    assert.equal((await admissionRequest(taskType, 'host')).statusCode, 202, 'current administrator retains the maintenance entry without a user grant')
    await prisma.instanceTask.deleteMany({ where: { instanceId: firstResourceId } })
    await prisma.user.update({ where: { id: actor.id }, data: { role: 'user' } })
    actor = users[0]
  }
  console.log('PASS rebuild/recreate current admission: account/resource/workflow races reject without grant consumption, insert failure rolls back grant, eight requests admit once, and maintenance/user permissions remain distinct')
  const privateTaskFields = ['operationOwnerId', 'actorSid', 'actorIat', 'operationEntry', 'operationIdentity']
  const assertPublicTask = (value: unknown) => {
    assert.ok(value && typeof value === 'object')
    assert.ok(privateTaskFields.every(field => !Object.hasOwn(value, field)), 'task API must not expose persisted worker authorization')
  }
  for (const taskType of ['rebuild', 'recreate'] as const) {
    const admitted = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
      taskType, imageAlias: fixtureImage.remoteAlias, sensitiveAuthorization: { actor: currentActor(), entry: 'user',
        expectedOwnerId: actor.id, expectedIncusId: resourceInstances[0].incusId, expectedHostIdentity: transferHostIdentity(resourceHost) } })
    assertPublicTask(admitted)
    assertPublicTask(await getInstanceTaskById(admitted.id))
    assertPublicTask(await getActiveTaskForInstance(firstResourceId))
    assertPublicTask((await getUserInstanceTasks(actor.id)).items.find(task => task.id === admitted.id))
    try {
      await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id, taskType: 'start' })
      assert.fail('an existing task must block a second admission')
    } catch (error) {
      assert.ok(error instanceof Error && 'activeTask' in error)
      assertPublicTask(error.activeTask)
    }
    const task = await prisma.instanceTask.update({ where: { id: admitted.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
    assert.equal(task.operationOwnerId, actor.id)
    assert.equal(task.actorSid, sessionId)
    assert.equal(task.actorIat, issuedAt)
    assert.equal(task.operationEntry, 'user')
    assert.match(task.operationIdentity!, /^destructive-task:v3:[a-f0-9]{64}$/)
    await validateDestructiveTaskExecution(task)
    for (const mode of ['banned', 'session', 'role', 'owner', 'incus', 'host', 'host-owner', 'status', 'image', 'cleanup', 'billing', 'upload', 'restore', 'transfer'] as const) {
      const queued = await queuedRequest(async tx => {
        if (mode === 'banned') await tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
        else if (mode === 'session') await tx.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
        else if (mode === 'role') await tx.user.update({ where: { id: actor.id }, data: { role: 'admin' } })
        else if (mode === 'owner') await tx.instance.update({ where: { id: firstResourceId }, data: { userId: users[1].id } })
        else if (mode === 'incus') await tx.instance.update({ where: { id: firstResourceId }, data: { incusId: resourceInstances[0].incusId + '-replaced' } })
        else if (mode === 'host') await tx.host.update({ where: { id: resourceHost.id }, data: { url: 'https://127.0.0.1:2' } })
        else if (mode === 'host-owner') await tx.host.update({ where: { id: resourceHost.id }, data: { userId: users[1].id } })
        else if (mode === 'status') await tx.instance.update({ where: { id: firstResourceId }, data: { status: taskType === 'rebuild' ? 'running' : 'suspended' } })
        else if (mode === 'image') await tx.instanceTask.update({ where: { id: task.id }, data: { imageAlias: 'fixture/changed' } })
        else if (mode === 'cleanup') await tx.instance.update({ where: { id: firstResourceId }, data: { provisioningCleanupPending: true } })
        else if (mode === 'billing') await tx.instance.update({ where: { id: firstResourceId }, data: { deletionBillingPending: true } })
        else if (mode === 'upload') await tx.backupUploadTask.create({ data: { userId: actor.id, hostId: resourceHost.id, instanceId: firstResourceId, backupId: resourceBackup.id, storageConfigId: admissionStorage.id } })
        else if (mode === 'restore') await tx.restoreTask.create({ data: { userId: actor.id, hostId: resourceHost.id, instanceId: firstResourceId, originalInstanceName: resourceInstances[0].name, originalIncusId: resourceInstances[0].incusId } })
        else await tx.instanceTransfer.create({ data: { instanceId: firstResourceId, fromUserId: actor.id, toUserId: users[1].id, snapshot: {} } })
      }, () => app.inject({ method: 'POST', url: '/fixture/execution', payload: { id: task.id } }))
      assert.equal(queued.response.statusCode, 409, `${taskType}/${mode}: queued authorization must not inherit changed state`)
      if (['banned', 'session', 'role', 'upload', 'restore', 'transfer'].includes(mode)) assert.equal(queued.blocked, true)
      await prisma.user.update({ where: { id: actor.id }, data: { status: 'active', role: 'user' } })
      await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
      await prisma.instance.update({ where: { id: firstResourceId }, data: { userId: users[0].id, incusId: resourceInstances[0].incusId, status: 'stopped', provisioningCleanupPending: false, deletionBillingPending: false } })
      await prisma.host.update({ where: { id: resourceHost.id }, data: { url: resourceHost.url, userId: actor.id } })
      await prisma.instanceTask.update({ where: { id: task.id }, data: { imageAlias: task.imageAlias } })
      await prisma.backupUploadTask.deleteMany({ where: { instanceId: firstResourceId } })
      await prisma.restoreTask.deleteMany({ where: { instanceId: firstResourceId } })
      await prisma.instanceTransfer.deleteMany({ where: { instanceId: firstResourceId } })
    }
    for (const update of [{ retryCount: 1 }, { startedAt: new Date(task.startedAt!.getTime() + 1000) }, { status: 'FAILED' as const }]) {
      await prisma.instanceTask.update({ where: { id: task.id }, data: update })
      await assert.rejects(validateDestructiveTaskExecution(task))
      await prisma.instanceTask.update({ where: { id: task.id }, data: { retryCount: task.retryCount, startedAt: task.startedAt, status: 'PROCESSING' } })
    }
    for (const update of [{ imageAlias: 'fixture/changed' }, { sshKeyId: 98765 }, { customInitCommandIds: '[123]' }, { actorSid: sessionId + '-other' }]) {
      const changedTask = await prisma.instanceTask.update({ where: { id: task.id }, data: update })
      await assert.rejects(validateDestructiveTaskExecution(task))
      await assert.rejects(validateDestructiveTaskExecution(changedTask))
      await prisma.instanceTask.update({ where: { id: task.id }, data: { imageAlias: task.imageAlias, sshKeyId: task.sshKeyId, customInitCommandIds: task.customInitCommandIds, actorSid: task.actorSid } })
    }
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
    const beforeRejectedExecution = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
    const beforeHostHealth = getHostHealth(resourceHost.id) ? { ...getHostHealth(resourceHost.id)! } : undefined
    await executeTask(task.id, { startedAt: task.startedAt, retryCount: task.retryCount })
    const rejectedTask = await prisma.instanceTask.findUniqueOrThrow({ where: { id: task.id } })
    assert.equal(rejectedTask.status, 'FAILED')
    assert.equal(rejectedTask.error, '原登录授权已失效，请重新提交')
    assert.deepEqual(await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } }), beforeRejectedExecution,
      'worker authorization rejection must precede dedicated network, cloud-init and instance changes')
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
    await prisma.instanceTask.update({ where: { id: task.id }, data: { status: 'PROCESSING', actorSid: null } })
    await executeTask(task.id, { startedAt: task.startedAt, retryCount: task.retryCount })
    assert.equal((await prisma.instanceTask.findUniqueOrThrow({ where: { id: task.id } })).error, '原任务缺少身份验证记录，请重新提交')
    assert.deepEqual(getHostHealth(resourceHost.id), beforeHostHealth, 'authorization rejection must not count as a broken host connection')
    await prisma.instanceTask.update({ where: { id: task.id }, data: { status: 'PENDING' } })
    assertPublicTask(await cancelInstanceTask(task.id))
    await prisma.instanceTask.delete({ where: { id: task.id } })
    actor = users[1]
    await prisma.user.update({ where: { id: actor.id }, data: { role: 'admin' } })
    const maintenance = await admissionRequest(taskType, 'host')
    assert.equal(maintenance.statusCode, 202)
    const maintenanceTask = await prisma.instanceTask.update({ where: { id: maintenance.json().id }, data: { status: 'PROCESSING', startedAt: new Date() } })
    await validateDestructiveTaskExecution(maintenanceTask)
    await prisma.user.update({ where: { id: actor.id }, data: { role: 'user' } })
    await assert.rejects(validateDestructiveTaskExecution(maintenanceTask))
    await prisma.instanceTask.delete({ where: { id: maintenanceTask.id } })
    actor = users[0]
  }
  console.log('PASS persisted rebuild/recreate authorization: 28 current-state races, task attempt/payload changes, original consent, legacy rejection, worker zero instance writes and public projection')
  const ownerKey = await prisma.sshKey.create({ data: { userId: users[0].id, name: tag, publicKey: 'ssh-ed25519 fixture-original-key', fingerprint: tag } })
  const foreignKey = await prisma.sshKey.create({ data: { userId: users[1].id, name: tag, publicKey: 'ssh-ed25519 fixture-foreign-key', fingerprint: tag } })
  const ownerCommand = await prisma.customInitCommand.create({ data: { userId: users[0].id, name: tag, command: 'echo fixture-original-command', distros: '["debian"]' } })
  const foreignCommand = await prisma.customInitCommand.create({ data: { userId: users[1].id, name: tag, command: 'echo fixture-foreign-command', distros: '["all"]' } })
  for (const taskType of ['rebuild', 'recreate'] as const) {
    const createMaterialsTask = (sshKeyId?: number, customInitCommandIds?: number[], entry: 'user' | 'host' = 'user') =>
      createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id, taskType,
        imageAlias: fixtureImage.remoteAlias, sshKeyId, customInitCommandIds, sensitiveAuthorization: { actor: currentActor(), entry,
          expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId, expectedHostIdentity: transferHostIdentity(resourceHost) } })
    for (const [keyId, ids] of [[foreignKey.id, []], [0, []], [ownerKey.id, [foreignCommand.id]],
      [ownerKey.id, [ownerCommand.id, ownerCommand.id]], [ownerKey.id, [2147483647]]] as const) {
      await assert.rejects(createMaterialsTask(keyId, [...ids]), 'invalid material selections must not enter the queue')
      assert.equal(await prisma.instanceTask.count({ where: { instanceId: firstResourceId } }), 0)
    }
    const admitted = await createMaterialsTask(ownerKey.id, [ownerCommand.id])
    const task = await prisma.instanceTask.update({ where: { id: admitted.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
    const materials = await validateDestructiveTaskExecution(task)
    assert.equal(materials?.sshKey, ownerKey.publicKey)
    assert.equal(materials?.extraShellCommands, ownerCommand.command)
    for (const mode of ['key-content', 'key-owner', 'command-content', 'command-owner', 'command-disabled', 'command-distros'] as const) {
      const queued = await queuedRequest(async tx => {
        if (mode === 'key-content') await tx.sshKey.update({ where: { id: ownerKey.id }, data: { publicKey: 'ssh-ed25519 fixture-replaced-key' } })
        else if (mode === 'key-owner') await tx.sshKey.update({ where: { id: ownerKey.id }, data: { userId: users[1].id } })
        else await tx.customInitCommand.update({ where: { id: ownerCommand.id }, data: mode === 'command-content'
          ? { command: 'echo fixture-replaced-command' } : mode === 'command-owner' ? { userId: users[1].id }
            : mode === 'command-disabled' ? { enabled: false } : { distros: '["all"]' } })
      }, () => app.inject({ method: 'POST', url: '/fixture/execution', payload: { id: task.id } }),
      mode.startsWith('key-') ? { keyId: ownerKey.id } : { commandId: ownerCommand.id })
      assert.equal(queued.blocked, true, `${taskType}/${mode}: must wait for the current material transaction`)
      assert.equal(queued.response.statusCode, 409, `${taskType}/${mode}: changed contents must reject original consent`)
      await prisma.sshKey.update({ where: { id: ownerKey.id }, data: { userId: users[0].id, publicKey: ownerKey.publicKey } })
      await prisma.customInitCommand.update({ where: { id: ownerCommand.id }, data: { userId: users[0].id, command: ownerCommand.command, enabled: true, distros: ownerCommand.distros } })
    }
    await prisma.sshKey.delete({ where: { id: ownerKey.id } })
    await assert.rejects(validateDestructiveTaskExecution(task), 'deleted selected key cannot fall back to a different key')
    await prisma.sshKey.create({ data: ownerKey })
    await prisma.customInitCommand.delete({ where: { id: ownerCommand.id } })
    await assert.rejects(validateDestructiveTaskExecution(task), 'deleted selected command cannot silently disappear')
    await prisma.customInitCommand.create({ data: ownerCommand })
    await prisma.instanceTask.delete({ where: { id: task.id } })
    const optional = await createMaterialsTask()
    const optionalTask = await prisma.instanceTask.update({ where: { id: optional.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
    assert.equal((await validateDestructiveTaskExecution(optionalTask))?.sshKey, taskType === 'rebuild' ? undefined : ownerKey.publicKey,
      'rebuild preserves password-only login; recreate keeps its original latest-owner-key fallback')
    if (taskType === 'recreate') {
      const newerKey = await prisma.sshKey.create({ data: { userId: users[0].id, name: tag + '-new', publicKey: 'ssh-ed25519 fixture-newer-key', fingerprint: tag + '-new', createdAt: new Date(Date.now() + 1000) } })
      await assert.rejects(validateDestructiveTaskExecution(optionalTask), 'fallback changes also require new consent')
      await prisma.sshKey.delete({ where: { id: newerKey.id } })
    }
    await prisma.instanceTask.delete({ where: { id: optionalTask.id } })
    if (taskType === 'rebuild') {
      materialTemp = await mkdtemp(join(tmpdir(), 'verification-materials-'))
      const certificatePath = join(materialTemp, 'cert.pem'), keyPath = join(materialTemp, 'key.pem')
      Object.assign(process.env,{PANEL_CRT_PATH:certificatePath,PANEL_KEY_PATH:keyPath})
      execFileSync(process.env.REVIEW_OPENSSL || 'openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
        '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', keyPath, '-out', certificatePath], { stdio: 'pipe', windowsHide: true })
      const certificate = await readFile(certificatePath, 'utf8')
      let dispatchedConfig: Record<string, string> | undefined, changedAfterValidation = false
      let connectionMutation: 'none' | 'key' | 'command' | 'banned' | 'session' = 'none', remoteWrites = 0
      let stopFailure: 'none' | 'unavailable' | 'unconfirmed' | 'request-failure' | 'forbidden' | 'not-found-message' | 'invalid-state' | 'confirmation-failure' = 'none', configWrites = 0
      let snapshotReads = 0, stateReads = 0, oldInstanceDeletes = 0, instanceCreates = 0
      let snapshotFailure: 'none' | 'list-failure' | 'invalid-list' | 'invalid-name' | 'delete-failure' | 'still-present' | 'confirmation-failure' | 'success' = 'none', snapshotDeleted = false
      let missingOriginal: 'none' | 'state-only' | 'confirmed' | 'forbidden' | 'unavailable' | 'misleading' = 'none'
      let imageMetadataUnavailable = false
      let misleadingDeleteFailure = false
      const legacyImageConfig = { 'image.os': 'Alpine', 'user.vendor-data': 'obsolete vendor data', 'volatile.cloud-init.instance-id': 'old-boot' }
      const originalUuid = randomUUID(), originalAttempt = randomUUID(), originalCreatedAt = new Date().toISOString()
      const originalRemote = () => ({ name: resourceInstances[0].incusId, type: 'container', created_at: originalCreatedAt,
        config: { ...legacyImageConfig, 'volatile.uuid': originalUuid, 'user.payincus.provisioning-attempt': originalAttempt },
        devices: {root:{type:'disk',path:'/',pool:'fixture',size:'1024MiB'}} })
      materialRemote = createHttpsServer({ cert: certificate, key: await readFile(keyPath), ca: certificate, requestCert: true, rejectUnauthorized: true }, async (request, response) => {
        const reply = (status: number, metadata: unknown) => {
          response.writeHead(status, { 'content-type': 'application/json' })
          response.end(JSON.stringify(status >= 400 ? { type: 'error', error: 'fixture rebuild ends after configuration dispatch', error_code: status } : { type: 'sync', metadata }))
        }
        try {
          if (request.method === 'GET' && request.url === '/1.0') {
            if (connectionMutation === 'key') await prisma.sshKey.update({ where: { id: ownerKey.id }, data: { publicKey: 'ssh-ed25519 fixture-connection-change' } })
            else if (connectionMutation === 'command') await prisma.customInitCommand.update({ where: { id: ownerCommand.id }, data: { command: 'echo fixture-connection-change' } })
            else if (connectionMutation === 'banned') await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
            else if (connectionMutation === 'session') await prisma.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
            return reply(200, {})
          }
          if (request.method !== 'GET') remoteWrites++
          if (request.method === 'DELETE' && request.url === `/1.0/instances/${resourceInstances[0].incusId}`) {
            oldInstanceDeletes++
            if (misleadingDeleteFailure) {
              response.writeHead(500, { 'content-type': 'application/json' })
              response.end(JSON.stringify({ type: 'error', error: 'storage backend not found', error_code: 500 })); return
            }
          }
          if (request.method === 'POST' && request.url === '/1.0/instances') instanceCreates++
          if (request.method === 'GET' && request.url?.endsWith('/snapshots')) {
            snapshotReads++
            if (snapshotFailure === 'list-failure' || snapshotFailure === 'confirmation-failure' && snapshotDeleted) return reply(500, {})
            if (snapshotFailure === 'invalid-list') return reply(200, {})
            if (snapshotFailure === 'invalid-name') return reply(200, [{ name: '../invalid' }])
            if (snapshotFailure !== 'none') return reply(200, snapshotDeleted && snapshotFailure !== 'still-present' ? [] : [{ name: resourceSnapshot.incusName }])
            await prisma.sshKey.update({ where: { id: ownerKey.id }, data: { publicKey: 'ssh-ed25519 fixture-changed-after-validation' } })
            await prisma.customInitCommand.update({ where: { id: ownerCommand.id }, data: { command: 'echo fixture-changed-after-validation' } })
            changedAfterValidation = true; return reply(200, [])
          }
          if (request.method === 'DELETE' && request.url?.includes('/snapshots/')) {
            if (snapshotFailure === 'delete-failure') return reply(500, {})
            snapshotDeleted = true; return reply(200, {})
          }
          if (request.method === 'GET' && request.url?.endsWith('/state')) {
            stateReads++
            if (missingOriginal !== 'none') return reply(404, {})
            if (stopFailure === 'unavailable') return reply(500, {})
            if (stopFailure === 'forbidden') return reply(403, {})
            if (stopFailure === 'not-found-message') {
              response.writeHead(500, { 'content-type': 'application/json' })
              response.end(JSON.stringify({ type: 'error', error: 'Instance not found', error_code: 500 })); return
            }
            if (stopFailure === 'invalid-state') return reply(200, {})
            if (stopFailure === 'confirmation-failure' && stateReads >= 3) return reply(500, {})
            if (stopFailure === 'confirmation-failure') return reply(200, { status: 'Running' })
            return reply(200, { status: stopFailure === 'none' ? 'Stopped' : 'Running' })
          }
          if (request.method === 'GET' && request.url === `/1.0/instances/${resourceInstances[0].incusId}` && missingOriginal !== 'none') {
            if (missingOriginal === 'confirmed') return reply(404, {})
            if (missingOriginal === 'forbidden') return reply(403, {})
            if (missingOriginal === 'unavailable') return reply(500, {})
            if (missingOriginal === 'misleading') {
              response.writeHead(500, { 'content-type': 'application/json' })
              response.end(JSON.stringify({ type: 'error', error: 'Instance not found', error_code: 500 })); return
            }
            return reply(200, originalRemote())
          }
          if (request.method === 'GET' && request.url?.includes('/images/aliases/')) return reply(imageMetadataUnavailable ? 500 : 200, { target: 'fixture-image' })
          if (request.method === 'GET' && request.url?.includes('/images/')) return reply(200, { properties: {} })
          if (request.method === 'GET') return reply(200, originalRemote())
          if (request.method === 'PUT') {
            if (request.url?.endsWith('/state')) return reply(stopFailure === 'request-failure' ? 500 : 200, {})
            configWrites++
            let body = ''; for await (const chunk of request) body += chunk
            dispatchedConfig = JSON.parse(body).config; return reply(200, {})
          }
          return reply(500, {})
        } catch { return reply(500, {}) }
      })
      await new Promise<void>(resolve => materialRemote!.listen(0, '127.0.0.1', resolve))
      const remoteHost = await prisma.host.update({ where: { id: resourceHost.id }, data: {
        url: `https://127.0.0.1:${(materialRemote.address() as { port: number }).port}`, certPath: certificatePath, keyPath,
        serverCertificate: certificate, serverFingerprint: new X509Certificate(certificate).fingerprint256
      } })
      const { createHash } = await import('node:crypto')
      await prisma.instance.update({ where: { id: firstResourceId }, data: { snapshottedSpecs: {
        managedCleanup: { uuid: originalUuid, attempt: originalAttempt, endpointHash: createHash('sha256').update(remoteHost.url).digest('hex') },
        recoveryIdentity: { uuid: originalUuid, createdAt: originalCreatedAt }
      } } })
      for (const mode of ['key', 'command', 'banned', 'session'] as const) {
        connectionMutation = mode
        await prisma.instance.update({ where: { id: firstResourceId }, data: { dedicatedIpv4: true, dedicatedNetworkReady: true } })
        const beforeConnection = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
          taskType, imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
            actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
            expectedHostIdentity: transferHostIdentity(remoteHost)
          } })
        const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        remoteWrites = 0
        await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
        assert.equal(remoteWrites, 0, `connection/${mode}: changed consent must block all remote writes`)
        assert.deepEqual(await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } }), beforeConnection,
          `connection/${mode}: rejection must precede dedicated network and cloud-init writes`)
        assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 1)
        await prisma.instanceTask.delete({ where: { id: running.id } })
        await prisma.sshKey.update({ where: { id: ownerKey.id }, data: { publicKey: ownerKey.publicKey } })
        await prisma.customInitCommand.update({ where: { id: ownerCommand.id }, data: { command: ownerCommand.command } })
        await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
        await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
        await closeAllClients()
      }
      connectionMutation = 'none'
      await prisma.instance.update({ where: { id: firstResourceId }, data: { dedicatedIpv4: false, dedicatedNetworkReady: false } })
      for (const mode of ['unavailable', 'unconfirmed', 'request-failure'] as const) {
        stopFailure = mode; configWrites = 0
        const beforeStop = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
          taskType, imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
            actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
            expectedHostIdentity: transferHostIdentity(remoteHost)
          } })
        const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
        assert.equal(configWrites, 0, `stop/${mode}: remote stop must be confirmed before config or disk changes`)
        assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 1, `stop/${mode}: snapshot records must remain`)
        const afterStop = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        assert.deepEqual(afterStop.cloudInitState, beforeStop.cloudInitState)
        assert.equal(afterStop.image, beforeStop.image); assert.equal(afterStop.rootPassword, beforeStop.rootPassword)
        await prisma.instanceTask.delete({ where: { id: running.id } })
      }
      console.log('PASS rebuild stop preflight rejects unavailable state, failed stop and unconfirmed acknowledgements without configuration or snapshot changes')
      const originalCloudInitState = (await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })).cloudInitState
      await prisma.instance.update({ where: { id: firstResourceId }, data: { cloudInitState: 'completed' } })
      for (const mode of ['unavailable', 'unconfirmed', 'request-failure', 'forbidden', 'not-found-message', 'invalid-state', 'confirmation-failure'] as const) {
        stopFailure = mode; configWrites = 0; snapshotReads = 0; stateReads = 0; oldInstanceDeletes = 0; instanceCreates = 0
        const beforeStop = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
          taskType: 'recreate', imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
            actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
            expectedHostIdentity: transferHostIdentity(remoteHost)
          } })
        const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
        const result = await prisma.instanceTask.findUniqueOrThrow({ where: { id: running.id } })
        assert.equal(result.status, 'FAILED', `recreate stop/${mode}: task must fail at preflight`)
        assert.match(result.error!, mode === 'not-found-message' ? /Instance not found/
          : ['unconfirmed', 'invalid-state'].includes(mode) ? /原实例尚未确认停止/ : /fixture rebuild ends after configuration dispatch/)
        assert.equal(configWrites, 0, `recreate stop/${mode}: configuration must remain untouched`)
        assert.equal(snapshotReads, 0, `recreate stop/${mode}: snapshot cleanup must not begin`)
        assert.equal(oldInstanceDeletes, 0, `recreate stop/${mode}: original instance must not be deleted`)
        assert.equal(instanceCreates, 0, `recreate stop/${mode}: replacement must not be created`)
        assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 1, `recreate stop/${mode}: snapshots must remain on unconfirmed stop`)
        assert.equal(snapshotDeleted, false)
        const afterStop = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        assert.deepEqual(afterStop.cloudInitState, beforeStop.cloudInitState)
        assert.equal(afterStop.image, beforeStop.image); assert.equal(afterStop.rootPassword, beforeStop.rootPassword)
        assert.equal(afterStop.incusId, beforeStop.incusId); assert.equal(afterStop.ipv4, beforeStop.ipv4)
        await prisma.instanceTask.delete({ where: { id: running.id } })
      }
      await prisma.instance.update({ where: { id: firstResourceId }, data: { cloudInitState: originalCloudInitState } })
      console.log('PASS recreate stop preflight rejects seven unavailable, forbidden, misleading, invalid and unconfirmed states before snapshot, configuration, original deletion or replacement creation')
      stopFailure = 'none'
      await prisma.instance.update({ where: { id: firstResourceId }, data: { cloudInitState: 'completed' } })
      for (const mode of ['list-failure', 'invalid-list', 'invalid-name', 'delete-failure', 'still-present', 'confirmation-failure'] as const) {
        snapshotFailure = mode; snapshotDeleted = false; configWrites = 0; oldInstanceDeletes = 0; instanceCreates = 0
        const beforeCleanup = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
          taskType: 'recreate', imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
            actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
            expectedHostIdentity: transferHostIdentity(remoteHost)
          } })
        const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
        const result = await prisma.instanceTask.findUniqueOrThrow({ where: { id: running.id } })
        assert.equal(result.status, 'FAILED', `recreate snapshots/${mode}: failure must remain explicit`)
        assert.match(result.error!, mode === 'invalid-list' ? /快照列表无法识别，重建未开始/
          : mode === 'invalid-name' ? /快照名称无法识别，重建未开始/
          : mode === 'still-present' ? /快照尚未确认清理，重建未开始/ : /fixture rebuild ends after configuration dispatch/)
        assert.equal(configWrites, 0); assert.equal(oldInstanceDeletes, 0); assert.equal(instanceCreates, 0)
        assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 1)
        const afterCleanup = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        assert.deepEqual(afterCleanup.cloudInitState, beforeCleanup.cloudInitState)
        assert.equal(afterCleanup.incusId, beforeCleanup.incusId); assert.equal(afterCleanup.ipv4, beforeCleanup.ipv4)
        assert.equal(afterCleanup.image, beforeCleanup.image); assert.equal(afterCleanup.rootPassword, beforeCleanup.rootPassword)
        await prisma.instanceTask.delete({ where: { id: running.id } })
      }
      snapshotFailure = 'success'
      for (const mode of ['state-only', 'forbidden', 'unavailable', 'misleading'] as const) {
        missingOriginal = mode; snapshotDeleted = false; snapshotReads = 0; configWrites = 0; oldInstanceDeletes = 0; instanceCreates = 0
        const beforeMissing = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
          taskType: 'recreate', imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
            actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
            expectedHostIdentity: transferHostIdentity(remoteHost)
          } })
        const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
        const result = await prisma.instanceTask.findUniqueOrThrow({ where: { id: running.id } })
        assert.equal(result.status, 'FAILED')
        assert.match(result.error!, mode === 'state-only' ? /原实例尚未确认不存在/ : mode === 'misleading' ? /Instance not found/ : /fixture rebuild ends after configuration dispatch/)
        assert.equal(snapshotReads, 0); assert.equal(snapshotDeleted, false)
        assert.equal(configWrites, 0); assert.equal(oldInstanceDeletes, 0); assert.equal(instanceCreates, 0)
        assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 1)
        assert.deepEqual((await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })).cloudInitState, beforeMissing.cloudInitState)
        await prisma.instanceTask.delete({ where: { id: running.id } })
      }
      missingOriginal = 'none'
      snapshotDeleted = false
      const originalBeforeConfirmedCleanup = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
      const fixturePool = await prisma.storagePool.create({ data: { hostId: resourceHost.id, name: `${tag}-recreate`, driver: 'dir' } })
      try {
        for (const mode of ['present', 'confirmed-missing', 'misleading-delete'] as const) {
          missingOriginal = mode === 'confirmed-missing' ? 'confirmed' : 'none'
          misleadingDeleteFailure = mode === 'misleading-delete'
          snapshotDeleted = false; snapshotReads = 0; configWrites = 0; oldInstanceDeletes = 0; instanceCreates = 0
          await prisma.instance.update({ where: { id: firstResourceId }, data: { cloudInitState: 'completed' } })
          const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
            taskType: 'recreate', imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
              actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
              expectedHostIdentity: transferHostIdentity(remoteHost)
            } })
          const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
          await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
          const result = await prisma.instanceTask.findUniqueOrThrow({ where: { id: running.id } })
          assert.equal(result.status, 'PROCESSING', 'unconfirmed original DELETE retains the prepared identity receipt')
          assert.equal((result.replacementState as any).cleanupFromPhase, 'prepared')
          assert.match(result.error!, /REINSTALL_CLEANUP_PENDING/)
          assert.equal(oldInstanceDeletes, 1, `${mode}: confirmed preflight must reach the original deletion boundary`)
          assert.equal(instanceCreates, 0); assert.equal(configWrites, 0)
          assert.equal(snapshotReads, mode === 'confirmed-missing' ? 0 : 2)
          assert.equal(snapshotDeleted, mode !== 'confirmed-missing')
          assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 0)
          const afterCleanup = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
          assert.equal(afterCleanup.cloudInitState, null)
          assert.equal(afterCleanup.incusId, originalBeforeConfirmedCleanup.incusId)
          await prisma.instanceTask.delete({ where: { id: running.id } })
          await prisma.snapshot.create({ data: resourceSnapshot })
          await prisma.instance.update({ where: { id: firstResourceId }, data: { ipv4: originalBeforeConfirmedCleanup.ipv4 } })
        }
      } finally {
        misleadingDeleteFailure = false
        await prisma.storagePool.delete({ where: { id: fixturePool.id } })
        await prisma.natIpv4Reservation.deleteMany({ where: { hostId: resourceHost.id } })
      }
      missingOriginal = 'none'
      snapshotDeleted = false
      await prisma.instance.update({ where: { id: firstResourceId }, data: { cloudInitState: originalCloudInitState } })
      console.log('PASS recreate snapshot preflight rejects six cleanup faults and four unconfirmed-missing states; confirmed cleanup or two exact absent endpoints reach the original deletion boundary without creating a replacement')
      for (const mode of ['list-failure', 'invalid-list', 'invalid-name', 'delete-failure', 'still-present', 'confirmation-failure'] as const) {
        snapshotFailure = mode; snapshotDeleted = false; configWrites = 0
        const beforeCleanup = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        const admission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
          taskType, imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
            actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
            expectedHostIdentity: transferHostIdentity(remoteHost)
          } })
        const running = await prisma.instanceTask.update({ where: { id: admission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
        await executeTask(running.id, { startedAt: running.startedAt, retryCount: running.retryCount })
        assert.equal(configWrites, 0, `snapshots/${mode}: unconfirmed cleanup must stop before configuration or disk changes`)
        assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 1, `snapshots/${mode}: platform records must remain`)
        const afterCleanup = await prisma.instance.findUniqueOrThrow({ where: { id: firstResourceId } })
        assert.deepEqual(afterCleanup.cloudInitState, beforeCleanup.cloudInitState)
        assert.equal(afterCleanup.image, beforeCleanup.image); assert.equal(afterCleanup.rootPassword, beforeCleanup.rootPassword)
        await prisma.instanceTask.delete({ where: { id: running.id } })
      }
      snapshotFailure = 'success'; snapshotDeleted = false; configWrites = 0
      const cleanupAdmission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
        taskType, imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
          actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
          expectedHostIdentity: transferHostIdentity(remoteHost)
        } })
      const cleanupTask = await prisma.instanceTask.update({ where: { id: cleanupAdmission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
      await executeTask(cleanupTask.id, { startedAt: cleanupTask.startedAt, retryCount: cleanupTask.retryCount })
      assert.equal(snapshotDeleted, true); assert.equal(configWrites, 1)
      assert.equal(await prisma.snapshot.count({ where: { id: resourceSnapshot.id } }), 0)
      await prisma.instanceTask.delete({ where: { id: cleanupTask.id } })
      await prisma.snapshot.create({ data: resourceSnapshot })
      console.log('PASS rebuild snapshots reject six read/shape/delete/confirmation faults while retaining platform records; actual nonempty deletion requires the confirmed empty list before configuration')
      snapshotFailure = 'none'
      imageMetadataUnavailable = true
      const workerAdmission = await createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id,
        taskType, imageAlias: fixtureImage.remoteAlias, sshKeyId: ownerKey.id, customInitCommandIds: [ownerCommand.id], sensitiveAuthorization: {
          actor: currentActor(), entry: 'user', expectedOwnerId: users[0].id, expectedIncusId: resourceInstances[0].incusId,
          expectedHostIdentity: transferHostIdentity(remoteHost)
        } })
      const workerTask = await prisma.instanceTask.update({ where: { id: workerAdmission.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
      await executeTask(workerTask.id, { startedAt: workerTask.startedAt, retryCount: workerTask.retryCount })
      assert.equal(changedAfterValidation, true)
      assert.ok(dispatchedConfig?.['user.user-data'].includes(ownerKey.publicKey))
      assert.ok(dispatchedConfig?.['user.user-data'].includes(ownerCommand.command))
      assert.ok(!dispatchedConfig?.['user.user-data'].includes('fixture-changed-after-validation'))
      for (const key of Object.keys(legacyImageConfig)) {
        assert.equal(dispatchedConfig?.[key], '', `unavailable image metadata must still clear ${key} before cross-OS rebuild`)
      }
      const dispatchFailure = await prisma.instanceTask.findUniqueOrThrow({ where: { id: workerTask.id } })
      assert.equal((dispatchFailure.replacementState as any).targetPhase, 'rebuild_uncertain')
      assert.match(dispatchFailure.error!, /重装结果未确认/)
      await prisma.instanceTask.delete({ where: { id: workerTask.id } })
      await prisma.snapshot.create({ data: resourceSnapshot })
      await prisma.sshKey.update({ where: { id: ownerKey.id }, data: { publicKey: ownerKey.publicKey } })
      await prisma.customInitCommand.update({ where: { id: ownerCommand.id }, data: { command: ownerCommand.command } })
      await closeAllClients()
      await new Promise<void>(resolve => materialRemote!.close(() => resolve())); materialRemote = undefined
      await prisma.host.update({ where: { id: resourceHost.id }, data: { url: resourceHost.url, certPath: null, keyPath: null, serverCertificate: null, serverFingerprint: null } })
      console.log('PASS actual worker mTLS connection rechecks key/command/status/session changes before any remote or instance writes; post-check snapshot reads changing contents cannot replace validated configuration')
    }
    actor = users[1]
    await prisma.user.update({ where: { id: actor.id }, data: { role: 'admin' } })
    const maintenance = await createMaterialsTask(ownerKey.id, [ownerCommand.id], 'host')
    const maintenanceTask = await prisma.instanceTask.update({ where: { id: maintenance.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
    assert.equal((await validateDestructiveTaskExecution(maintenanceTask))?.sshKey, ownerKey.publicKey,
      'administrator maintenance uses the instance owner key, rather than the administrator key')
    await prisma.instanceTask.delete({ where: { id: maintenanceTask.id } })
    await prisma.user.update({ where: { id: actor.id }, data: { role: 'user' } })
    actor = users[0]
  }
  console.log('PASS destructive SSH/init inputs: twelve content/owner/enabled/distro transaction races, missing/foreign/duplicate selections, optional key semantics, fallback changes and administrator owner materials')
  await prisma.systemImage.update({ where: { id: fixtureImage.id }, data: { hidden: true } })
  await assert.rejects(createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id, taskType: 'rebuild',
    imageAlias: fixtureImage.remoteAlias, sensitiveAuthorization: { actor: currentActor(), entry: 'user', expectedOwnerId: actor.id,
      expectedIncusId: resourceInstances[0].incusId, expectedHostIdentity: transferHostIdentity(resourceHost) } }),
  'a hidden image must be rejected by locked task admission, after any earlier route check')
  await prisma.systemImage.update({ where: { id: fixtureImage.id }, data: { hidden: false } })
  for (const taskType of ['rebuild', 'recreate'] as const) {
    const imageTask = () => createInstanceTask({ instanceId: firstResourceId, hostId: resourceHost.id, userId: actor.id, taskType,
      imageAlias: fixtureImage.remoteAlias, sensitiveAuthorization: { actor: currentActor(), entry: 'user', expectedOwnerId: actor.id,
        expectedIncusId: resourceInstances[0].incusId, expectedHostIdentity: transferHostIdentity(resourceHost) } })
    const admitted = await imageTask()
    const task = await prisma.instanceTask.update({ where: { id: admitted.id }, data: { status: 'PROCESSING', startedAt: new Date() } })
    for (const mode of ['hidden', 'architecture', 'type', 'memory', 'alias', 'deleted', 'host-architecture', 'host-type', 'whitelist'] as const) {
      const queued = await queuedRequest(async tx => {
        if (mode === 'hidden') await tx.systemImage.update({ where: { id: fixtureImage.id }, data: { hidden: true } })
        else if (mode === 'architecture') await tx.systemImage.update({ where: { id: fixtureImage.id }, data: { architecture: 'aarch64' } })
        else if (mode === 'type') await tx.systemImage.update({ where: { id: fixtureImage.id }, data: { instanceType: 'vm' } })
        else if (mode === 'memory') await tx.systemImage.update({ where: { id: fixtureImage.id }, data: { icon: 'ubuntu' } })
        else if (mode === 'alias') await tx.systemImage.update({ where: { id: fixtureImage.id }, data: { remoteAlias: fixtureImage.remoteAlias + '-changed' } })
        else if (mode === 'deleted') await tx.systemImage.delete({ where: { id: fixtureImage.id } })
        else if (mode === 'host-architecture') await tx.host.update({ where: { id: resourceHost.id }, data: { architecture: 'aarch64' } })
        else if (mode === 'host-type') await tx.host.update({ where: { id: resourceHost.id }, data: { instanceType: 'vm' } })
        else {
          const otherImage = await tx.systemImage.create({ data: { name: tag + '-other', remoteAlias: tag + '-other', icon: 'debian' } })
          await tx.hostAllowedImage.create({ data: { hostId: resourceHost.id, imageId: otherImage.id } })
        }
      }, () => app.inject({ method: 'POST', url: '/fixture/execution', payload: { id: task.id } }),
      mode.startsWith('host-') || mode === 'whitelist' ? { hostId: resourceHost.id } : { imageId: fixtureImage.id })
      if (mode !== 'alias') assert.equal(queued.blocked, true, `${taskType}/${mode}: must wait for the image/host mutation`)
      assert.equal(queued.response.statusCode, 409, `${taskType}/${mode}: original image authorization must be rechecked`)
      if (mode === 'deleted') await prisma.systemImage.create({ data: fixtureImage })
      else await prisma.systemImage.update({ where: { id: fixtureImage.id }, data: {
        hidden: false, architecture: fixtureImage.architecture, instanceType: fixtureImage.instanceType, icon: fixtureImage.icon, remoteAlias: fixtureImage.remoteAlias
      } })
      await prisma.host.update({ where: { id: resourceHost.id }, data: { architecture: resourceHost.architecture, instanceType: resourceHost.instanceType } })
      await prisma.hostAllowedImage.deleteMany({ where: { hostId: resourceHost.id } })
      await prisma.systemImage.deleteMany({ where: { remoteAlias: tag + '-other' } })
      await validateDestructiveTaskExecution(task)
    }
    await prisma.instanceTask.delete({ where: { id: task.id } })
    const queuedAdmission = await queuedRequest(tx => tx.systemImage.update({ where: { id: fixtureImage.id }, data: { hidden: true } }),
      () => app.inject({ method: 'POST', url: '/fixture/admission', payload: { taskType } }), { imageId: fixtureImage.id })
    assert.equal(queuedAdmission.blocked, true)
    assert.equal(queuedAdmission.response.statusCode, 400)
    assert.equal(await prisma.instanceTask.count({ where: { instanceId: firstResourceId } }), 0)
    await prisma.systemImage.update({ where: { id: fixtureImage.id }, data: { hidden: false } })
  }
  console.log('PASS destructive image admission/execution: hidden admission and eighteen real image/host mutation races reject original tasks; visibility, deletion, alias, architecture, type, memory and allowlist recover after restoration')
  const permissionOperations = [
    ['reinstall_instance', firstResourceId], ['recreate_instance', firstResourceId],
    ['transfer_instance', firstResourceId], ['delete_instance', firstResourceId],
    ['delete_snapshot', resourceSnapshot.id], ['delete_backup', resourceBackup.id]
  ] as const
  const beforePermissions = messages.length
  const permissionResponse = (operationType: typeof permissionOperations[number][0], resourceId: number,
    phase: 'request' | 'check' | 'verify') => app.inject(phase === 'check' ? {
      method: 'GET', url: `/verification/check?operationType=${operationType}&resourceId=${resourceId}`
    } : { method: 'POST', url: `/verification/${phase}`, payload: {
      operationType, resourceId, ...(phase === 'verify' ? { code: '123456' } : {})
    } })
  for (const role of ['owner', 'stranger', 'host-owner', 'admin'] as const) {
    actor = role === 'owner' ? users[0] : users[1]
    await prisma.host.update({ where: { id: resourceHost.id }, data: { userId: role === 'host-owner' ? users[1].id : users[0].id } })
    await prisma.user.update({ where: { id: users[1].id }, data: { role: role === 'admin' ? 'admin' : 'user' } })
    for (const [operationType, resourceId] of permissionOperations) {
      const allowed = role === 'owner' || role === 'admin' && !['reinstall_instance', 'recreate_instance'].includes(operationType) ||
        role === 'host-owner' && ['delete_instance', 'delete_snapshot', 'delete_backup'].includes(operationType)
      for (const phase of ['request', 'check', 'verify'] as const) {
        const response = await permissionResponse(operationType, resourceId, phase)
        assert.equal(response.statusCode, allowed ? phase === 'verify' ? 400 : 200 : 403, `${role} ${operationType} ${phase}`)
        if (!allowed) assert.equal(response.json().code, 'FORBIDDEN')
        else if (phase !== 'verify') assert.equal(response.json().required, false)
      }
    }
  }
  actor = users[0]
  await prisma.host.update({ where: { id: resourceHost.id }, data: { userId: users[0].id } })
  await prisma.user.update({ where: { id: users[1].id }, data: { role: 'user' } })
  for (const resourceId of [2147483647, 2147483648, Number.MAX_SAFE_INTEGER]) {
    assert.equal((await permissionResponse('reinstall_instance', resourceId, 'request')).statusCode, 403)
    assert.equal((await permissionResponse('reinstall_instance', resourceId, 'check')).statusCode, 403)
  }
  assert.equal(messages.length, beforePermissions)
  assert.equal(await prisma.operationVerification.count({ where: { userId: { in: users.map(user => user.id) } } }), 0)
  console.log('PASS actual owner/stranger/host-owner/current-admin permissions across six resource operations and three routes; missing/oversized targets reject with zero mail/grants')
  const initial = await request(); assert.equal(initial.statusCode, 200, initial.body)
  assert.equal(messages.length, 1)
  const original = await record(), oldCode = codeFor(actor.email!)
  await prisma.operationVerification.update({ where: { id: original.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  const resent = await request(); assert.equal(resent.statusCode, 200, resent.body)
  assert.equal(messages.length, 2, 'a real second SMTP message must be sent after the UI sixty-second interval')
  assert.equal(resent.json().alreadySent, false)
  assert.equal(resent.json().resendAfter, 60)
  const current = await record(); assert.notEqual(current.id, original.id)
  assert.ok(!resent.body.includes(oldCode) && !resent.body.includes(current.code) && !resent.body.includes(actor.email!))
  console.log('PASS after 61 seconds real SMTP receives a new message and response carries no code/hash/full email')
  await prisma.operationVerification.update({ where: { id: current.id }, data: { createdAt: new Date(Date.now() - 30_000) } })
  const duplicate = await request(); assert.equal(duplicate.statusCode, 200)
  assert.equal(messages.length, 2)
  assert.equal(duplicate.json().alreadySent, true)
  assert.ok(duplicate.json().resendAfter >= 28 && duplicate.json().resendAfter <= 30)
  assert.ok(duplicate.json().expiresIn > 500)
  await prisma.operationVerification.update({ where: { id: current.id }, data: { createdAt: new Date(Date.now() - 60_000) } })
  const concurrent = await Promise.all(Array.from({ length: 8 }, () => request()))
  assert.ok(concurrent.every(response => response.statusCode === 200 ||
    (response.statusCode === 400 && response.json().code === 'VERIFICATION_PENDING')),
  'concurrent requests report accepted delivery or explicitly pending delivery')
  assert.equal(messages.length, 3, 'eight concurrent requests at the resend boundary produce one SMTP delivery')
  assert.equal(concurrent.filter(response => response.json().alreadySent === false).length, 1)
  assert.equal(await prisma.operationVerification.count({ where: { userId: actor.id, operationType: 'disable_2fa', verified: false } }), 1)
  console.log('PASS cooldown reports remaining seconds and exact 60-second concurrent boundary sends once')
  actor = users[1]
  const other = await request(); assert.equal(other.statusCode, 200); assert.equal(messages.length, 4)
  assert.equal(other.json().alreadySent, false)
  const bCode = codeFor(actor.email!)
  actor = users[0]
  const wrong = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: bCode } })
  assert.equal(wrong.statusCode, 400, 'another account code cannot verify this account')
  const aCode = codeFor(actor.email!)
  const right = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: aCode } })
  assert.equal(right.statusCode, 200); assert.equal(right.json().verified, true)
  const destroy = await prisma.operationVerification.create({ data: { userId: actor.id, operationType: 'delete_instance', resourceType: 'destroy-email:v1:isolated',
    channel: 'email', code: 'fixture-destroy-hash', expiresAt: new Date(Date.now() + 600_000) } })
  await request()
  assert.deepEqual(await prisma.operationVerification.findUniqueOrThrow({ where: { id: destroy.id } }), destroy)
  console.log('PASS account-isolated delivery/verification and generic request preserves destroy-email records')

  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, operationType: 'disable_2fa' } })
  const beforeHeld = messages.length
  delivery = 'held'
  const sending = request()
  for (let attempt = 0; !held.length; attempt++) {
    assert.ok(attempt < 200, 'SMTP must reach held final acknowledgement')
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  try {
    const duplicatePending = await request()
    assert.equal(duplicatePending.statusCode, 400, 'a pending SMTP delivery must not report an already-sent success')
    assert.equal(duplicatePending.json().code, 'VERIFICATION_PENDING')
    assert.equal(messages.length, beforeHeld)
    const raw = held[0].message.replace(/=\r\n/g, '').replace(/=([0-9A-F]{2})/g, (_, value: string) => String.fromCharCode(parseInt(value, 16)))
    const pendingCode = raw.match(/>\s*(\d{6})\s*</)?.[1]; assert.ok(pendingCode)
    const premature = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: pendingCode } })
    assert.equal(premature.statusCode, 400, 'a not-yet-accepted delivery cannot grant verification')
    const pendingRecord = await record()
    await prisma.operationVerification.update({ where: { id: pendingRecord.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
    const stillSending = await request()
    assert.equal(stillSending.statusCode, 400, 'crossing resend interval must not overlap an in-flight delivery')
    assert.equal(stillSending.json().code, 'VERIFICATION_PENDING')
    await prisma.operationVerification.delete({ where: { id: pendingRecord.id } })
    const removedSending = await request()
    assert.equal(removedSending.statusCode, 400, 'in-flight gate survives removal of its database marker')
    assert.equal(removedSending.json().code, 'VERIFICATION_PENDING')
    const crossOperationSending = await app.inject({ method: 'POST', url: '/verification/request', payload: { operationType: 'change_password' } })
    assert.equal(crossOperationSending.statusCode, 400); assert.equal(crossOperationSending.json().code, 'VERIFICATION_PENDING')
    assert.equal(held.length, 1, 'a removed pending row and elapsed cooldown cannot allow another operation to send in parallel')
    await prisma.operationVerification.create({ data: pendingRecord })
  } finally { held.splice(0).forEach(item => item.finish()) }
  const sent = await sending
  assert.equal(sent.statusCode, 200); assert.equal(messages.length, beforeHeld + 1)
  const deliveredCode = codeFor(actor.email!)
  const verifiedDelivery = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: deliveredCode } })
  assert.equal(verifiedDelivery.statusCode, 200)
  console.log('PASS SMTP pending receipts cannot report success, verify early, or overlap after sixty seconds; acknowledgement enables verification')

  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, operationType: 'disable_2fa' } })
  delivery = 'rejected'
  const rejected = await request(); assert.equal(rejected.statusCode, 400)
  assert.equal(rejected.json().code, 'SEND_FAILED')
  const failedRecord = await record()
  delivery = 'accepted'
  const failedCooldown = await request(); assert.equal(failedCooldown.statusCode, 400)
  assert.equal(failedCooldown.json().code, 'VERIFICATION_RATE_LIMITED', 'failed delivery preserves its resend budget')
  assert.equal((await app.inject({ method: 'POST', url: '/verification/request', payload: { operationType: 'change_password' } })).json().code, 'VERIFICATION_RATE_LIMITED',
    'delivery failure cannot be bypassed by switching sensitive operations')
  assert.equal(messages.length, beforeHeld + 1)
  await prisma.operationVerification.update({ where: { id: failedRecord.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  const retryDelivery = await request(); assert.equal(retryDelivery.statusCode, 200)
  assert.equal(messages.length, beforeHeld + 2)
  assert.deepEqual(await prisma.operationVerification.findUniqueOrThrow({ where: { id: destroy.id } }), destroy)
  console.log('PASS rejected SMTP keeps sixty-second cooldown and retry succeeds afterwards without changing destroy-email records')

  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, operationType: 'disable_2fa' } })
  const interrupted = await prisma.operationVerification.create({ data: { userId: actor.id, operationType: 'disable_2fa',
    resourceType: accountOperationVerificationBinding(currentActor(), actor.email),
    channel: 'email', code: 'sha256:interrupted-fixture', attempts: 6, expiresAt: new Date(Date.now() + 600_000),
    createdAt: new Date(Date.now() - 30_000) } })
  const interruptedCooldown = await request()
  assert.equal(interruptedCooldown.statusCode, 400); assert.equal(interruptedCooldown.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: interrupted.id } })).attempts, 7)
  assert.equal(messages.length, beforeHeld + 2)
  await prisma.operationVerification.update({ where: { id: interrupted.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  assert.equal((await request()).statusCode, 200)
  assert.equal(messages.length, beforeHeld + 3)
  console.log('PASS interrupted-process pending marker cannot prove delivery and recovers after the resend cooldown')

  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, operationType: 'disable_2fa' } })
  await request()
  const beforeExhausted = messages.length
  for (let attempt = 0; attempt < 5; attempt++) {
    const wrongAttempt = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: '000000' } })
    assert.equal(wrongAttempt.statusCode, 400)
  }
  const exhaustedCooldown = await request()
  assert.equal(exhaustedCooldown.statusCode, 400, 'exhausting verification attempts must not reset the resend budget')
  assert.equal(exhaustedCooldown.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal((await app.inject({ method: 'POST', url: '/verification/request', payload: { operationType: 'change_password' } })).json().code, 'VERIFICATION_RATE_LIMITED',
    'exhausted attempts cannot be bypassed by switching sensitive operations')
  assert.equal(messages.length, beforeExhausted)
  const exhausted = await record(); assert.equal(exhausted.attempts, 5)
  const exhaustedCode = codeFor(actor.email!)
  const exhaustedVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: exhaustedCode } })
  assert.equal(exhaustedVerify.statusCode, 400)
  await prisma.operationVerification.update({ where: { id: exhausted.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  assert.equal((await request()).statusCode, 200)
  const concurrentAttemptRecord = await record()
  const concurrentWrong = await Promise.all(Array.from({ length: 8 }, () => app.inject({ method: 'POST', url: '/verification/verify',
    payload: { operationType: 'disable_2fa', code: '000000' } })))
  assert.ok(concurrentWrong.every(response => response.statusCode === 400))
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: concurrentAttemptRecord.id } })).attempts, 5)
  assert.equal((await request()).json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal(messages.length, beforeExhausted + 1)
  console.log('PASS exhausted and concurrent wrong attempts remain capped at five and retain sixty-second resend cooldown')

  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, operationType: 'disable_2fa' } })
  await request()
  const beforeConsume = messages.length, verificationCode = codeFor(actor.email!)
  assert.equal((await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: verificationCode } })).statusCode, 200)
  const afterVerification = await request()
  assert.equal(afterVerification.statusCode, 400, 'verification itself must not reset the sixty-second send budget')
  assert.equal(afterVerification.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal(messages.length, beforeConsume)
  const consumed = await Promise.all(Array.from({ length: 8 }, () => claimOperationVerificationRequirement(actor.id, 'disable_2fa', undefined, currentActor())))
  assert.equal(consumed.filter(result => result.verified).length, 1)
  assert.equal(await isOperationVerified(actor.id, 'disable_2fa', undefined, currentActor()), false)
  const consumedRecord = await record()
  assert.equal(consumedRecord.verifiedAt, null)
  const afterConsumption = await request()
  assert.equal(afterConsumption.statusCode, 400, 'atomic consumption must preserve the resend timestamp')
  assert.equal(afterConsumption.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal((await app.inject({ method: 'POST', url: '/verification/request', payload: { operationType: 'change_password' } })).json().code, 'VERIFICATION_RATE_LIMITED',
    'grant consumption cannot be bypassed by switching sensitive operations')
  assert.equal(messages.length, beforeConsume)
  await prisma.operationVerification.update({ where: { id: consumedRecord.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  assert.equal((await request()).statusCode, 200)
  assert.equal(messages.length, beforeConsume + 1)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'disable_2fa', undefined, currentActor())).verified, false)
  console.log('PASS verified and single-use consumed grants retain sixty-second send history; new delivery cannot revive the consumed grant')

  const deliveries: Array<{ chat: string; text: string }> = []
  globalThis.fetch = async (input, init) => {
    assert.equal(String(input), 'https://api.telegram.org/botfixture-token/sendMessage', 'verification stays on its captured transport')
    const body = JSON.parse(String(init?.body)) as { chat_id: string; text: string }
    deliveries.push({ chat: body.chat_id, text: body.text })
    return new Response(JSON.stringify({ ok: true }), { status: 200 })
  }
  const createChannel = (name: string, chatId: string, createdAt: number, extras: { isGlobal?: boolean; alertCategory?: string; enabled?: boolean } = {}) =>
    prisma.notificationChannel.create({ data: { userId: actor.id, name, type: 'telegram', config: sealNotificationConfig({ botToken: 'fixture-token', chatId }),
      createdAt: new Date(createdAt), ...extras } })
  const now = Date.now()
  await createChannel('newer inserted first', '222222222', now - 10_000)
  const selected = await createChannel('oldest personal', '111111111', now - 20_000)
  await createChannel('same timestamp larger ID', '777777777', now - 20_000)
  await createChannel('global', '333333333', now - 40_000, { isGlobal: true })
  await createChannel('administrator alert', '444444444', now - 50_000, { alertCategory: 'host' })
  await createChannel('disabled', '555555555', now - 60_000, { enabled: false })
  actor = users[1]
  for (const phase of ['request', 'check'] as const) {
    const foreign = await app.inject(phase === 'request' ? {
      method: 'POST', url: '/verification/request', payload: { operationType: 'reinstall_instance', resourceId: firstResourceId }
    } : { method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${firstResourceId}` })
    assert.equal(foreign.statusCode, 403, `${phase} must refuse another user's instance before granting a no-channel exemption`)
    assert.equal(foreign.json().code, 'FORBIDDEN')
  }
  actor = users[0]
  await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
  const notifyRequest = (fixtureId: number) => app.inject({ method: 'POST', url: '/verification/request',
    payload: { operationType: 'reinstall_instance', resourceId: resourceInstances[fixtureId - 910001].id } })
  const notified = await notifyRequest(910001)
  assert.equal(notified.statusCode, 200, notified.body)
  assert.equal(notified.json().maskedTarget, 'Telegram (111111***)', 'only the selected personal target is described')
  assert.deepEqual(deliveries.map(value => value.chat), ['111111111'], 'actual transport receives the same oldest personal target shown by the route')
  const notifiedRecord = await prisma.operationVerification.findFirstOrThrow({ where: { userId: actor.id, operationType: 'reinstall_instance', resourceId: firstResourceId } })
  assert.equal(notifiedRecord.channel, 'telegram'); assert.equal(notifiedRecord.attempts, 0)
  assert.ok(notifiedRecord.resourceType?.startsWith('notification-resource:v1:') && !notifiedRecord.resourceType.includes('fixture-token') && !notifiedRecord.resourceType.includes('111111111') && !notifiedRecord.resourceType.includes(sessionId))
  const notificationCode = deliveries[0].text.match(/\d{6}/)?.[0]; assert.ok(notificationCode)
  assert.ok(!notified.body.includes(notificationCode) && !notified.body.includes('fixture-token') && !notified.body.includes('111111111'))
  console.log('PASS deterministic personal channel selection excludes global/administrator/disabled channels and matches the actual transport')
  for (const phase of ['request', 'verify', 'check'] as const) {
    const before = await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })
    const queued = await queuedRequest(tx => tx.instance.update({ where: { id: firstResourceId }, data: { userId: users[1].id } }),
      () => phase === 'request' ? notifyRequest(910001) : phase === 'verify' ? app.inject({ method: 'POST', url: '/verification/verify', payload: {
        operationType: 'reinstall_instance', resourceId: firstResourceId, code: notificationCode
      } }) : permissionResponse('reinstall_instance', firstResourceId, 'check'))
    assert.equal(queued.blocked, true)
    assert.equal(queued.response.statusCode, 403)
    assert.equal(queued.response.json().code, 'FORBIDDEN')
    assert.deepEqual(await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } }), before)
    await prisma.instance.update({ where: { id: firstResourceId }, data: { userId: users[0].id } })
  }
  console.log('PASS request/verify/check wait for actual instance ownership mutations and reject without changing issued codes or attempts')
  for (const identity of ['incus', 'host-transport', 'host-owner'] as const) {
    await (identity === 'incus' ? prisma.instance.update({ where: { id: firstResourceId }, data: { incusId: resourceInstances[0].incusId + '-replaced' } })
      : prisma.host.update({ where: { id: resourceHost.id }, data: identity === 'host-transport' ? { url: 'https://127.0.0.1:2' } : { userId: users[1].id } }))
    const changedIdentityStatus: number = (await app.inject({ method: 'POST', url: '/verification/verify', payload: {
      operationType: 'reinstall_instance', resourceId: firstResourceId, code: notificationCode
    } })).statusCode
    assert.equal(changedIdentityStatus, 400, `${identity} changes must reject the prior code even while the user still owns the instance`)
    assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).attempts, 0)
    await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { verified: true, verifiedAt: new Date() } })
    assert.equal((await permissionResponse('reinstall_instance', firstResourceId, 'check')).json().verified, false)
    assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', firstResourceId, currentActor())).verified, false)
    assert.ok((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).verifiedAt)
    await prisma.instance.update({ where: { id: firstResourceId }, data: { incusId: resourceInstances[0].incusId } })
    await prisma.host.update({ where: { id: resourceHost.id }, data: { userId: users[0].id, url: resourceHost.url } })
    await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { verified: false, verifiedAt: null } })
  }
  console.log('PASS original Incus/host transport/host ownership bindings reject prior verify/check/claim while instance ownership remains authorized')
  for (const [operationType, child] of [['delete_snapshot', resourceSnapshot], ['delete_backup', resourceBackup]] as const) {
    const originalResource = await prisma.$transaction(tx => loadAuthorizedOperationVerificationResource(tx, currentActor(), operationType, child.id))
    assert.equal(originalResource.kind, 'allowed')
    if (originalResource.kind !== 'allowed') throw new Error('fixture child resource unavailable')
    const childCode = await prisma.operationVerification.create({ data: {
      userId: actor.id, operationType, resourceId: child.id,
      resourceType: notificationOperationVerificationBinding(currentActor(), selected, originalResource.binding),
      code: '654321', channel: 'telegram', createdAt: new Date(Date.now() - 61_000), expiresAt: new Date(Date.now() + 600_000)
    } })
    if (operationType === 'delete_snapshot') await prisma.snapshot.update({ where: { id: child.id }, data: { incusName: tag + '-replacement' } })
    else await prisma.backup.update({ where: { id: child.id }, data: { incusName: tag + '-replacement' } })
    assert.equal((await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType, resourceId: child.id, code: '654321' } })).statusCode, 400)
    assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: childCode.id } })).attempts, 0)
    await prisma.operationVerification.update({ where: { id: childCode.id }, data: { verified: true, verifiedAt: new Date() } })
    assert.equal((await permissionResponse(operationType, child.id, 'check')).json().verified, false)
    assert.equal((await claimOperationVerificationRequirement(actor.id, operationType, child.id, currentActor())).verified, false)
    assert.ok((await prisma.operationVerification.findUniqueOrThrow({ where: { id: childCode.id } })).verifiedAt)
    if (operationType === 'delete_snapshot') await prisma.snapshot.update({ where: { id: child.id }, data: { incusName: child.incusName } })
    else await prisma.backup.update({ where: { id: child.id }, data: { incusName: child.incusName } })
    assert.equal((await claimOperationVerificationRequirement(actor.id, operationType, child.id, currentActor())).verified, true)
  }
  console.log('PASS snapshot and backup original identities bind code/check/claim, reject replacement remote names without consuming attempts/grants, and preserve normal original claims')

  const notificationSession = sessionId
  sessionId += '-other-resource-login'
  const otherSessionResourceVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: {
    operationType: 'reinstall_instance', resourceId: firstResourceId, code: notificationCode
  } })
  assert.equal(otherSessionResourceVerify.statusCode, 400, 'another legitimate session cannot verify the original resource code')
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).attempts, 0)
  const beforeOtherSessionRequest = deliveries.length
  const otherSessionResourceRequest = await notifyRequest(910001)
  assert.equal(otherSessionResourceRequest.statusCode, 400)
  assert.equal(otherSessionResourceRequest.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal(deliveries.length, beforeOtherSessionRequest)
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).verified, false)
  await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { verified: true, verifiedAt: new Date() } })
  assert.equal((await app.inject({ method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${firstResourceId}` })).json().verified, false)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', firstResourceId, currentActor())).verified, false)
  assert.ok((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).verifiedAt)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', firstResourceId)).verified, false)
  sessionId = notificationSession
  assert.equal(await isOperationVerified(actor.id, 'reinstall_instance', firstResourceId, currentActor()), true)
  await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { verified: false, verifiedAt: null } })
  sessionId = notificationSession
  console.log('PASS resource codes/grants bind the original session; other login request/verify/check/claim neither sends nor consumes original state')

  const notifyDuplicate = await notifyRequest(910001)
  assert.equal(notifyDuplicate.statusCode, 200); assert.equal(notifyDuplicate.json().alreadySent, true)
  assert.equal(notifyDuplicate.json().maskedTarget, notified.json().maskedTarget); assert.equal(deliveries.length, 1)

  await prisma.notificationChannel.update({ where: { id: selected.id }, data: { enabled: false, config: sealNotificationConfig({ botToken: 'fixture-token', chatId: '999999999' }) } })
  const changedTargetVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: {
    operationType: 'reinstall_instance', resourceId: firstResourceId, code: notificationCode
  } })
  assert.equal(changedTargetVerify.statusCode, 400, 'a changed personal notification target must reject the old code without another request')
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).attempts, 0)
  await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { verified: true, verifiedAt: new Date() } })
  const changedTargetCheck = await app.inject({ method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${firstResourceId}` })
  assert.equal(changedTargetCheck.json().verified, false)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', firstResourceId, currentActor())).verified, false,
    'a changed notification target cannot consume a previous-target grant')
  assert.ok((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).verifiedAt)
  for (const phase of ['verify', 'check', 'claim'] as const) {
    await prisma.notificationChannel.update({ where: { id: selected.id }, data: {
      enabled: true, config: selected.config
    } })
    await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: {
      verified: phase !== 'verify', verifiedAt: phase === 'verify' ? null : new Date()
    } })
    const queued = await queuedRequest(tx => tx.notificationChannel.update({ where: { id: selected.id }, data: {
      config: sealNotificationConfig({ botToken: 'fixture-token', chatId: '999999999' })
    } }), () => phase === 'verify' ? app.inject({ method: 'POST', url: '/verification/verify', payload: {
      operationType: 'reinstall_instance', resourceId: firstResourceId, code: notificationCode
    } }) : phase === 'check' ? app.inject({ method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${firstResourceId}` })
      : app.inject({ method: 'POST', url: '/fixture/claim-resource' }))
    assert.equal(queued.blocked, true, `${phase} must wait for the actual current notification row mutation`)
    if (phase === 'verify') assert.equal(queued.response.statusCode, 400)
    else assert.equal(queued.response.json().verified, false)
    const unchanged = await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })
    assert.equal(unchanged.attempts, 0)
    assert.equal(unchanged.verified, phase !== 'verify')
    assert.equal(Boolean(unchanged.verifiedAt), phase !== 'verify')
  }
  await prisma.notificationChannel.update({ where: { id: selected.id }, data: {
    enabled: true, config: selected.config
  } })
  const resourceClaims = await Promise.all(Array.from({ length: 8 }, () => claimOperationVerificationRequirement(actor.id, 'reinstall_instance', firstResourceId, currentActor())))
  assert.equal(resourceClaims.filter(result => result.verified).length, 1)
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).verifiedAt, null)
  await prisma.notificationChannel.update({ where: { id: selected.id }, data: { enabled: false, config: sealNotificationConfig({ botToken: 'fixture-token', chatId: '999999999' }) } })
  await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { verified: false, verifiedAt: null } })
  console.log('PASS changed personal targets reject old codes/checks/claims before resend, actual row-lock mutations recheck each phase, and eight current-target claims consume once')
  const changedDuplicate = await notifyRequest(910001)
  assert.equal(changedDuplicate.statusCode, 400); assert.equal(changedDuplicate.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.ok(!changedDuplicate.body.includes('777777') && !changedDuplicate.body.includes('999999') && !changedDuplicate.body.includes('maskedTarget'))
  assert.equal(deliveries.length, 1)
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: notifiedRecord.id } })).verifiedAt, null)
  assert.equal((await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'reinstall_instance', resourceId: firstResourceId, code: notificationCode } })).statusCode, 400)
  console.log('PASS changed targets cannot mislabel a prior delivery, revive its code or bypass the resend budget')
  const fixed = await sendVerificationNotification(selected, { operationName: 'Snapshot fixture', code: '123456', expiresInMinutes: 10, username: actor.username })
  assert.equal(fixed.success, true)
  assert.equal(deliveries.at(-1)?.chat, '111111111', 'a captured delivery must not reselect or reread a changed notification target')
  console.log('PASS a prepared notification snapshot retains its original transport/config throughout delivery')

  await prisma.notificationChannel.deleteMany({ where: { userId: actor.id, isGlobal: false, alertCategory: null } })
  const noPersonal = await notifyRequest(910002)
  assert.equal(noPersonal.statusCode, 200); assert.equal(noPersonal.json().required, false)
  assert.equal(deliveries.length, 2)
  assert.equal(await prisma.operationVerification.count({ where: { userId: actor.id, resourceId: resourceInstances[1].id } }), 0)
  console.log('PASS administrator-only channels cannot impose or receive personal resource verification')
  assert.deepEqual(await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', resourceInstances[1].id, currentActor()), { required: false, verified: true })
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', resourceInstances[1].id)).verified, false)
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', resourceInstances[1].id, currentActor())).verified, false)
  const bannedNoChannelRequest = await notifyRequest(910002)
  assert.equal(bannedNoChannelRequest.statusCode, 400, 'a stale authenticated banned actor cannot receive a no-channel verification exemption')
  assert.equal(bannedNoChannelRequest.json().code, 'AUTHENTICATION_STATE_CHANGED')
  const bannedNoChannelCheck = await app.inject({ method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${resourceInstances[1].id}` })
  assert.equal(bannedNoChannelCheck.statusCode, 400)
  assert.equal(bannedNoChannelCheck.json().code, 'AUTHENTICATION_STATE_CHANGED')
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
  await prisma.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'reinstall_instance', resourceInstances[1].id, currentActor())).verified, false)
  const revokedNoChannelRequest = await notifyRequest(910002)
  assert.equal(revokedNoChannelRequest.statusCode, 400)
  assert.equal(revokedNoChannelRequest.json().code, 'AUTHENTICATION_STATE_CHANGED')
  const revokedNoChannelCheck = await app.inject({ method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${resourceInstances[1].id}` })
  assert.equal(revokedNoChannelCheck.statusCode, 400)
  assert.equal(revokedNoChannelCheck.json().code, 'AUTHENTICATION_STATE_CHANGED')
  await prisma.tokenInvalidation.deleteMany({ where: { userId: actor.id } })
  for (const phase of ['request', 'check'] as const) {
    const queued = await queuedRequest(tx => tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } }),
      () => phase === 'request' ? notifyRequest(910002) : app.inject({ method: 'GET', url: `/verification/check?operationType=reinstall_instance&resourceId=${resourceInstances[1].id}` }))
    assert.equal(queued.blocked, true)
    assert.equal(queued.response.statusCode, 400)
    assert.equal(queued.response.json().code, 'AUTHENTICATION_STATE_CHANGED')
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
  }
  console.log('PASS no-channel request/check/claim reject missing, banned and revoked actors and recheck actual account-lock mutations')

  const emailTarget = `${tag}-channel@example.test`
  await prisma.operationVerification.update({ where: { id: notifiedRecord.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  await prisma.notificationChannel.create({ data: { userId: actor.id, name: 'personal email', type: 'email', config: sealNotificationConfig({ email: emailTarget }) } })
  const beforeChannelMail = messages.length
  const mailed = await notifyRequest(910003)
  assert.equal(mailed.statusCode, 200, mailed.body)
  assert.equal(mailed.json().channel, 'email'); assert.equal(mailed.json().maskedTarget, `${emailTarget.slice(0, 2)}***@example.test`)
  assert.equal(messages.length, beforeChannelMail + 1)
  assert.ok(messages.at(-1)?.includes('To: ' + emailTarget), 'resource email delivery uses the configured channel address')
  assert.ok(!mailed.body.includes(emailTarget))
  console.log('PASS configured personal email receives real SMTP delivery and the response masks the actual recipient')

  await prisma.operationVerification.updateMany({ where: { userId: actor.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  for (const identity of ['owner', 'incus'] as const) {
    await prisma.operationVerification.updateMany({ where: { userId: actor.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
    delivery = 'held'
    const pendingResourceMail = notifyRequest(910003)
    for (let attempt = 0; !held.length; attempt++) { assert.ok(attempt < 200); await new Promise(resolve => setTimeout(resolve, 10)) }
    await prisma.instance.update({ where: { id: resourceInstances[2].id }, data: identity === 'owner'
      ? { userId: users[1].id } : { incusId: resourceInstances[2].incusId + '-replaced' } })
    held.shift()!.finish()
    const changedResourceAck = await pendingResourceMail
    assert.equal(changedResourceAck.statusCode, 400, `SMTP acknowledgement after ${identity} changes cannot activate the prepared resource code`)
    const changedResourceRecord = await prisma.operationVerification.findFirstOrThrow({ where: {
      userId: actor.id, operationType: 'reinstall_instance', resourceId: resourceInstances[2].id
    }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] })
    assert.equal(changedResourceRecord.attempts, 7)
    await prisma.instance.update({ where: { id: resourceInstances[2].id }, data: { userId: users[0].id, incusId: resourceInstances[2].incusId } })
  }
  delivery = 'accepted'
  console.log('PASS changed resource ownership during actual SMTP delivery leaves the prepared code ineligible')

  const personalEmail = await prisma.notificationChannel.findFirstOrThrow({ where: { userId: actor.id, name: 'personal email' } })
  await prisma.notificationChannel.update({ where: { id: personalEmail.id }, data: { config: 'invalid-json' } })
  const invalidConfig = await notifyRequest(910004)
  assert.equal(invalidConfig.statusCode, 400); assert.equal(invalidConfig.json().code, 'SEND_FAILED')
  assert.equal(messages.length, beforeChannelMail + 3)
  assert.equal(await prisma.operationVerification.count({ where: { userId: actor.id, resourceId: resourceInstances[3].id } }), 0)
  console.log('PASS malformed stored notification configuration fails without issuing an eligible code or sending')

  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, NOT: { resourceType: { startsWith: 'destroy-email:v1:' } } } })
  await prisma.operationVerification.deleteMany({ where: { userId: actor.id, resourceType: null } })
  const beforeAccountBudget = messages.length
  const accountFirst = await request(); assert.equal(accountFirst.statusCode, 200, accountFirst.body)
  const otherOperation = await app.inject({ method: 'POST', url: '/verification/request', payload: { operationType: 'change_password' } })
  assert.equal(otherOperation.statusCode, 400, 'switching sensitive operations cannot bypass the account send budget')
  assert.equal(otherOperation.json().code, 'VERIFICATION_RATE_LIMITED'); assert.ok(otherOperation.json().resendAfter > 0)
  assert.equal(messages.length, beforeAccountBudget + 1)
  console.log('PASS different sensitive operations share the same account sixty-second send budget')

  await prisma.notificationChannel.update({ where: { id: personalEmail.id }, data: { config: sealNotificationConfig({ email: emailTarget }) } })
  const crossResource = await notifyRequest(910005)
  assert.equal(crossResource.statusCode, 400); assert.equal(crossResource.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal(messages.length, beforeAccountBudget + 1)
  actor = users[1]
  await prisma.operationVerification.deleteMany({ where: { userId: actor.id } })
  const independentAccount = await request(); assert.equal(independentAccount.statusCode, 200)
  assert.equal(messages.length, beforeAccountBudget + 2)
  actor = users[0]
  await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
  const beforeMixed = messages.length
  const mixed = await Promise.all(Array.from({ length: 8 }, (_, i) => app.inject({ method: 'POST', url: '/verification/request',
    payload: i % 2 ? { operationType: 'change_password' } : { operationType: 'reinstall_instance', resourceId: resourceInstances[5 + Math.floor(i / 2)].id } })))
  assert.equal(mixed.filter(response => response.statusCode === 200).length, 1)
  assert.ok(mixed.every(response => response.statusCode === 200 || ['VERIFICATION_PENDING', 'VERIFICATION_RATE_LIMITED'].includes(response.json().code)))
  assert.equal(messages.length, beforeMixed + 1, 'mixed operation/resource requests deliver once under an account lock')
  const mixedRecord = await prisma.operationVerification.findFirstOrThrow({ where: { userId: actor.id }, orderBy: [{ createdAt: 'desc' }, { id: 'desc' }] })
  assert.equal(mixedRecord.attempts, 0)
  await prisma.operationVerification.update({ where: { id: mixedRecord.id }, data: { expiresAt: new Date(Date.now() - 1) } })
  await cleanupExpiredVerifications()
  assert.ok(await prisma.operationVerification.findUnique({ where: { id: mixedRecord.id } }), 'recent expired rows still retain the send budget')
  const expiredBudget = await request(); assert.equal(expiredBudget.statusCode, 400); assert.equal(expiredBudget.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal(messages.length, beforeMixed + 1)
  await prisma.operationVerification.update({ where: { id: mixedRecord.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  await cleanupExpiredVerifications()
  assert.equal(await prisma.operationVerification.findUnique({ where: { id: mixedRecord.id } }), null)
  const resumedAccount = await request(); assert.equal(resumedAccount.statusCode, 200)
  assert.equal(messages.length, beforeMixed + 2)
  console.log('PASS resource switching/mixed eight-way concurrency share one account budget, other accounts remain independent, and expiry cleanup retains recent send history')

  await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
  const beforeRevoked = messages.length
  const suspendedRequest = await request()
  assert.equal(suspendedRequest.statusCode, 400, 'an authenticated request must recheck current account status before preparing mail')
  assert.equal(suspendedRequest.json().code, 'AUTHENTICATION_STATE_CHANGED')
  assert.equal(messages.length, beforeRevoked)
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
  await prisma.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
  const revokedRequest = await request()
  assert.equal(revokedRequest.statusCode, 400); assert.equal(revokedRequest.json().code, 'AUTHENTICATION_STATE_CHANGED')
  assert.equal(messages.length, beforeRevoked)
  sessionId += '-fresh'; issuedAt += 1
  assert.equal((await request()).statusCode, 200)
  assert.equal(messages.length, beforeRevoked + 1)
  console.log('PASS current banned/revoked sessions cannot send, while a fresh current session can request normally')

  for (const mode of ['banned', 'email', 'session', 'account'] as const) {
    await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
    const beforeQueued: number = messages.length
    const result = await queuedRequest(tx => mode === 'banned'
      ? tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
      : mode === 'email' ? tx.user.update({ where: { id: actor.id }, data: { email: `${tag}-changed@example.test` } })
      : tx.tokenInvalidation.upsert({ where: { userId_sessionId: { userId: actor.id, sessionId: mode === 'session' ? sessionId : '__USER_LEVEL__' } },
        create: { userId: actor.id, sessionId: mode === 'session' ? sessionId : '__USER_LEVEL__', invalidatedAt: issuedAt }, update: { invalidatedAt: issuedAt } }))
    assert.equal(result.blocked, true, mode + ' must wait on the actual account row lock')
    assert.equal(result.response.statusCode, 400, result.response.body)
    assert.equal(result.response.json().code, 'AUTHENTICATION_STATE_CHANGED')
    assert.equal(messages.length, beforeQueued, 'queued ' + mode + ' change must send no mail')
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'active', email: actor.email } })
    sessionId += '-next'; issuedAt += 1
  }
  console.log('PASS actual account row-lock waits recheck banned status, email and session/account revocations before issuing or sending')

  for (const mode of ['banned', 'email', 'session'] as const) {
    await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
    delivery = 'held'
    const pending = request()
    for (let attempt = 0; !held.length; attempt++) { assert.ok(attempt < 200); await new Promise(resolve => setTimeout(resolve, 10)) }
    if (mode === 'banned') await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
    else if (mode === 'email') await prisma.user.update({ where: { id: actor.id }, data: { email: `${tag}-inflight@example.test` } })
    else await prisma.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
    held.splice(0).forEach(item => item.finish())
    const response = await pending
    assert.equal(response.statusCode, 400); assert.equal(response.json().code, 'AUTHENTICATION_STATE_CHANGED')
    const inactive = await record(); assert.equal(inactive.attempts, 7); assert.equal(inactive.verified, false)
    assert.equal((await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: codeFor(actor.email!) } })).statusCode, 400)
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'active', email: actor.email } })
    delivery = 'accepted'; sessionId += '-after'; issuedAt += 1
  }
  console.log('PASS SMTP acknowledgement after banned status/email/session changes cannot activate an eligible code')

  await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
  assert.equal((await request()).statusCode, 200)
  const issuedRecord = await record()
  let issuedCode = codeFor(actor.email!)
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
  const deniedVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: issuedCode } })
  assert.equal(deniedVerify.statusCode, 400, 'a banned actor cannot promote a delivered code to a verified grant')
  assert.equal(deniedVerify.json().code, 'AUTHENTICATION_STATE_CHANGED')
  const deniedWrong = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: '000000' } })
  assert.equal(deniedWrong.statusCode, 400); assert.equal(deniedWrong.json().code, 'AUTHENTICATION_STATE_CHANGED')
  assert.deepEqual(await prisma.operationVerification.findUniqueOrThrow({ where: { id: issuedRecord.id } }), issuedRecord,
    'rejected authentication cannot consume code attempts or verify the grant')
  await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
  await prisma.tokenInvalidation.create({ data: { userId: actor.id, sessionId, invalidatedAt: issuedAt } })
  const invalidatedVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: issuedCode } })
  assert.equal(invalidatedVerify.statusCode, 400); assert.equal(invalidatedVerify.json().code, 'AUTHENTICATION_STATE_CHANGED')
  console.log('PASS delivered verification checks reject banned or revoked actors without changing the pending record')

  sessionId += '-verify'; issuedAt += 1
  const submitCode = () => app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: issuedCode } })
  for (const mode of ['banned', 'session', 'account'] as const) {
    const result = await queuedRequest(tx => mode === 'banned' ? tx.user.update({ where: { id: actor.id }, data: { status: 'banned' } })
      : tx.tokenInvalidation.upsert({ where: { userId_sessionId: { userId: actor.id, sessionId: mode === 'session' ? sessionId : '__USER_LEVEL__' } },
        create: { userId: actor.id, sessionId: mode === 'session' ? sessionId : '__USER_LEVEL__', invalidatedAt: issuedAt }, update: { invalidatedAt: issuedAt } }), submitCode)
    assert.equal(result.blocked, true); assert.equal(result.response.statusCode, 400); assert.equal(result.response.json().code, 'AUTHENTICATION_STATE_CHANGED')
    assert.deepEqual(await prisma.operationVerification.findUniqueOrThrow({ where: { id: issuedRecord.id } }), issuedRecord)
    await prisma.user.update({ where: { id: actor.id }, data: { status: 'active' } })
    sessionId += '-current'; issuedAt += 1
  }
  await prisma.operationVerification.update({ where: { id: issuedRecord.id }, data: { createdAt: new Date(Date.now() - 61_000) } })
  assert.equal((await request()).statusCode, 200)
  issuedCode = codeFor(actor.email!)
  const concurrentVerified = await Promise.all(Array.from({ length: 8 }, () => submitCode()))
  assert.equal(concurrentVerified.filter(response => response.statusCode === 200).length, 1)
  assert.ok(concurrentVerified.every(response => response.statusCode === 200 || response.statusCode === 400))
  assert.equal((await record()).attempts, 0)
  console.log('PASS verification waits on current account changes and eight concurrent correct codes promote exactly one grant')

  await prisma.operationVerification.updateMany({ where: { userId: actor.id, operationType: 'disable_2fa' }, data: { createdAt: new Date(Date.now() - 61_000) } })
  assert.equal((await request()).statusCode, 200)
  const boundCode = codeFor(actor.email!), boundRecord = await record(), originalSession = sessionId
  assert.ok(boundRecord.resourceType?.startsWith('account-session:v1:') && !boundRecord.resourceType.includes(originalSession) && !boundRecord.resourceType.includes(actor.email!))
  sessionId += '-second-login'
  const secondSessionVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: boundCode } })
  assert.equal(secondSessionVerify.statusCode, 400, 'another legitimate login cannot verify this session code')
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: boundRecord.id } })).attempts, 0,
    'another session cannot consume this session attempt budget')
  const otherSessionRequest = await request()
  assert.equal(otherSessionRequest.statusCode, 400); assert.equal(otherSessionRequest.json().code, 'VERIFICATION_RATE_LIMITED')
  assert.equal((await prisma.operationVerification.findUniqueOrThrow({ where: { id: boundRecord.id } })).verified, false)
  sessionId = originalSession
  await prisma.user.update({ where: { id: actor.id }, data: { email: `${tag}-bound-changed@example.test` } })
  const changedEmailVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: boundCode } })
  assert.equal(changedEmailVerify.statusCode, 400, 'a previous recipient code cannot verify the current email')
  await prisma.user.update({ where: { id: actor.id }, data: { email: actor.email } })
  assert.equal((await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: boundCode } })).statusCode, 200)
  console.log('PASS account verification codes bind their original session and email without consuming another session attempts')

  assert.equal(await isOperationVerified(actor.id, 'disable_2fa', undefined, currentActor()), true)
  sessionId += '-other-check'
  const otherSessionCheck = await app.inject({ method: 'GET', url: '/verification/check?operationType=disable_2fa' })
  assert.equal(otherSessionCheck.statusCode, 200); assert.equal(otherSessionCheck.json().verified, false)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'disable_2fa', undefined, currentActor())).verified, false)
  sessionId = originalSession
  await prisma.user.update({ where: { id: actor.id }, data: { email: `${tag}-grant-email@example.test` } })
  assert.equal(await isOperationVerified(actor.id, 'disable_2fa', undefined, currentActor()), false)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'disable_2fa', undefined, currentActor())).verified, false)
  await prisma.user.update({ where: { id: actor.id }, data: { email: actor.email } })
  const boundClaims = await Promise.all(Array.from({ length: 8 }, () => claimOperationVerificationRequirement(actor.id, 'disable_2fa', undefined, currentActor())))
  assert.equal(boundClaims.filter(result => result.verified).length, 1)
  assert.equal((await record()).verifiedAt, null)
  console.log('PASS check/claim reject another session or email and the original bound grant consumes once under eight-way concurrency')

  await prisma.operationVerification.update({ where: { id: boundRecord.id }, data: { verified: false, verifiedAt: null, resourceType: null, code: '654321' } })
  const legacyVerify = await app.inject({ method: 'POST', url: '/verification/verify', payload: { operationType: 'disable_2fa', code: '654321' } })
  assert.equal(legacyVerify.statusCode, 400, 'legacy account codes lack trusted session/recipient binding and must be reissued')
  await prisma.operationVerification.update({ where: { id: boundRecord.id }, data: { verified: true, verifiedAt: new Date() } })
  assert.equal(await isOperationVerified(actor.id, 'disable_2fa', undefined, currentActor()), false)
  assert.equal((await claimOperationVerificationRequirement(actor.id, 'disable_2fa', undefined, currentActor())).verified, false)
  console.log('PASS unbound legacy account codes and grants cannot inherit a current session')
} catch (error) { failure = error } finally {
  globalThis.fetch = originalFetch
  await closeAllClients()
  if (materialRemote) await new Promise<void>(resolve => materialRemote!.close(() => resolve()))
  if (materialTemp) {
    assert.ok(resolve(materialTemp).startsWith(resolve(tmpdir()) + sep) && materialTemp.includes('verification-materials-'))
    await rm(materialTemp, { recursive: true, force: true })
  }
  held.splice(0).forEach(item => item.finish())
  await app.close(); clearTransporterCache()
  await prisma.instance.deleteMany({ where: { id: { in: resourceInstances.map(instance => instance.id) } } })
  await prisma.host.delete({ where: { id: resourceHost.id } })
  await prisma.systemImage.delete({ where: { id: fixtureImage.id } })
  await prisma.storageConfig.delete({ where: { id: admissionStorage.id } })
  await prisma.user.deleteMany({ where: { id: { in: users.map(user => user.id) } } })
  await prisma.systemConfig.deleteMany({ where: { key: { in: Object.keys(config) } } })
  for (const row of saved) await prisma.systemConfig.create({ data: row })
  invalidateAllConfigCache()
  for (const socket of sockets) socket.destroy()
  await new Promise<void>(resolve => smtp.close(() => resolve())); await closePrismaDatabase()
  nodemailer.createTransport=originalTransport;await rm(mailRoot,{recursive:true,force:true})
}
if (failure) { console.error(failure); process.exit(1) }
process.exit(0)
