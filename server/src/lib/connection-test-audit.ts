import { isIP } from 'node:net'
import type { FastifyRequest } from 'fastify'
import { createLog } from '../db/logs.js'

const CONNECTION_TYPES = new Set(['ftp', 'sftp', 'webdav', 's3', 'telegram', 'discord', 'webhook'])

export async function recordConnectionTest(
  request: FastifyRequest,
  kind: 'storage' | 'notification',
  targetId: number,
  targetType: string,
  status: 200 | 400 | 429 | 500,
  code: 'OK' | 'STORAGE_TEST_BUSY' | 'CONNECTION_TEST_FAILED' | 'TEST_FAILED'
): Promise<void> {
  const normalizedType = targetType.toLowerCase()
  const type = CONNECTION_TYPES.has(normalizedType) ? normalizedType : 'unknown'
  const requestId = /^[a-zA-Z0-9-]{1,80}$/.test(String(request.id)) ? String(request.id) : 'unavailable'
  const ip = isIP(request.ip) ? request.ip : 'unavailable'
  // Record our own result only: SDK errors, configuration, target URLs and
  // upstream response bodies may contain credentials and never belong here.
  await createLog(request.user.id, 'security', `${kind}.connection_test`,
    `Connection test [target: ${kind} #${targetId}] [type: ${type}] [HTTP: ${status}] [code: ${code}] [request: ${requestId}] [IP: ${ip}]`,
    status === 200 ? 'success' : 'failed')
}
