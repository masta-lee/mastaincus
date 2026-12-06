import type { FastifyInstance, FastifyRequest } from 'fastify'
// @ts-ignore - bcryptjs 2.x is the same runtime dependency used by auth/users.
import bcrypt from 'bcryptjs'
import { prisma } from '../db/prisma.js'
import { createLog, LogModule, LogResult } from '../db/logs.js'
import {
  ApiCredentialError, assertApiCredentialAccountUnchanged, assertApiCredentialsAvailable, lockApiCredentialActor,
  revokeUserApiCredentialsInTransaction
} from '../db/api-credentials.js'
import { decryptSensitiveDataStrict, verify2FAToken } from '../lib/security.js'
import {
  generatePublicApiToken,
  getPublicApiTokenPrefix,
  hashPublicApiToken,
  normalizePublicApiScopes,
  normalizePublicApiTokenName,
  PUBLIC_API_SCOPES,
  PUBLIC_API_SCOPE_METADATA,
  type PublicApiScope
} from '../lib/public-api-auth.js'

export const PAT_DEFAULT_LIFETIME_SECONDS = 30 * 24 * 60 * 60
export const PAT_MIN_LIFETIME_SECONDS = 60 * 60
export const PAT_MAX_LIFETIME_SECONDS = 365 * 24 * 60 * 60

interface CreateApiTokenBody {
  name?: unknown
  scopes?: unknown
  expiresAt?: unknown
  currentPassword?: unknown
  totpCode?: unknown
}

interface TokenParams { id: string }

function serializePublicApiToken(token: {
  id: number
  name: string
  tokenPrefix: string
  scopes: unknown
  lastUsedAt: Date | null
  revokedAt: Date | null
  expiresAt: Date | null
  createdAt: Date
  updatedAt: Date
}) {
  return {
    id: token.id,
    name: token.name,
    tokenPrefix: token.tokenPrefix,
    scopes: Array.isArray(token.scopes) ? token.scopes : [],
    lastUsedAt: token.lastUsedAt?.toISOString() ?? null,
    revokedAt: token.revokedAt?.toISOString() ?? null,
    expiresAt: token.expiresAt?.toISOString() ?? null,
    createdAt: token.createdAt.toISOString(),
    updatedAt: token.updatedAt.toISOString()
  }
}

function parseTokenId(value: string): number | null {
  if (!/^[1-9]\d*$/.test(value)) return null
  const parsed = Number(value)
  return Number.isSafeInteger(parsed) && parsed <= 2147483647 ? parsed : null
}

/** Bounds apply to new issuance only; existing no-expiry tokens remain explicitly revocable. */
export function normalizePatExpiresAt(value: unknown, now = Date.now()): Date | null {
  if (value === undefined) return new Date(now + PAT_DEFAULT_LIFETIME_SECONDS * 1000)
  if (typeof value !== 'string' || !value.trim()) return null
  const date = new Date(value)
  const lifetime = date.getTime() - now
  if (!Number.isFinite(lifetime) || lifetime < PAT_MIN_LIFETIME_SECONDS * 1000 || lifetime > PAT_MAX_LIFETIME_SECONDS * 1000) return null
  return date
}

export function requiresPatStepUp(scopes: readonly PublicApiScope[]): boolean {
  return scopes.some(scope => PUBLIC_API_SCOPE_METADATA[scope].access !== 'read')
}

function getRequestUser(request: FastifyRequest): FastifyRequest['user'] { return request.user }

export default async function apiTokenRoutes(fastify: FastifyInstance) {
  fastify.setErrorHandler((error, _request, reply) => {
    if (error instanceof ApiCredentialError) return reply.code(error.statusCode).send({ error: error.code, code: error.code })
    throw error
  })
  fastify.addHook('onSend', async (_request, reply, payload) => {
    reply.header('Cache-Control', 'no-store')
    return payload
  })

  fastify.get('/', {
    onRequest: [fastify.authenticate]
  }, async (request: FastifyRequest) => {
    const user = getRequestUser(request)
    const tokens = await prisma.$transaction(async tx => {
      await lockApiCredentialActor(tx, user)
      return tx.publicApiToken.findMany({
        where: { userId: user.id },
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        select: {
          id: true, name: true, tokenPrefix: true, scopes: true, lastUsedAt: true,
          revokedAt: true, expiresAt: true, createdAt: true, updatedAt: true
        }
      })
    })
    return {
      scopes: PUBLIC_API_SCOPES,
      policy: {
        defaultLifetimeSeconds: PAT_DEFAULT_LIFETIME_SECONDS, minLifetimeSeconds: PAT_MIN_LIFETIME_SECONDS,
        maxLifetimeSeconds: PAT_MAX_LIFETIME_SECONDS, stepUpScopes: PUBLIC_API_SCOPES.filter(scope => requiresPatStepUp([scope]))
      },
      tokens: tokens.map(serializePublicApiToken)
    }
  })

  fastify.post<{ Body: CreateApiTokenBody }>('/', {
    onRequest: [fastify.authenticate], bodyLimit: 8 * 1024
  }, async (request, reply) => {
    const user = getRequestUser(request)
    const name = normalizePublicApiTokenName(request.body?.name)
    const scopes = normalizePublicApiScopes(request.body?.scopes)
    const expiresAt = normalizePatExpiresAt(request.body?.expiresAt)
    if (!name) return reply.code(400).send({ error: 'Invalid token name', code: 'INVALID_TOKEN_NAME' })
    if (!scopes) return reply.code(400).send({ error: 'Invalid API scopes', code: 'INVALID_API_SCOPES' })
    if (!expiresAt) return reply.code(400).send({ error: 'Token lifetime must be between 1 hour and 365 days', code: 'INVALID_EXPIRES_AT' })

    const expected = await prisma.$transaction(tx => lockApiCredentialActor(tx, user))
    if (requiresPatStepUp(scopes)) {
      const currentPassword = request.body?.currentPassword
      if (typeof currentPassword !== 'string' || !currentPassword || currentPassword.length > 128) {
        return reply.code(403).send({
          error: 'Current password verification is required. Set a password through the existing account recovery flow if needed.',
          code: 'API_TOKEN_STEP_UP_REQUIRED', totpRequired: expected.twoFactorEnabled
        })
      }
      if (!await bcrypt.compare(currentPassword, expected.passwordHash)) {
        // A bad step-up is not a revoked Web session; do not return a logout-triggering 401.
        return reply.code(403).send({ error: 'Current password verification failed', code: 'API_TOKEN_STEP_UP_FAILED' })
      }
      if (expected.twoFactorEnabled) {
        const secret = expected.twoFactorSecret ? decryptSensitiveDataStrict(expected.twoFactorSecret) : null
        if (!secret) throw new ApiCredentialError('AUTHENTICATION_INTEGRITY_INVALID', 503)
        const code = request.body?.totpCode
        if (typeof code !== 'string' || !/^[0-9]{6}$/.test(code) || !verify2FAToken(code, secret)) {
          return reply.code(403).send({ error: 'A valid current two-factor code is required', code: 'INVALID_2FA_CODE' })
        }
      }
    }

    const rawToken = generatePublicApiToken()
    const tokenHash = hashPublicApiToken(rawToken)
    const record = await prisma.$transaction(async tx => {
      const current = await lockApiCredentialActor(tx, user)
      assertApiCredentialAccountUnchanged(expected, current)
      if (requiresPatStepUp(scopes) && current.twoFactorEnabled) {
        // Lock waits can cross a TOTP time step. Recheck at the actual issuance boundary.
        const secret = current.twoFactorSecret ? decryptSensitiveDataStrict(current.twoFactorSecret) : null
        if (!secret) throw new ApiCredentialError('AUTHENTICATION_INTEGRITY_INVALID', 503)
        if (!verify2FAToken(request.body!.totpCode as string, secret)) throw new ApiCredentialError('INVALID_2FA_CODE', 403)
      }
      if (expiresAt.getTime() <= Date.now()) throw new ApiCredentialError('INVALID_EXPIRES_AT', 400)
      assertApiCredentialsAvailable()
      const created = await tx.publicApiToken.create({ data: {
        userId: user.id, name, tokenPrefix: getPublicApiTokenPrefix(rawToken), tokenHash, scopes, expiresAt
      } })
      assertApiCredentialsAvailable()
      return created
    })
    await createLog(user.id, LogModule.SECURITY, 'public_api.token_create',
      `Created public API token "${name}" with scopes: ${scopes.join(', ')}`, LogResult.SUCCESS)
    return reply.code(201).send({ token: rawToken, apiToken: serializePublicApiToken(record) })
  })

  // Emergency self-service action. It intentionally leaves Web/login bindings and SSH keys alone.
  fastify.post('/revoke-all', { onRequest: [fastify.authenticate] }, async request => {
    const user = getRequestUser(request)
    const counts = await prisma.$transaction(async tx => {
      await lockApiCredentialActor(tx, user)
      return revokeUserApiCredentialsInTransaction(tx, user.id)
    })
    await createLog(user.id, LogModule.SECURITY, 'public_api.credentials_revoke', 'Revoked own PAT and OAuth API credentials', LogResult.SUCCESS)
    return { revoked: true, counts }
  })

  fastify.delete<{ Params: TokenParams }>('/:id', {
    onRequest: [fastify.authenticate]
  }, async (request, reply) => {
    const user = getRequestUser(request)
    const tokenId = parseTokenId(request.params.id)
    if (!tokenId) return reply.code(400).send({ error: 'Invalid token id', code: 'INVALID_TOKEN_ID' })
    const result = await prisma.$transaction(async tx => {
      await lockApiCredentialActor(tx, user)
      const token = await tx.publicApiToken.findFirst({ where: { id: tokenId, userId: user.id } })
      if (!token) return null
      if (token.revokedAt) return { token, changed: false }
      assertApiCredentialsAvailable()
      const revoked = await tx.publicApiToken.update({ where: { id: token.id, userId: user.id }, data: { revokedAt: new Date() } })
      assertApiCredentialsAvailable()
      return { token: revoked, changed: true }
    })
    if (!result) return reply.code(404).send({ error: 'API token not found', code: 'API_TOKEN_NOT_FOUND' })
    if (result.changed) await createLog(user.id, LogModule.SECURITY, 'public_api.token_revoke',
      `Revoked public API token "${result.token.name}"`, LogResult.SUCCESS)
    return { message: 'API token revoked', apiToken: serializePublicApiToken(result.token) }
  })
}
