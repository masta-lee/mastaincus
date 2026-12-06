import { Prisma } from '@prisma/client'
import { authorizeUserWrite, type WriteActor } from './user-write-authorization.js'
import { recoveryHeld } from '../services/platform-backup-core.js'

export class ApiCredentialError extends Error {
  constructor(readonly code: string, readonly statusCode = 409) { super(code) }
}

export function assertApiCredentialsAvailable(): void {
  if (recoveryHeld()) throw new ApiCredentialError('PLATFORM_RECOVERY_HELD', 503)
}

/** Use the same account lock as password changes, recovery and public API writes. */
export async function lockApiCredentialActor(tx: Prisma.TransactionClient, actor: WriteActor) {
  assertApiCredentialsAvailable()
  if (!await authorizeUserWrite(tx, actor.id, actor)) throw new ApiCredentialError('AUTHENTICATION_STATE_CHANGED')
  assertApiCredentialsAvailable()
  const current = await tx.user.findUniqueOrThrow({ where: { id: actor.id }, select: {
    id: true, role: true, email: true, passwordHash: true, twoFactorEnabled: true,
    twoFactorSecret: true, twoFactorRecoveryCodes: true
  } })
  assertApiCredentialsAvailable()
  return current
}

export type ApiCredentialAccount = Awaited<ReturnType<typeof lockApiCredentialActor>>

/** Expensive password/TOTP checks may run outside the transaction, never against a stale state. */
export function assertApiCredentialAccountUnchanged(expected: ApiCredentialAccount, current: ApiCredentialAccount): void {
  if (expected.id !== current.id || expected.role !== current.role || expected.email !== current.email ||
    expected.passwordHash !== current.passwordHash || expected.twoFactorEnabled !== current.twoFactorEnabled ||
    expected.twoFactorSecret !== current.twoFactorSecret || expected.twoFactorRecoveryCodes !== current.twoFactorRecoveryCodes) {
    throw new ApiCredentialError('AUTHENTICATION_STATE_CHANGED')
  }
}

/**
 * Explicit account-security recovery boundary, not an ordinary logout or profile edit.
 * Caller holds the account row. Lock apps before grants, then tokens, like OAuth exchange.
 * Protected Prisma delegates verify existing seals and sign the committed revocation.
 * Authorization codes are retired too, so a pre-recovery code cannot revive a grant.
 */
export async function revokeUserApiCredentialsInTransaction(tx: Prisma.TransactionClient, userId: number) {
  assertApiCredentialsAvailable()
  await tx.$queryRaw(Prisma.sql`SELECT id FROM users WHERE id = ${userId} FOR UPDATE`)
  const grants = await tx.oAuthGrant.findMany({ where: { userId }, select: { appId: true } })
  const appIds = [...new Set(grants.map(grant => grant.appId))].sort((a, b) => a - b)
  if (appIds.length) await tx.$queryRaw(Prisma.sql`SELECT id FROM oauth_client_apps WHERE id IN (${Prisma.join(appIds)}) ORDER BY id FOR SHARE`)
  await tx.$queryRaw(Prisma.sql`SELECT id FROM oauth_grants WHERE user_id = ${userId} ORDER BY id FOR UPDATE`)
  assertApiCredentialsAvailable()
  const revokedAt = new Date()
  const apiTokens = await tx.publicApiToken.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt } })
  const oauthGrants = await tx.oAuthGrant.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt } })
  const oauthAccessTokens = await tx.oAuthAccessToken.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt } })
  const oauthRefreshTokens = await tx.oAuthRefreshToken.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt } })
  const oauthAuthorizationCodes = await tx.oAuthAuthorizationCode.updateMany({ where: { userId, usedAt: null }, data: { usedAt: revokedAt } })
  assertApiCredentialsAvailable()
  return { apiTokens: apiTokens.count, oauthGrants: oauthGrants.count, oauthAccessTokens: oauthAccessTokens.count,
    oauthRefreshTokens: oauthRefreshTokens.count, oauthAuthorizationCodes: oauthAuthorizationCodes.count }
}
