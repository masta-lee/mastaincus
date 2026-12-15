import { createHash } from 'node:crypto'
import { authenticator } from 'otplib'
import { Prisma } from '@prisma/client'
import { prisma } from '../db/prisma.js'
import { decryptSensitiveDataStrict, encryptSensitiveData, generateRefreshToken, readRecoveryCodeHashes } from './security.js'

export type PasswordLoginIdentity = {
  id: number
  username: string
  role: 'admin' | 'user'
  passwordHash: string
  identifier: string
  email: string | null
}

type LoginProof = { totpCode?: string; recoveryCode?: string }
type LoginFailure = 'state_changed' | 'mfa_required' | 'mfa_invalid' | 'mfa_replayed'
export type PasswordLoginResult =
  | { success: true; refreshToken: string; recoveryCodesRemaining?: number }
  | { success: false; reason: LoginFailure }

export class PasswordLoginProofExpiredError extends Error {
  constructor() { super('LOGIN_MFA_EXPIRED') }
}

/** Ordinary password login uses its own durable MFA purpose. Gateway approval,
 * setup, and refresh never consume this login receipt. The highest used step
 * remains saved for the current MFA identity, including across clock rollback. */
export async function completePasswordLogin(
  expected: PasswordLoginIdentity,
  proof: LoginProof,
  connection: { ip: string; userAgent: string }
): Promise<PasswordLoginResult> {
  return prisma.$transaction(async tx => {
    await tx.$queryRaw(Prisma.sql`SELECT id FROM users WHERE id = ${expected.id} FOR UPDATE`)
    const current = await tx.user.findUnique({ where: { id: expected.id }, select: {
      id: true, username: true, email: true, role: true, status: true, passwordHash: true,
      twoFactorEnabled: true, twoFactorSecret: true, twoFactorRecoveryCodes: true
    } })
    const identifier = expected.identifier.trim().toLowerCase()
    if (!current || current.status !== 'active' || current.role !== expected.role ||
        current.username !== expected.username || current.email !== expected.email || current.passwordHash !== expected.passwordHash ||
        (identifier !== current.username.toLowerCase() && identifier !== current.email?.toLowerCase())) {
      return { success: false, reason: 'state_changed' }
    }

    let validUntil: number | undefined
    let recoveryCodesRemaining: number | undefined
    if (current.twoFactorEnabled) {
      if (!proof.totpCode && !proof.recoveryCode) return { success: false, reason: 'mfa_required' }
      let verified = false
      let replayed = false
      if (proof.totpCode && /^\d{6}$/.test(proof.totpCode) && current.twoFactorSecret) {
        const secret = decryptSensitiveDataStrict(current.twoFactorSecret)
        if (secret) {
          // Read the clock after the account lock; a code that aged out while
          // waiting for another writer cannot authorize a new session.
          const now = Date.now()
          const verifier = authenticator.clone({ digits: 6, step: 30, window: 0, epoch: now })
          const delta = verifier.checkDelta(proof.totpCode, secret)
          if (delta !== null && delta !== undefined) {
            const step = Math.floor(now / 30000) + delta
            validUntil = (step + 1) * 30000
            const secretVersion = createHash('sha256').update(secret).digest('hex')
            const previous = await tx.passwordLoginMfaUse.findUnique({ where: {
              userId_secretVersion: { userId: current.id, secretVersion }
            } })
            if (!previous) {
              await tx.passwordLoginMfaUse.create({ data: { userId: current.id, secretVersion, step } })
              verified = true
            } else {
              const claim = await tx.passwordLoginMfaUse.updateMany({ where: {
                userId: current.id, secretVersion, step: { lt: step }
              }, data: { step } })
              verified = claim.count === 1
            }
            replayed = !verified
          }
        }
      }
      if (!verified && proof.recoveryCode && current.twoFactorRecoveryCodes) {
        const hashes = readRecoveryCodeHashes(current.twoFactorRecoveryCodes)
        const digest = createHash('sha256').update(proof.recoveryCode.toUpperCase()).digest('hex')
        const index = hashes?.indexOf(digest) ?? -1
        if (hashes && index !== -1) {
          hashes.splice(index, 1)
          await tx.user.update({ where: { id: current.id }, data: {
            twoFactorRecoveryCodes: encryptSensitiveData(JSON.stringify({ version: 1, hashes }))
          } })
          verified = true
          validUntil = undefined
          recoveryCodesRemaining = hashes.length
        }
      }
      if (!verified) return { success: false, reason: replayed ? 'mfa_replayed' : 'mfa_invalid' }
    }

    if (validUntil !== undefined && Date.now() >= validUntil) throw new PasswordLoginProofExpiredError()
    const refreshToken = await generateRefreshToken(current.id, current.username, current.role,
      connection.ip, connection.userAgent, tx)
    if (validUntil !== undefined && Date.now() >= validUntil) throw new PasswordLoginProofExpiredError()
    // MFA use, recovery-code removal, and the signed refresh record commit
    // together. Any session-storage failure rolls the proof consumption back.
    return { success: true, refreshToken, recoveryCodesRemaining }
  })
}
