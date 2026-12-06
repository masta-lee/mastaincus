<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import api from '@/api'
import { useAuthStore } from '@/stores/auth'
import type { OAuthProviderAuthorization, PublicApiScope, PublicApiToken } from '@/types/api'

const { t, locale } = useI18n()
const authStore = useAuthStore()
const tokens = ref<PublicApiToken[]>([])
const authorizations = ref<OAuthProviderAuthorization[]>([])
const tokensReady = ref(false), authorizationsReady = ref(false)
const tokensLoading = ref(false), authorizationsLoading = ref(false)
const tokensError = ref(''), authorizationsError = ref(''), actionError = ref(''), success = ref('')
const pending = ref<string | null>(null)
const active = ref(false), now = ref(Date.now())
let alive = true, generation = 0, tokensRequest = 0, authorizationsRequest = 0, operation = 0
let clock: ReturnType<typeof setInterval> | null = null
const session = computed(() => {
  if (!authStore.user || !authStore.token) return ''
  let identity = authStore.token
  try {
    const payload = JSON.parse(atob(identity.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
    if (typeof payload.sid === 'string') identity = payload.sid
  } catch { /* Legacy tokens retain their complete identity. */ }
  return `${authStore.user.id}:${authStore.user.role}:${identity}`
})
const available = computed(() => alive && active.value && !!session.value)
const busy = computed(() => pending.value !== null)
const scopeKeys: Record<PublicApiScope, string> = {
  'profile:read': 'profile_read', 'profile:write': 'profile_write', 'balance:read': 'balance_read', 'balance:write': 'balance_write',
  'billing:read': 'billing_read', 'products:read': 'products_read', 'services:read': 'services_read', 'services:operate': 'services_operate',
  'services:billing': 'services_billing', 'orders:read': 'orders_read', 'tickets:read': 'tickets_read', 'tickets:write': 'tickets_write',
  'notifications:read': 'notifications_read', 'notifications:send': 'notifications_send'
}
const record = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value)
const validId = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value > 0 && value <= 2147483647
const validDate = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value))
const nullableDate = (value: unknown) => value === null || validDate(value)
const validScopes = (value: unknown): value is PublicApiScope[] => Array.isArray(value) && value.length > 0 &&
  value.every(scope => typeof scope === 'string' && Object.hasOwn(scopeKeys, scope)) && new Set(value).size === value.length
function validToken(value: unknown): value is PublicApiToken {
  return record(value) && validId(value.id) && typeof value.name === 'string' && !!value.name.trim() &&
    typeof value.tokenPrefix === 'string' && /^pat_[A-Za-z0-9_-]{12}$/.test(value.tokenPrefix) && validScopes(value.scopes) &&
    nullableDate(value.lastUsedAt) && nullableDate(value.revokedAt) && nullableDate(value.expiresAt) && validDate(value.createdAt) && validDate(value.updatedAt)
}
function validAuthorization(value: unknown): value is OAuthProviderAuthorization {
  if (!record(value) || !validId(value.id) || !record(value.app) || !validId(value.app.id) || typeof value.app.name !== 'string' || !value.app.name.trim() ||
    typeof value.app.clientId !== 'string' || !value.app.clientId || typeof value.app.enabled !== 'boolean') return false
  return validScopes(value.scopes) && typeof value.active === 'boolean' && value.active === (value.revokedAt === null && value.app.enabled) &&
    nullableDate(value.revokedAt) && validDate(value.lastAuthorizedAt) && validDate(value.createdAt) && validDate(value.updatedAt)
}
function context() {
  const version = generation, identity = session.value
  return { current: () => available.value && version === generation && identity === session.value }
}
function invalidate() {
  generation++; tokensRequest++; authorizationsRequest++; operation++
  tokens.value = []; authorizations.value = []
  tokensReady.value = false; authorizationsReady.value = false
  tokensLoading.value = false; authorizationsLoading.value = false
  tokensError.value = ''; authorizationsError.value = ''; actionError.value = ''; success.value = ''; pending.value = null
}
async function loadTokens() {
  if (!available.value || busy.value) return
  const owner = context(), sequence = ++tokensRequest
  const current = () => owner.current() && sequence === tokensRequest
  tokensLoading.value = true; tokensError.value = ''
  try {
    const response = await api.apiTokens.list()
    if (!current()) return
    if (!Array.isArray(response?.tokens) || !response.tokens.every(validToken) || new Set(response.tokens.map(token => token.id)).size !== response.tokens.length) throw new Error('INVALID_CREDENTIAL_RECEIPT')
    tokens.value = response.tokens; tokensReady.value = true
  } catch {
    if (current()) tokensError.value = t('apiCredentials.loadTokensFailed')
  } finally { if (current()) tokensLoading.value = false }
}
async function loadAuthorizations() {
  if (!available.value || busy.value) return
  const owner = context(), sequence = ++authorizationsRequest
  const current = () => owner.current() && sequence === authorizationsRequest
  authorizationsLoading.value = true; authorizationsError.value = ''
  try {
    const response = await api.oauthProvider.listAuthorizations()
    if (!current()) return
    if (!Array.isArray(response?.authorizations) || !response.authorizations.every(validAuthorization) || new Set(response.authorizations.map(grant => grant.id)).size !== response.authorizations.length) throw new Error('INVALID_CREDENTIAL_RECEIPT')
    authorizations.value = response.authorizations; authorizationsReady.value = true
  } catch {
    if (current()) authorizationsError.value = t('apiCredentials.loadAuthorizationsFailed')
  } finally { if (current()) authorizationsLoading.value = false }
}
function reload() { void loadTokens(); void loadAuthorizations() }
function activate() {
  if (!alive || active.value) return
  active.value = true; now.value = Date.now(); reload()
  clock = setInterval(() => { now.value = Date.now() }, 60000)
}
function deactivate() {
  active.value = false
  if (clock) clearInterval(clock)
  clock = null; invalidate()
}
watch(session, () => { invalidate(); if (available.value) reload() }, { flush: 'sync' })
onMounted(activate); onActivated(activate); onDeactivated(deactivate)
onBeforeUnmount(() => { alive = false; deactivate() })
function beginAction(target: string) {
  const owner = context(), sequence = ++operation
  // Reject pre-revocation reads as well as responses from an old login/activation.
  if (target === 'all' || target.startsWith('pat:')) { tokensRequest++; tokensLoading.value = false }
  if (target === 'all' || target.startsWith('oauth:')) { authorizationsRequest++; authorizationsLoading.value = false }
  pending.value = target; actionError.value = ''; success.value = ''
  return { current: () => owner.current() && sequence === operation,
    finish: () => { if (owner.current() && sequence === operation) pending.value = null } }
}
async function revokeToken(token: PublicApiToken) {
  if (!available.value || busy.value || token.revokedAt || !tokens.value.some(row => row.id === token.id)) return
  const beforeConfirmation = context()
  if (!window.confirm(t('apiCredentials.revokeTokenConfirm', { name: token.name })) || !beforeConfirmation.current()) return
  const owner = beginAction(`pat:${token.id}`)
  try {
    const response = await api.apiTokens.revoke(token.id)
    if (!owner.current()) return
    if (!validToken(response?.apiToken) || response.apiToken.id !== token.id || !response.apiToken.revokedAt) throw new Error('INVALID_CREDENTIAL_RECEIPT')
    tokens.value = tokens.value.map(row => row.id === token.id ? response.apiToken : row)
    success.value = t('apiCredentials.tokenRevoked')
  } catch { if (owner.current()) actionError.value = t('apiCredentials.revokeFailed') }
  finally { owner.finish() }
}
async function revokeAuthorization(grant: OAuthProviderAuthorization) {
  if (!available.value || busy.value || grant.revokedAt || !authorizations.value.some(row => row.id === grant.id)) return
  const beforeConfirmation = context()
  if (!window.confirm(t('apiCredentials.revokeAuthorizationConfirm', { name: grant.app.name })) || !beforeConfirmation.current()) return
  const owner = beginAction(`oauth:${grant.id}`)
  try {
    const response = await api.oauthProvider.revokeAuthorization(grant.id)
    if (!owner.current()) return
    if (!validAuthorization(response?.authorization) || response.authorization.id !== grant.id || !response.authorization.revokedAt || response.authorization.active) throw new Error('INVALID_CREDENTIAL_RECEIPT')
    authorizations.value = authorizations.value.map(row => row.id === grant.id ? response.authorization : row)
    success.value = t('apiCredentials.authorizationRevoked')
  } catch { if (owner.current()) actionError.value = t('apiCredentials.revokeFailed') }
  finally { owner.finish() }
}
async function revokeAll() {
  if (!available.value || busy.value) return
  const beforeConfirmation = context()
  if (!window.confirm(t('apiCredentials.revokeAllConfirm')) || !beforeConfirmation.current()) return
  const owner = beginAction('all')
  let confirmed = false
  try {
    const response = await api.apiTokens.revokeAllCredentials()
    if (!owner.current()) return
    if (response?.revoked !== true || !record(response.counts) ||
      !['apiTokens', 'oauthGrants', 'oauthAccessTokens', 'oauthRefreshTokens', 'oauthAuthorizationCodes'].every(key => {
        const count = response.counts[key as keyof typeof response.counts]
        return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0
      })) throw new Error('INVALID_CREDENTIAL_RECEIPT')
    tokens.value = []; authorizations.value = []; tokensReady.value = false; authorizationsReady.value = false
    success.value = t('apiCredentials.allRevoked'); confirmed = true
  } catch { if (owner.current()) actionError.value = t('apiCredentials.revokeFailed') }
  finally { owner.finish() }
  if (confirmed && owner.current()) reload()
}
function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat(locale.value, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : t('apiCredentials.neverUsed')
}
function tokenStatus(token: PublicApiToken): 'active' | 'expired' | 'revoked' {
  return token.revokedAt ? 'revoked' : token.expiresAt && Date.parse(token.expiresAt) <= now.value ? 'expired' : 'active'
}
const scopeName = (scope: PublicApiScope) => t(`apiCredentials.scopes.${scopeKeys[scope]}`)
</script>

<template>
  <section class="card credential-section" data-api-credentials>
    <h2 class="credential-title">{{ t('apiCredentials.title') }}</h2>
    <p class="credential-hint">{{ t('apiCredentials.description') }}</p>

    <div class="credential-group">
      <div class="credential-heading">
        <h3 class="font-medium text-sm text-themed">{{ t('apiCredentials.patTitle') }}</h3>
        <button type="button" class="btn-secondary credential-action" :disabled="!available || busy || tokensLoading" @click="loadTokens">{{ t('common.refresh') }}</button>
      </div>
      <p class="credential-hint">{{ t('apiCredentials.patHint') }}</p>
      <p v-if="tokensLoading" class="credential-hint" role="status">{{ t('common.loading') }}</p>
      <p v-if="tokensError" class="text-sm text-error" role="alert" data-api-tokens-error>{{ tokensError }}</p>
      <p v-if="tokensReady && !tokensError && !tokens.length" class="credential-hint" data-api-tokens-empty>{{ t('apiCredentials.noTokens') }}</p>
      <ul v-if="tokens.length" class="credential-list" :aria-busy="tokensLoading">
        <li v-for="token in tokens" :key="token.id" class="credential-row" :data-api-token-id="token.id">
          <div class="min-w-0">
            <div class="credential-heading">
              <h4 class="credential-name">{{ token.name }}</h4>
              <span class="badge" :class="tokenStatus(token) === 'active' ? 'badge-success' : tokenStatus(token) === 'expired' ? 'badge-warning' : ''">{{ t(`apiCredentials.status.${tokenStatus(token)}`) }}</span>
            </div>
            <code class="text-xs text-themed-muted">{{ token.tokenPrefix }}…</code>
            <dl class="credential-details">
              <div><dt>{{ t('apiCredentials.expiresAt') }}</dt><dd>{{ token.expiresAt ? formatDate(token.expiresAt) : t('apiCredentials.legacyNoExpiry') }}</dd></div>
              <div><dt>{{ t('apiCredentials.lastUsedAt') }}</dt><dd>{{ formatDate(token.lastUsedAt) }}</dd></div>
              <div class="credential-permissions"><dt>{{ t('apiCredentials.permissions') }}</dt><dd>{{ token.scopes.map(scopeName).join(', ') }}</dd></div>
            </dl>
          </div>
          <button type="button" class="btn-danger credential-action" :disabled="!available || busy || !!token.revokedAt" @click="revokeToken(token)">{{ pending === `pat:${token.id}` ? t('apiCredentials.revoking') : t('apiCredentials.revoke') }}</button>
        </li>
      </ul>
    </div>

    <div class="credential-group">
      <div class="credential-heading">
        <h3 class="font-medium text-sm text-themed">{{ t('apiCredentials.oauthTitle') }}</h3>
        <button type="button" class="btn-secondary credential-action" :disabled="!available || busy || authorizationsLoading" @click="loadAuthorizations">{{ t('common.refresh') }}</button>
      </div>
      <p class="credential-hint">{{ t('apiCredentials.oauthHint') }}</p>
      <p v-if="authorizationsLoading" class="credential-hint" role="status">{{ t('common.loading') }}</p>
      <p v-if="authorizationsError" class="text-sm text-error" role="alert" data-oauth-authorizations-error>{{ authorizationsError }}</p>
      <p v-if="authorizationsReady && !authorizationsError && !authorizations.length" class="credential-hint" data-oauth-authorizations-empty>{{ t('apiCredentials.noAuthorizations') }}</p>
      <ul v-if="authorizations.length" class="credential-list" :aria-busy="authorizationsLoading">
        <li v-for="grant in authorizations" :key="grant.id" class="credential-row" :data-oauth-authorization-id="grant.id">
          <div class="min-w-0">
            <div class="credential-heading">
              <h4 class="credential-name">{{ grant.app.name }}</h4>
              <span class="badge" :class="grant.active ? 'badge-success' : !grant.revokedAt ? 'badge-warning' : ''">{{ t(`apiCredentials.status.${grant.revokedAt ? 'revoked' : grant.active ? 'active' : 'disabled'}`) }}</span>
            </div>
            <p class="text-xs text-themed-muted credential-client-id">{{ grant.app.clientId }}</p>
            <dl class="credential-details">
              <div><dt>{{ t('apiCredentials.lastAuthorizedAt') }}</dt><dd>{{ formatDate(grant.lastAuthorizedAt) }}</dd></div>
              <div class="credential-permissions"><dt>{{ t('apiCredentials.permissions') }}</dt><dd>{{ grant.scopes.map(scopeName).join(', ') }}</dd></div>
            </dl>
          </div>
          <button type="button" class="btn-danger credential-action" :disabled="!available || busy || !!grant.revokedAt" @click="revokeAuthorization(grant)">{{ pending === `oauth:${grant.id}` ? t('apiCredentials.revoking') : t('apiCredentials.revoke') }}</button>
        </li>
      </ul>
    </div>

    <div class="credential-group">
      <p class="credential-hint">{{ t('apiCredentials.revokeAllHint') }}</p>
      <button type="button" class="btn-danger credential-action" :disabled="!available || busy" @click="revokeAll">{{ pending === 'all' ? t('apiCredentials.revoking') : t('apiCredentials.revokeAll') }}</button>
    </div>
    <p v-if="actionError" class="mt-4 text-sm text-error" role="alert" data-api-credentials-action-error>{{ actionError }}</p>
    <p v-if="success" class="mt-4 text-sm text-success" role="status" data-api-credentials-success>{{ success }}</p>
  </section>
</template>

<style scoped>
.credential-section { border-radius: 16px; padding: 1.5rem; }
.credential-title { font-size: 0.9375rem; font-weight: 600; letter-spacing: -0.01em; color: var(--kawaii-text); }
.credential-hint { margin-top: 0.5rem; color: var(--kawaii-muted); font-size: 0.8125rem; line-height: 1.6; }
.credential-group { border-top: 1px solid var(--kawaii-line); margin-top: 1.25rem; padding-top: 1.25rem; }
.credential-heading { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 0.5rem; }
.credential-name { color: var(--kawaii-text); font-size: 0.875rem; font-weight: 500; overflow-wrap: anywhere; }
.credential-client-id { margin-top: 0.25rem; overflow-wrap: anywhere; }
.credential-list { margin-top: 0.75rem; }
.credential-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: start; gap: 1rem; padding: 1rem 0; }
.credential-row + .credential-row { border-top: 1px solid var(--kawaii-line); }
.credential-details { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 0.5rem 1rem; margin-top: 0.75rem; font-size: 0.75rem; }
.credential-details dt { color: var(--kawaii-muted); }
.credential-details dd { color: var(--kawaii-text); margin-top: 0.125rem; overflow-wrap: anywhere; }
.credential-permissions { grid-column: 1 / -1; }
.credential-action { min-height: 44px; min-width: 44px; white-space: normal; line-height: 1.4; }
.credential-action:focus-visible { outline: 2px solid var(--kawaii-text); outline-offset: 2px; }
@media (max-width: 639px) {
  .credential-section { padding: 1rem; }
  .credential-details { grid-template-columns: minmax(0, 1fr); }
  .credential-row { gap: 0.75rem; }
}
</style>
