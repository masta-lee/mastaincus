export const pending = []
const defer = (kind, data) => new Promise((resolve, reject) => pending.push({ kind, data, resolve, reject }))
export default {
  auth: {
    sendVerificationCode: email => defer('register-code', { email }),
    sendForgotPasswordCode: email => defer('reset-code', { email }),
    resetPassword: () => defer('reset'),
    register: () => defer('register'),
    me: async () => ({ user: { id: 1, username: 'isolated', role: 'user' } }),
  },
  systemConfig: { getPublic: async () => ({ registrationEnabled: true, requireInviteCode: false,
    turnstileEnabled: false, emailVerificationEnabled: true }) },
}
