// Deferred API only. This fixture never connects to an account or a backend.
import { options } from './data.js'
export const pending = []
function request(kind, instanceId, data) {
  return new Promise((resolve, reject) => {
    pending.push({ kind, instanceId, data, resolve, reject })
    if (kind === 'options' && new URLSearchParams(location.search).has('auto')) resolve(structuredClone(options))
  })
}
export default { hostOnboarding: {
  replacementOptions: (id, allRegions) => request('options', id, { allRegions }),
  replaceHost: (id, data) => request('replace', id, data)
} }
