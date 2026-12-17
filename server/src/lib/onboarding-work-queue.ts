export const HOST_ONBOARDING_CONCURRENCY = 3

type Task = { id: string }
type QueueDependencies<T extends Task> = {
  allowed: () => boolean
  claim: (excludedIds: string[]) => Promise<T | null>
  run: (task: T) => Promise<void>
  recover: () => Promise<unknown>
  retire: () => Promise<unknown>
  failed: (kind: 'claim' | 'task' | 'recovery' | 'retirement', id?: string) => void
}

/** Independent housekeeping and bounded tasks in the one supported backend.
 * Claim the free slots before starting remote work; a slow registration must
 * not take the lifecycle lock between the first and the next claim. */
export function createOnboardingWorkQueue<T extends Task>(deps: QueueDependencies<T>, limit = HOST_ONBOARDING_CONCURRENCY) {
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 8) throw Error('ONBOARDING_CONCURRENCY_INVALID')
  const active = new Map<string, Promise<void>>()
  const housekeeping = new Map<'recovery' | 'retirement', Promise<void>>()
  let polling: Promise<void> | undefined
  const report = (kind: Parameters<typeof deps.failed>[0], id?: string) => {
    try { deps.failed(kind, id) } catch { /* Reporting cannot strand a leased task. */ }
  }
  const background = (kind: 'recovery' | 'retirement', work: () => Promise<unknown>) => {
    if (housekeeping.has(kind)) return
    const pending = Promise.resolve().then(work).then(() => {}, () => report(kind))
      .finally(() => { if (housekeeping.get(kind) === pending) housekeeping.delete(kind) })
    housekeeping.set(kind, pending)
  }
  const execute = async () => {
    background('recovery', deps.recover)
    background('retirement', deps.retire)
    const claimed: T[] = []
    try {
      while (active.size + claimed.length < limit && deps.allowed()) {
        const excluded = [...active.keys(), ...claimed.map(task => task.id)]
        const task = await deps.claim(excluded)
        if (!task) break
        if (excluded.includes(task.id)) { report('claim', task.id); break }
        claimed.push(task)
      }
    } catch { report('claim') }
    // A later claim failure or shutdown does not abandon the leases already
    // acquired. The task's own original-authority checks handle shutdown.
    for (const task of claimed) {
      const pending = Promise.resolve().then(() => deps.run(task)).catch(() => report('task', task.id))
        .finally(() => { if (active.get(task.id) === pending) active.delete(task.id) })
      active.set(task.id, pending)
    }
  }
  const poll = async () => {
    if (polling) return polling
    if (!deps.allowed()) return
    const pending = execute(); polling = pending
    try { await pending } finally { if (polling === pending) polling = undefined }
  }
  return {
    poll,
    activeCount: () => active.size,
    async drain() {
      if (polling) await polling
      await Promise.allSettled([...active.values(), ...housekeeping.values()])
    }
  }
}
