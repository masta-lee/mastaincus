/** Reject only after every owned branch has actually settled. */
export async function drainAllWork<Value>(work: Promise<Value>[]): Promise<Value[]> {
  const results = await Promise.allSettled(work)
  const failed = results.find(result => result.status === 'rejected')
  if (failed?.status === 'rejected') throw failed.reason
  return results.map(result => { if (result.status !== 'fulfilled') throw Error('WORK_NOT_DRAINED'); return result.value })
}

export interface OperationBudget {
  signal: AbortSignal
  remaining(): number
  wait<Value>(work: Promise<Value>): Promise<Value>
  close(reason?: Error): void
}

/** Monotonic duration budget. Waiting cancellation does not pretend to stop
 * shared connections or an already-sent DB statement; owners still drain them.
 */
export function createOperationBudget(milliseconds: number, parent?: AbortSignal): OperationBudget {
  if (!Number.isFinite(milliseconds) || milliseconds <= 0) throw Error('OPERATION_BUDGET_INVALID')
  const controller = new AbortController(), end = performance.now() + milliseconds
  const timeout = setTimeout(() => controller.abort(new Error('OPERATION_DEADLINE_EXCEEDED')), milliseconds)
  timeout.unref()
  const signal = parent ? AbortSignal.any([parent, controller.signal]) : controller.signal
  const remaining = () => {
    signal.throwIfAborted()
    const value = Math.ceil(end - performance.now())
    if (value <= 0) { controller.abort(new Error('OPERATION_DEADLINE_EXCEEDED')); signal.throwIfAborted() }
    return value
  }
  return {
    signal, remaining,
    wait(work) {
      const left = remaining()
      return new Promise((resolve, reject) => {
        const waitTimer = setTimeout(() => {
          controller.abort(new Error('OPERATION_DEADLINE_EXCEEDED'))
          cleanup()
          reject(signal.reason)
        }, left)
        const cleanup = () => {
          clearTimeout(waitTimer)
          signal.removeEventListener('abort', aborted)
        }
        const aborted = () => { cleanup(); reject(signal.reason) }
        signal.addEventListener('abort', aborted, { once: true })
        work.then(
          value => { cleanup(); if (signal.aborted) reject(signal.reason); else resolve(value) },
          error => { cleanup(); reject(error) }
        )
      })
    },
    close(reason = new Error('OPERATION_BUDGET_CLOSED')) { clearTimeout(timeout); controller.abort(reason) }
  }
}
