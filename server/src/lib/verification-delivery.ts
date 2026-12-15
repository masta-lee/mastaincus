type DeliveryTask = () => Promise<void>
const MAX_DELIVERY_TASKS = 128
const MAX_ACTIVE_DELIVERIES = 16
const queue: DeliveryTask[] = []
let reserved = 0
let active = 0
const idleWaiters: Array<() => void> = []

function drain(): void {
  while (active < MAX_ACTIVE_DELIVERIES && queue.length) {
    const task = queue.shift()!
    active++
    void Promise.resolve().then(task).catch(() => {
      // The caller records a controlled outcome. Never log a code or SMTP payload.
    }).finally(() => {
      active--
      reserved--
      drain()
      if (!reserved) for (const resolve of idleWaiters.splice(0)) resolve()
    })
  }
}

/** Reserve before looking up the recipient, so capacity responses cannot reveal
 * whether that account exists. Work remains bounded when SMTP is unavailable. */
export function reserveVerificationDelivery(): { release(): void; run(task: DeliveryTask): void } | null {
  if (reserved >= MAX_DELIVERY_TASKS) return null
  reserved++
  let state: 'reserved' | 'running' | 'released' = 'reserved'
  return {
    release() {
      if (state !== 'reserved') return
      state = 'released'
      reserved--
      if (!reserved) for (const resolve of idleWaiters.splice(0)) resolve()
    },
    run(task) {
      if (state !== 'reserved') throw new Error('VERIFICATION_DELIVERY_ALREADY_USED')
      state = 'running'
      queue.push(task)
      drain()
    }
  }
}

export async function waitForVerificationDeliveries(): Promise<void> {
  if (!reserved) return
  await new Promise<void>(resolve => idleWaiters.push(resolve))
}
