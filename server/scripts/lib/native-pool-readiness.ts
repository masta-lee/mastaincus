// Disposable native fixture only. The product's empty-pool and operation gates
// run on every attempt; no guest, operation or stored status is cleared here.
import { performance } from 'node:perf_hooks'

export async function waitForNativePoolPreparation(
  prepare: () => Promise<boolean>,
  now: () => number = () => performance.now(),
  sleep: (milliseconds: number) => Promise<void> = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds)),
): Promise<true> {
  const start = now()
  if (!Number.isFinite(start) || start < 0) throw Error('NATIVE_POOL_PREPARATION_TIMEOUT')
  const deadline = start + 90_000 // the original pool preparation window
  let previous = start
  const remaining = () => {
    const current = now()
    const value = deadline - current
    if (!Number.isFinite(current) || current < previous || !Number.isFinite(value) || value <= 0) {
      throw Error('NATIVE_POOL_PREPARATION_TIMEOUT')
    }
    previous = current
    return value
  }
  for (;;) {
    remaining()
    try {
      const prepared = await prepare()
      remaining() // a late successful return does not extend the window
      if (prepared === true) return true
      if (prepared !== false) throw Error('NATIVE_POOL_PREPARATION_RESULT_INVALID')
    } catch (error) {
      if (!(error instanceof Error) || error.message !== 'POOL_DISK_OPERATIONS_PENDING') throw error
    }
    await sleep(Math.min(1000, remaining()))
  }
}
