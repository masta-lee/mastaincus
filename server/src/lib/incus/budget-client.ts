import type { IncusClient, IncusRequestConditions } from './incus-client.js'
import type { OperationBudget } from '../operation-budget.js'

/** Keep the original transport, identity and subclass mutation gates. */
export function budgetIncusClient(client: IncusClient, budget: OperationBudget): IncusClient {
  const dispatch = client.request
  const read = client.readFile
  return Object.assign(Object.create(client), {
    request: function(this: IncusClient, method: string, path: string, body: unknown = null, timeout = 120000, signal?: AbortSignal, conditions?: IncusRequestConditions) {
      const remaining = budget.remaining()
      return dispatch.call(this, method, path, body, Math.min(timeout, remaining), signal ? AbortSignal.any([budget.signal, signal]) : budget.signal, conditions)
    },
    readFile: function(this: IncusClient, path: string, signal?: AbortSignal) {
      budget.remaining()
      return read.call(this, path, signal ? AbortSignal.any([budget.signal, signal]) : budget.signal)
    }
  }) as IncusClient
}
