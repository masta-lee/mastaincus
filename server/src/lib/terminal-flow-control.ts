import type { WebSocket } from 'ws'

export interface TerminalFlowBudget { bytes: number; messages: number; maxBytes: number; maxMessages: number }
export function createTerminalFlowBudget(maxBytes = 64 * 1024 * 1024, maxMessages = 4096): TerminalFlowBudget {
  return { bytes: 0, messages: 0, maxBytes, maxMessages }
}
const sharedBudget = createTerminalFlowBudget()
const pauseOwners = new WeakMap<WebSocket, number>()
export interface TerminalRelay { forward(data: Buffer | string): boolean; dispose(): void }
export interface TerminalRelayOptions {
  highWatermarkBytes?: number
  lowWatermarkBytes?: number
  maxBufferedBytes?: number
  maxPendingMessages?: number
  drainTimeoutMs?: number
  budget?: TerminalFlowBudget
}

/** Queue ownership persists until send callback or actual destination close.
 * Merely closing/discarding a session is not evidence that buffered data freed.
 */
export function createTerminalRelay(source: WebSocket, destination: WebSocket, failed: (reason: string) => void, options: TerminalRelayOptions = {}): TerminalRelay {
  const high = options.highWatermarkBytes ?? 1024 * 1024
  const low = options.lowWatermarkBytes ?? 256 * 1024
  const maximum = options.maxBufferedBytes ?? 16 * 1024 * 1024
  const maxMessages = options.maxPendingMessages ?? 1024
  const timeout = options.drainTimeoutMs ?? 5000
  const budget = options.budget ?? sharedBudget
  if (![low, high, maximum, maxMessages, timeout, budget.maxBytes, budget.maxMessages].every(Number.isFinite) ||
    !(low >= 0 && high > low && maximum >= high && maxMessages > 0 && timeout > 0 && budget.maxBytes > 0 && budget.maxMessages > 0)) throw new Error('TERMINAL_FLOW_LIMIT_INVALID')
  const pending = new Set<{ bytes: number; released: boolean }>()
  let pendingBytes = 0, paused = false, stopped = false
  let timer: ReturnType<typeof setTimeout> | undefined

  function release(packet: { bytes: number; released: boolean }) {
    if (packet.released) return
    packet.released = true
    pending.delete(packet)
    pendingBytes -= packet.bytes
    budget.bytes -= packet.bytes
    budget.messages--
    if (stopped && !pending.size) destination.off('close', destinationClosed)
  }
  function destinationClosed() {
    for (const packet of [...pending]) release(packet)
    dispose()
  }
  function resume() {
    clearTimeout(timer); timer = undefined
    if (!paused) return
    paused = false
    const remaining = (pauseOwners.get(source) ?? 1) - 1
    if (remaining > 0) pauseOwners.set(source, remaining)
    else {
      pauseOwners.delete(source)
      if (source.readyState === source.OPEN) {
        try { source.resume() } catch { /* A closed source needs no resumption. */ }
      }
    }
  }
  function dispose() {
    stopped = true
    source.off('close', sourceClosed)
    resume()
    // Reattach even on a repeated disposal: application cleanup may have
    // removed listeners from the old Incus socket during a reconnect.
    destination.off('close', destinationClosed)
    if (pending.size) {
      if (destination.readyState === destination.CLOSED) destinationClosed()
      else destination.once('close', destinationClosed)
    }
  }
  function sourceClosed() { dispose() }
  function fail(reason: string, terminate = true) {
    if (stopped) return
    dispose()
    try { failed(reason) }
    finally {
      // Restore accounting listeners after any application socket cleanup.
      dispose()
      if (terminate) {
        try { source.terminate() } catch { /* Only this relay's owned socket. */ }
        try { destination.terminate() } catch { /* Close callbacks retain accounting. */ }
      }
    }
  }
  function checkDrain() {
    if (stopped) return
    if (paused && pendingBytes <= low && destination.bufferedAmount <= low) { resume(); return }
    if (!paused && (pendingBytes >= high || destination.bufferedAmount >= high)) {
      try {
        const owners = pauseOwners.get(source) ?? 0
        if (!owners) source.pause()
        pauseOwners.set(source, owners + 1)
        paused = true
      } catch { fail('Terminal backpressure unavailable'); return }
      timer = setTimeout(() => {
        if (pendingBytes <= low && destination.bufferedAmount <= low) resume()
        else fail('Terminal output drain timeout')
      }, timeout)
      timer.unref()
    }
  }
  source.once('close', sourceClosed)
  destination.once('close', destinationClosed)
  return {
    dispose,
    forward(data) {
      if (stopped || destination.readyState !== destination.OPEN) return false
      const bytes = typeof data === 'string' ? Buffer.byteLength(data) : data.length
      if (bytes + destination.bufferedAmount > maximum || bytes + pendingBytes > maximum || pending.size >= maxMessages ||
        budget.bytes + bytes > budget.maxBytes || budget.messages >= budget.maxMessages) {
        fail('Terminal buffer capacity exceeded')
        return false
      }
      const packet = { bytes, released: false }
      pending.add(packet); pendingBytes += bytes; budget.bytes += bytes; budget.messages++
      try {
        destination.send(data, error => {
          release(packet)
          if (error && !stopped) fail('Terminal data send failed', false)
          else checkDrain()
        })
      } catch {
        release(packet)
        fail('Terminal data send failed', false)
        return false
      }
      checkDrain()
      return true
    }
  }
}

export function terminalBufferUsage() { return { bytes: sharedBudget.bytes, messages: sharedBudget.messages } }
