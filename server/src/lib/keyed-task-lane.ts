import pLimit from 'p-limit'

/** Deduplicate before queue admission, not after execution starts. */
export class KeyedTaskLane<Key> {
  private readonly limit: ReturnType<typeof pLimit>
  private readonly tasks = new Map<Key, Promise<unknown>>()
  constructor(concurrency: number, private readonly stopped: () => boolean = () => false) {
    this.limit = pLimit(concurrency)
  }
  run<Value>(key: Key, action: () => Promise<Value>): Promise<Value | undefined> {
    if (this.stopped() || this.tasks.has(key)) return Promise.resolve(undefined)
    const task = this.limit(async () => this.stopped() ? undefined : action())
    this.tasks.set(key, task)
    return task.finally(() => { if (this.tasks.get(key) === task) this.tasks.delete(key) })
  }
  activity() { return { targets: this.tasks.size, active: this.limit.activeCount, pending: this.limit.pendingCount } }
  async drain() { while (this.tasks.size) await Promise.allSettled([...this.tasks.values()]) }
}
