import { Worker } from 'node:worker_threads'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'

const MAX_WORKERS = 2
const STARTUP_BUDGET_MS = 5000
const COMPUTE_BUDGET_MS = 1000
let activeWorkers = 0
const activeActors = new Set<number>()

export class AuditComputationError extends Error {
  constructor(public readonly code: string, public readonly statusCode = 503) {
    super(code)
    this.name = 'AuditComputationError'
  }
}

export type AuditWorkerTask = { kind: 'regex'; pattern: string } | { kind: 'analysis'; input: unknown }
export interface AuditWorkerOptions { actorId?: number; computeBudgetMs?: number; onReady?: () => void }

// Trusted code only. Patterns and guest data travel through structured clone,
// never interpolation into JavaScript. Workers cannot access panel credentials.
const workerSource = `
const { parentPort, workerData } = require('node:worker_threads');
(async () => {
  try {
    const loader = workerData.loaderUrl ? await import(workerData.loaderUrl) : null;
    const loadTs = loader && (loader.tsImport || loader.default && loader.default.tsImport);
    const module = loadTs ? await loadTs(workerData.moduleUrl, { parentURL: workerData.moduleUrl, tsconfig: false }) : await import(workerData.moduleUrl);
    parentPort.postMessage({ phase: 'ready' });
    let value;
    if (workerData.task.kind === 'regex') {
      module.validateAuditRegexSyntax(workerData.task.pattern);
      value = true;
    } else {
      const input = workerData.task.input;
      const result = module.analyzeAuditData(input);
      if (result.findings.length > 5000) {
        parentPort.postMessage({ phase: 'failure', code: 'AUDIT_COMPUTE_LIMIT' });
        return;
      }
      value = { result, processes: input.processes, startupItems: input.startupItems };
    }
    parentPort.postMessage({ phase: 'result', value });
  } catch (error) {
    parentPort.postMessage({ phase: 'failure', code: error && error.name === 'SyntaxError' ? 'AUDIT_REGEX_INVALID' : 'AUDIT_COMPUTE_FAILED' });
  }
})();`

export async function runAuditComputation<T>(moduleUrl: string, task: AuditWorkerTask, options: AuditWorkerOptions = {}): Promise<T> {
  const allowed = ['instance-audit.ts', 'instance-audit.js'].map(name => new URL(name, import.meta.url).href)
  if (!allowed.includes(moduleUrl)) throw new AuditComputationError('AUDIT_MODULE_REFUSED', 500)
  const actorId = options.actorId
  if (actorId !== undefined && (!Number.isSafeInteger(actorId) || actorId <= 0)) throw new AuditComputationError('AUDIT_ACTOR_INVALID', 400)
  if (activeWorkers >= MAX_WORKERS || actorId !== undefined && activeActors.has(actorId)) throw new AuditComputationError('AUDIT_COMPUTE_BUSY', 429)
  const budget = options.computeBudgetMs ?? COMPUTE_BUDGET_MS
  if (!Number.isFinite(budget) || budget <= 0 || budget > COMPUTE_BUDGET_MS) throw new AuditComputationError('AUDIT_BUDGET_INVALID', 400)
  activeWorkers++
  if (actorId !== undefined) activeActors.add(actorId)
  let worker: Worker | undefined, timer: ReturnType<typeof setTimeout> | undefined
  try {
    // Native production workers import compiled JS. Development/test workers
    // explicitly register the existing TS loader rather than inheriting hooks.
    const loaderUrl = moduleUrl.endsWith('.ts') ? pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href : null
    worker = new Worker(workerSource, {
      eval: true,
      workerData: { moduleUrl, task, loaderUrl },
      env: { NODE_ENV: process.env.NODE_ENV || 'test' },
      execArgv: process.execArgv.filter(arg => !arg.startsWith('--input-type')),
      resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 8, stackSizeMb: 2 }
    })
    const value = await new Promise<T>((resolve, reject) => {
      let answered = false, ready = false
      timer = setTimeout(() => reject(new AuditComputationError('AUDIT_WORKER_START_TIMEOUT')), STARTUP_BUDGET_MS)
      timer.unref()
      worker!.on('message', (message: { phase?: string; code?: string; value?: T }) => {
        if (message?.phase === 'ready' && !ready) {
          ready = true
          clearTimeout(timer)
          timer = setTimeout(() => reject(new AuditComputationError('AUDIT_COMPUTE_TIMEOUT')), budget)
          timer.unref()
          try { options.onReady?.() } catch { reject(new AuditComputationError('AUDIT_OBSERVER_FAILED', 500)) }
        } else if (message?.phase === 'result' && ready) {
          answered = true
          resolve(message.value as T)
        } else if (message?.phase === 'failure') {
          answered = true
          reject(new AuditComputationError(message.code === 'AUDIT_REGEX_INVALID' ? 'AUDIT_REGEX_INVALID' : message.code === 'AUDIT_COMPUTE_LIMIT' ? 'AUDIT_COMPUTE_LIMIT' : 'AUDIT_COMPUTE_FAILED', message.code === 'AUDIT_REGEX_INVALID' ? 400 : 503))
        }
      })
      worker!.once('error', () => reject(new AuditComputationError('AUDIT_COMPUTE_FAILED')))
      worker!.once('exit', () => { if (!answered) reject(new AuditComputationError('AUDIT_WORKER_EXITED')) })
    })
    return value
  } finally {
    clearTimeout(timer)
    // Do not release admission on a Promise.race timeout while computation runs.
    // A slot becomes reusable only once the actual worker has been terminated.
    if (worker) {
      try { await worker.terminate() }
      catch { throw new AuditComputationError('AUDIT_WORKER_STOP_FAILED', 503) }
    }
    activeWorkers--
    if (actorId !== undefined) activeActors.delete(actorId)
  }
}

export function auditWorkerActivity() { return { workers: activeWorkers, actors: activeActors.size } }
