// Test-only validation of native systemd execution records. A daemon-reload can
// reset ExecStartPost metadata while the same backend invocation keeps running.
const executionFields = ['pid', 'exitCode', 'exitStatus', 'startRealtimeUsec',
  'startMonotonicUsec', 'stopRealtimeUsec', 'stopMonotonicUsec']

function repositoryStartup(unit) {
  if (!Array.isArray(unit?.ExecStartPost)) return undefined
  const entries = unit.ExecStartPost.filter(entry => entry?.repositoryStartupExactCommand === true)
  return entries.length === 1 ? entries[0] : undefined
}

function activeInvocation(unit) {
  return unit?.ActiveState === 'active' && unit.SubState === 'running' && unit.Result === 'success' &&
    /^[a-f0-9]{32}$/.test(unit.InvocationID || '') && Number.isSafeInteger(unit.MainPID) && unit.MainPID > 0 &&
    Number.isSafeInteger(unit.ExecMainStartTimestampMonotonic) && unit.ExecMainStartTimestampMonotonic > 0 &&
    Number.isSafeInteger(unit.ActiveEnterTimestampMonotonic) &&
    unit.ActiveEnterTimestampMonotonic >= unit.ExecMainStartTimestampMonotonic
}

function sameProtectedFiles(before, after) {
  if (!Array.isArray(before) || !Array.isArray(after) || before.length !== after.length) return false
  return before.every((file, index) => {
    const other = after[index]
    return typeof file?.path === 'string' && file.path === other?.path &&
      /^[a-f0-9]{64}$/.test(file.sha256 || '') && file.sha256 === other.sha256 &&
      Number.isSafeInteger(file.bytes) && file.bytes > 0 && file.bytes === other.bytes &&
      file.uid === 0 && other.uid === 0 && file.gid === 0 && other.gid === 0 &&
      file.links === 1 && other.links === 1 && /^0o[0-7]{3}$/.test(file.mode || '') &&
      file.mode === other.mode && !(parseInt(file.mode.slice(2), 8) & 0o022)
  })
}

function sameNormalizer(before, after) {
  return before?.sha256 === after?.sha256 && /^[a-f0-9]{64}$/.test(after?.sha256 || '') &&
    Number.isSafeInteger(after.bytes) && after.bytes > 0 && before.bytes === after.bytes &&
    before.uid === 0 && after.uid === 0 && before.gid === 0 && after.gid === 0 &&
    before.links === 1 && after.links === 1 && before.mode === '0o755' && after.mode === '0o755'
}

export function hasCompletedRepositoryStartup(snapshot) {
  const unit = snapshot?.unit
  const entry = repositoryStartup(unit)
  if (!activeInvocation(unit) || !entry || entry.ignoreErrors !== false ||
      entry.source !== 'native-systemd-dbus-execution-tuple') return false
  return executionFields.every(field => Number.isSafeInteger(entry[field]) && entry[field] >= 0) &&
    entry.exitCode === 1 && entry.exitStatus === 0 && entry.pid > 0 &&
    entry.startRealtimeUsec > 0 && entry.stopRealtimeUsec > 0 &&
    entry.startMonotonicUsec >= unit.ExecMainStartTimestampMonotonic &&
    entry.stopMonotonicUsec >= entry.startMonotonicUsec &&
    entry.stopMonotonicUsec <= unit.ActiveEnterTimestampMonotonic
}

function completedWithClearedStart(unit) {
  const entry = repositoryStartup(unit)
  return activeInvocation(unit) && entry?.ignoreErrors === false &&
    entry.source === 'native-systemd-dbus-execution-tuple' &&
    executionFields.every(field => Number.isSafeInteger(entry[field]) && entry[field] >= 0) &&
    entry.startRealtimeUsec === 0 && entry.startMonotonicUsec === 0 &&
    entry.exitCode === 1 && entry.exitStatus === 0 && entry.pid > 0 && entry.stopRealtimeUsec > 0 &&
    entry.stopMonotonicUsec >= unit.ExecMainStartTimestampMonotonic &&
    entry.stopMonotonicUsec <= unit.ActiveEnterTimestampMonotonic
}

function observedCompletionAfterReload(sample, reports) {
  // A reload during ExecStartPost may erase only its start timestamps. The
  // surviving native successful exit is usable only with an earlier, stable
  // zero execution tuple from this same fresh invocation and a recorded reload
  // between those observations. A partial tuple alone still proves nothing.
  const unit = sample?.unit
  const entry = repositoryStartup(unit)
  const positive = value => Number.isSafeInteger(value) && value > 0
  if (sample?.stableInvocation !== true || !completedWithClearedStart(unit) ||
      !positive(sample.ordinal) || !positive(sample.realtimeMicroseconds) ||
      !positive(sample.monotonicNanoseconds) || sample.realtimeMicroseconds < entry.stopRealtimeUsec ||
      sample.monotonicNanoseconds < entry.stopMonotonicUsec * 1000 ||
      !Number.isSafeInteger(unit.NRestarts) || unit.NRestarts < 0) return false
  return reports.some(before => {
    const previous = before?.unit
    const reset = repositoryStartup(previous)
    if (before?.phase !== 'current-startup-observer-snapshot' || before.stableInvocation !== true ||
        !positive(before.ordinal) || before.ordinal >= sample.ordinal ||
        !positive(before.realtimeMicroseconds) || !positive(before.monotonicNanoseconds) ||
        before.monotonicNanoseconds >= unit.ExecMainStartTimestampMonotonic * 1000 ||
        previous?.ActiveState !== 'activating' || previous.SubState !== 'start-pre' || previous.Result !== 'success' ||
        previous.MainPID !== 0 || previous.ExecMainStartTimestampMonotonic !== 0 ||
        previous.InvocationID !== unit.InvocationID || previous.NRestarts !== unit.NRestarts ||
        !reset || reset.ignoreErrors !== false || reset.source !== 'native-systemd-dbus-execution-tuple' ||
        !executionFields.every(field => reset[field] === 0) ||
        !/^[a-f0-9]{64}$/.test(entry.argumentsSha256 || '') || reset.argumentsSha256 !== entry.argumentsSha256 ||
        !sameProtectedFiles(previous.FragmentPath, unit.FragmentPath) ||
        !sameProtectedFiles(previous.DropInPaths, unit.DropInPaths)) return false
    return reports.some(reload => reload?.phase === 'current-startup-observer-manager-reload' &&
      positive(reload.realtimeMicroseconds) && /^[a-f0-9]{64}$/.test(reload.messageSha256 || '') &&
      reload.realtimeMicroseconds >= before.realtimeMicroseconds &&
      reload.realtimeMicroseconds <= entry.stopRealtimeUsec)
  })
}

function recordedExitBeforeActivation(sample, unit, reports) {
  const observed = sample?.unit
  const entry = repositoryStartup(observed)
  const positive = value => Number.isSafeInteger(value) && value > 0
  if (sample?.stableInvocation !== true || observed?.ActiveState !== 'activating' ||
      observed.SubState !== 'start-post' || observed.Result !== 'success' ||
      !positive(sample.ordinal) || !positive(sample.realtimeMicroseconds) || !positive(sample.monotonicNanoseconds) ||
      !Number.isSafeInteger(unit.NRestarts) || unit.NRestarts < 0 || observed.NRestarts !== unit.NRestarts ||
      !entry || entry.ignoreErrors !== false || entry.source !== 'native-systemd-dbus-execution-tuple' ||
      !executionFields.every(field => Number.isSafeInteger(entry[field]) && entry[field] >= 0) ||
      entry.exitCode !== 1 || entry.exitStatus !== 0 || entry.pid <= 0 ||
      entry.startRealtimeUsec <= 0 || entry.stopRealtimeUsec <= 0 ||
      entry.startMonotonicUsec < unit.ExecMainStartTimestampMonotonic ||
      entry.stopMonotonicUsec < entry.startMonotonicUsec || entry.stopMonotonicUsec > unit.ActiveEnterTimestampMonotonic ||
      sample.realtimeMicroseconds < entry.stopRealtimeUsec || sample.monotonicNanoseconds < entry.stopMonotonicUsec * 1000) return false
  // Join the native successful exit to a later, stable active observation of
  // this exact invocation. The recorded reload must separate both reads; a
  // cleared tuple or a successful exit from a different backend proves nothing.
  return reports.some(after => {
    const active = after?.unit
    const reset = repositoryStartup(active)
    if (after?.phase !== 'current-startup-observer-snapshot' || after.stableInvocation !== true ||
        !positive(after.ordinal) || after.ordinal <= sample.ordinal ||
        !positive(after.realtimeMicroseconds) || !positive(after.monotonicNanoseconds) ||
        after.realtimeMicroseconds < sample.realtimeMicroseconds || after.monotonicNanoseconds < sample.monotonicNanoseconds ||
        !activeInvocation(active) || active.InvocationID !== unit.InvocationID || active.MainPID !== unit.MainPID ||
        active.ExecMainStartTimestampMonotonic !== unit.ExecMainStartTimestampMonotonic ||
        active.ActiveEnterTimestampMonotonic !== unit.ActiveEnterTimestampMonotonic || active.NRestarts !== unit.NRestarts ||
        !sameProtectedFiles(active.FragmentPath, unit.FragmentPath) || !sameProtectedFiles(active.DropInPaths, unit.DropInPaths) ||
        !reset || reset.ignoreErrors !== false || reset.source !== 'native-systemd-dbus-execution-tuple' ||
        reset.argumentsSha256 !== entry.argumentsSha256 || !executionFields.every(field => reset[field] === 0)) return false
    return reports.some(reload => reload?.phase === 'current-startup-observer-manager-reload' &&
      positive(reload.realtimeMicroseconds) && /^[a-f0-9]{64}$/.test(reload.messageSha256 || '') &&
      reload.realtimeMicroseconds >= sample.realtimeMicroseconds && reload.realtimeMicroseconds <= after.realtimeMicroseconds)
  })
}

export function hasRecordedRepositoryStartup(snapshot, reports) {
  const unit = snapshot?.unit
  const current = repositoryStartup(unit)
  const cleared = current && executionFields.every(field => current[field] === 0)
  const startCleared = completedWithClearedStart(unit)
  if (!activeInvocation(unit) || !current || current.ignoreErrors !== false ||
      current.source !== 'native-systemd-dbus-execution-tuple' ||
      !Array.isArray(unit.FragmentPath) || unit.FragmentPath.length !== 1 ||
      (!cleared && !startCleared) || !Array.isArray(reports) ||
      reports.length < 3 || reports.length > 512) return false
  const ready = reports[0]
  const finished = reports.at(-1)
  if (ready?.phase !== 'current-startup-observer-ready' || ready.readonly !== true ||
      finished?.phase !== 'current-startup-observer-finished' || finished.readonly !== true ||
      !sameNormalizer(ready.normalizer, snapshot.normalizer) ||
      !sameNormalizer(finished.normalizer, snapshot.normalizer)) return false
  const samples = reports.filter(report => report?.phase === 'current-startup-observer-snapshot')
  if (finished.snapshots !== samples.length) return false
  return samples.some(sample => {
    const observed = sample.unit
    const entry = repositoryStartup(observed)
    const beforeActivation = cleared && recordedExitBeforeActivation(sample, unit, reports)
    return sample.stableInvocation === true &&
      (hasCompletedRepositoryStartup(sample) || observedCompletionAfterReload(sample, reports) || beforeActivation) &&
      (cleared || executionFields.every(field => entry?.[field] === current[field])) &&
      observed.InvocationID === unit.InvocationID && observed.MainPID === unit.MainPID &&
      observed.ExecMainStartTimestampMonotonic === unit.ExecMainStartTimestampMonotonic &&
      (beforeActivation || observed.ActiveEnterTimestampMonotonic === unit.ActiveEnterTimestampMonotonic) &&
      sameProtectedFiles(observed.FragmentPath, unit.FragmentPath) &&
      sameProtectedFiles(observed.DropInPaths, unit.DropInPaths) &&
      /^[a-f0-9]{64}$/.test(entry.argumentsSha256 || '') && entry.argumentsSha256 === current.argumentsSha256
  })
}
