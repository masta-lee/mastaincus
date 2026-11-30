"""Real Linux POSIX owned-process tests; prepared only until Root reviews.

Creates only this process's synthetic Python children. No ns, NFT, SSH,
network, customer, service or database actions. No new VM is needed.
"""
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import types

OUT = Path(__file__).resolve().parent


def main():
    if sys.platform != 'linux':
        raise ValueError('B1_ACK_POSIX_LINUX_REQUIRED')
    source = OUT / 'native-ack-netns.py'
    raw = source.read_bytes()
    mod = types.ModuleType('ack_posix_owned_control'); mod.__file__ = str(source)
    exec(compile(raw, str(source), 'exec'), mod.__dict__)
    mod.enable_subreaper()
    passed = []
    def run(name, code, expected=None, seconds=0.4, ready=None, exit_code=None):
        start = len(mod.COMMAND_EVIDENCE)
        try:
            out, err, status, evidence = mod.bounded_execute([sys.executable, '-I', '-B', '-c', code], seconds)
        except ValueError as error:
            if str(error) != expected: raise
            evidence = mod.COMMAND_EVIDENCE[-1]
        else:
            if expected is not None or status != 0 or err: raise ValueError('B1_ACK_POSIX_EXPECTED_RESULT_MISSING')
        if len(mod.COMMAND_EVIDENCE) != start + 1 or evidence['cleanupCode'] is not None or evidence['settled'] is None:
            raise ValueError('B1_ACK_POSIX_GROUP_NOT_SETTLED')
        if not evidence['settled']['groupDescendantsDrained'] or evidence['stdoutBytes'] + evidence['stderrBytes'] > mod.LIMIT:
            raise ValueError('B1_ACK_POSIX_GROUP_OR_JOINT_LIMIT_FAILED')
        if evidence['primaryCode'] != expected or evidence['settled']['forcedOwnGroupCleanup'] is not (expected is not None):
            raise ValueError('B1_ACK_POSIX_EXPECTED_PRIMARY_AND_CLEANUP_MISSING')
        if ready is not None and (evidence['stdoutBytes'] != len(ready) or evidence['stdoutSha256'] != hashlib.sha256(ready).hexdigest() or evidence['stderrBytes'] != 0):
            raise ValueError('B1_ACK_POSIX_ACTUAL_READY_MARKER_MISSING')
        if exit_code is not None and evidence['settled']['exitCode'] != exit_code:
            raise ValueError('B1_ACK_POSIX_EXPECTED_KILL_OR_NATURAL_LEADER_EXIT_MISSING')
        if name == 'stdout-stderr-running-joint-four-mib-refused' and not (evidence['stdoutBytes'] > 0 and evidence['stderrBytes'] > 0):
            raise ValueError('B1_ACK_POSIX_BOTH_OUTPUT_STREAMS_NOT_OBSERVED')
        pid = evidence['identity']['pid']
        if mod.group_members(pid): raise ValueError('B1_ACK_POSIX_OWN_GROUP_REMAINS')
        passed.append({'name': name, 'evidence': evidence})
    run('immediate-exit-natural-zero', "print('synthetic-ready',flush=True)", seconds=2, ready=b'synthetic-ready\n', exit_code=0)
    ignore = "import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print('ready',flush=True);time.sleep(60)"
    run('ignores-term-no-descendants-kill-and-reap', ignore, 'B1_ACK_NS_NATIVE_COMMAND_DEADLINE', ready=b'ready\n', exit_code=-signal.SIGKILL)
    tree = "import os,signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);child=os.fork();print('owned-ready',flush=True);time.sleep(60)"
    run('ignores-term-with-descendant-all-killed-and-reaped', tree, 'B1_ACK_NS_NATIVE_COMMAND_DEADLINE', ready=b'owned-ready\nowned-ready\n', exit_code=-signal.SIGKILL)
    pipe = "import os,signal,time;pid=os.fork();\nif pid:os._exit(0)\nsignal.signal(signal.SIGTERM,signal.SIG_IGN);print('child-ready',flush=True);time.sleep(60)"
    run('leader-exit-descendant-holds-pipe-eof-deadline-cleanup', pipe, 'B1_ACK_NS_NATIVE_COMMAND_DEADLINE', ready=b'child-ready\n', exit_code=0)
    flood = "import os;data=b'x'*65536;\nwhile True:os.write(1,data);os.write(2,data)"
    run('stdout-stderr-running-joint-four-mib-refused', flood, 'B1_ACK_NS_COMMAND_OUTPUT_LIMIT', seconds=3)
    value = {'schema': 'b1-ack-real-posix-lifecycle-controls-v1', 'passed': len(passed), 'controls': passed,
        'sourceSha256': hashlib.sha256(raw).hexdigest(), 'newNamespaceCreated': False, 'nftOrSshExecuted': False,
        'serviceCustomerOrDatabaseTouched': False, 'originalProcessGroupsSignaled': False}
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    try: main()
    except BaseException as error:
        print(json.dumps({'passed': False, 'code': 'B1_ACK_REAL_POSIX_CONTROL_FAILED', 'errorClass': type(error).__name__,
                          'rawErrorOrLocalsPrinted': False, 'newNamespaceCreated': False, 'nftOrSshExecuted': False}))
        raise SystemExit(1) from None
