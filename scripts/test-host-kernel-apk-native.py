#!/usr/bin/env python3
"""Real APK drift proof in a disposable Alpine container, with synthetic kernel identity.

Only signed indexes/packages are downloaded. No package installation, kernel,
service or guest action is performed after the initial inventory snapshot.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


def main():
    assert os.name == 'posix' and os.geteuid() == 0
    assert os.environ.get('INCUDAL_KERNEL_APK_RECONCILIATION_TEST') == 'disposable'
    assert Path('/.dockerenv').is_file(), 'requires a disposable Docker container'
    for path in ['/opt/incudal', '/etc/incudal-onboarding-id', '/var/lib/incudal-hardening', '/var/lib/incus/database']:
        assert not Path(path).exists(), 'existing enrollment, kernel journal or guest database is forbidden'
    fixture = Path('/fixture')
    kernel = {'__name__': 'incudal_native_kernel_fixture'}
    exec(compile((fixture / 'host-kernel-maintenance.py').read_text(), 'incudal_native_kernel_fixture', 'exec'), kernel)
    spec = importlib.util.spec_from_file_location('incudal_native_reconciliation', fixture / 'host-kernel-reconciliation.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    current = kernel['installed_packages']()
    packages = ('libseccomp', 'sqlite-libs', 'xz', 'xz-libs', *sorted(module.PYTHON))
    package = 'libseccomp'
    version = current[package]
    previous_versions = {name: current[name].split('.')[0] + '.0.0-r0' for name in packages}
    assert all(current[name] == '3.14.11-r0' for name in module.PYTHON), 'native Python tuple requires a reviewed release'
    previous_versions.update({name: '3.14.10-r2' for name in module.PYTHON})
    previous_versions['python3-ndbm'] = '3.14.10-r3'
    assert current['gdbm'] == '1.26-r0'
    previous = previous_versions[package]
    assert version != previous
    architecture = os.uname().machine
    assert architecture in {'x86_64', 'aarch64'}
    uuid = '00000000-0000-4000-8000-000000000001'
    identity = {'nodeId': uuid, 'requestId': uuid, 'identityHash': 'a' * 64, 'bootId': uuid,
                'recipe': 'alpine-kernel-patch-v1', 'architecture': architecture, 'expectedPlanHash': 'b' * 64}
    branch = '.'.join(Path('/etc/alpine-release').read_text().strip().split('.')[:2])
    assert branch == '3.24'
    state = {'identity': identity, 'phase': 'reboot-intent', 'prepareHash': 'c' * 64, 'plan': {'branch': branch},
             'transaction': {'expectedInstalled': {**current, **previous_versions}, 'candidateArtifacts': {}, 'candidateModules': {}}}
    original_state = module.encoded(state)
    with tempfile.TemporaryDirectory(prefix='incudal-kernel-apk-native-', dir='/root') as scratch:
        root = Path(scratch)
        kernel['ROOT'] = root
        kernel['run_directory'] = lambda _: root
        record = root / 'synthetic-original-journal.json'
        kernel['atomic'](record, original_state)
        original_record = kernel['file_proof'](record, private=True)
        request = {**identity, 'action': 'reconcile', 'prepareHash': state['prepareHash'], 'customers': [],
                   'expiresAt': int(time.time() * 1000) + 59000}
        proof_hash = module.prove_package_drift(kernel, state, request, current)
        directory = root / ('reconcile-' + hashlib.sha256(module.encoded(current)).hexdigest())
        proof = json.loads(kernel['read'](directory / ('proof-' + proof_hash + '.json'), private=True, limit=module.MAX_PROOF))
        assert proof['identity'] == identity and proof['originalPrepareHash'] == state['prepareHash']
        assert set(proof['packages']) == set(packages)
        for name in packages:
            assert proof['packages'][name]['after'] == current[name] and proof['packages'][name]['before'] == previous_versions[name]
        assert all(proof['packages'][name]['manifest'] == {} for name in module.PYTHON_META)
        archive = directory / 'cache' / (package + '-' + version + '.apk')
        base = kernel['package_base'](directory)
        # The exact old production expression must fail in native APK, while
        # the production bare-name fetch above retained the signed exact version.
        negative = root / 'old-fetch'
        negative.mkdir(mode=0o700)
        (negative / 'cache').mkdir(mode=0o700)
        kernel['atomic'](negative / 'repositories', kernel['read'](directory / 'repositories', private=True))
        for index in (directory / 'cache').glob('APKINDEX.*.tar.gz'):
            copy = negative / 'cache' / index.name
            shutil.copyfile(index, copy)
            copy.chmod(0o600)
        old = subprocess.run([*kernel['package_base'](negative), 'fetch', '--output', str(negative / 'cache'), package + '=' + version],
                             capture_output=True, timeout=15)
        assert old.returncode != 0, 'old nonrecursive name=version expression unexpectedly succeeded'
        verified = subprocess.run([base[0], '--no-network', 'verify', str(archive)], capture_output=True, timeout=10)
        assert verified.returncode == 0, 'original native APK signature rejected'
        corrupted = root / 'corrupted.apk'
        payload = bytearray(kernel['read'](archive, private=True, limit=module.MAX_ARCHIVE))
        payload[-8] ^= 1
        kernel['atomic'](corrupted, payload)
        rejected = subprocess.run([base[0], '--no-network', 'verify', str(corrupted)], capture_output=True, timeout=10)
        assert rejected.returncode != 0, 'corrupted native archive signature accepted'
        for requested_version, requested_arch in [(previous, architecture), (version, 'aarch64' if architecture == 'x86_64' else 'x86_64')]:
            try:
                module.package_manifest(kernel, archive, package, requested_version, requested_arch)
            except ValueError:
                pass
            else:
                raise AssertionError('signed package with wrong version or architecture accepted')
        metadata = directory / 'cache' / 'pyc-3.14.11-r0.apk'
        metadata_verified = subprocess.run([base[0], '--no-network', 'verify', str(metadata)], capture_output=True, timeout=10)
        assert metadata_verified.returncode == 0
        metadata_payload = bytearray(kernel['read'](metadata, private=True, limit=module.MAX_ARCHIVE))
        metadata_payload[-8] ^= 1
        invalid_metadata = root / 'corrupted-metadata.apk'
        kernel['atomic'](invalid_metadata, metadata_payload)
        metadata_rejected = subprocess.run([base[0], '--no-network', 'verify', str(invalid_metadata)], capture_output=True, timeout=10)
        assert metadata_rejected.returncode != 0, 'empty metadata still requires an intact native signature'
        module.verify_manifest(kernel, proof['packages'][package]['manifest'])
        assert kernel['installed_packages']() == current, 'proof changed installed packages'
        assert module.encoded(state) == original_state and kernel['file_proof'](record, private=True) == original_record
        assert not Path('/var/lib/incudal-hardening').exists() and not Path('/var/lib/incus/database').exists()
        print(json.dumps({'architecture': architecture, 'syntheticKernelContext': True, 'packages': {name: current[name] for name in packages},
                          'nativeDriftProof': True, 'oldExpressionExit': old.returncode, 'signatureVerified': True,
                          'corruptSignatureRejected': True, 'wrongVersionAndArchitectureRejected': True,
                          'reviewedPythonSplitAndEmptyMetadataVerified': True, 'corruptMetadataSignatureRejected': True,
                          'originalIdentityAndJournalPreserved': True, 'installedInventoryPreserved': True, 'proofHash': proof_hash}))


if __name__ == '__main__':
    main()
