#!/usr/bin/env python3
"""Bounded default-only SSH admission repair before a new host is installed."""
import glob
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

SSH = Path('/etc/ssh')
CONFIG = SSH / 'sshd_config'
SSHD = '/usr/sbin/sshd'
MARKER = b'# Incudal fresh-host SSH admission\nLoginGraceTime 30\n'


class UnsupportedConfiguration(ValueError):
    pass


def trusted_directory(path):
    for parent in [path, *path.parents]:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('untrusted directory')


def read_file(path):
    trusted_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > 1048576:
            raise ValueError('untrusted file')
        data = os.read(fd, 1048577)
        current = path.lstat()
        if len(data) != info.st_size or (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('file changed')
        return data, info
    finally:
        os.close(fd)


def configuration():
    snapshots, custom = {}, False

    def visit(path, depth):
        nonlocal custom
        if depth > 8 or len(snapshots) >= 64 or sum(len(row[0]) for row in snapshots.values()) > 2097152 or not path.is_relative_to(SSH):
            raise UnsupportedConfiguration('unbounded include')
        if path in snapshots:
            return
        data, info = read_file(path)
        snapshots[path] = (data, info)
        for line in data.decode('utf-8').splitlines():
            parts = shlex.split(line.replace('=', ' ', 1) if re.match(r'^\s*[A-Za-z]+\s*=', line) else line, comments=True)
            if not parts:
                continue
            if parts[0].lower() == 'logingracetime':
                custom = True
            if parts[0].lower() == 'include':
                for pattern in parts[1:]:
                    included = Path(pattern)
                    if not included.is_absolute():
                        included = SSH / included
                    if '..' in included.parts or not included.is_relative_to(SSH):
                        raise UnsupportedConfiguration('external include')
                    for name in sorted(glob.glob(str(included))):
                        visit(Path(name), depth + 1)
    visit(CONFIG, 0)
    return snapshots, custom


def effective(path=CONFIG):
    result = subprocess.run([SSHD, '-T', '-f', str(path)], capture_output=True, timeout=5, check=True)
    rows = []
    for line in result.stdout.decode('utf-8').splitlines():
        key, separator, value = line.partition(' ')
        rows.append(key.lower() + separator + value)
    return sorted(rows)


def validate(path):
    subprocess.run([SSHD, '-t', '-f', str(path)], capture_output=True, timeout=5, check=True)


def listener():
    data, _ = read_file(Path('/run/sshd.pid'))
    text = data.decode('ascii').strip()
    if not text.isdigit() or int(text) <= 1:
        raise ValueError('invalid listener')
    pid = int(text)
    running = Path('/proc') / str(pid)
    if os.readlink(running / 'exe') != SSHD or ((running / 'exe').stat().st_dev, (running / 'exe').stat().st_ino) != (Path(SSHD).stat().st_dev, Path(SSHD).stat().st_ino):
        raise ValueError('listener binary differs')
    if ((running / 'root').stat().st_dev, (running / 'root').stat().st_ino) != (Path('/').stat().st_dev, Path('/').stat().st_ino) or os.readlink(running / 'ns/pid') != os.readlink('/proc/self/ns/pid'):
        raise ValueError('listener namespace differs')
    return pid


def reload_listener(pid):
    if listener() != pid:
        raise ValueError('listener changed')
    os.kill(pid, signal.SIGHUP)
    deadline = time.monotonic() + 3
    previous, stable = None, 0
    while time.monotonic() < deadline:
        time.sleep(0.1)
        try:
            current = listener()
            # A daemonized OpenSSH HUP may fork a replacement listener. The
            # root-owned PID file, installed binary and original namespaces
            # remain mandatory; only our already validated HUP may follow it.
            stable = stable + 1 if current == previous else 1
            previous = current
            if stable >= 3:
                return current
        except (OSError, ValueError):
            previous, stable = None, 0
    raise ValueError('listener unavailable')


def stage(data, info):
    fd, name = tempfile.mkstemp(prefix='.incudal-ssh-admission-', dir=SSH)
    try:
        os.fchmod(fd, stat.S_IMODE(info.st_mode))
        os.fchown(fd, info.st_uid, info.st_gid)
        with os.fdopen(fd, 'wb') as output:
            fd = -1
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        return Path(name)
    except BaseException:
        if fd != -1:
            os.close(fd)
        Path(name).unlink(missing_ok=True)
        raise


def unchanged(snapshots, except_config=False):
    for path, (data, info) in snapshots.items():
        if except_config and path == CONFIG:
            continue
        current, metadata = read_file(path)
        if current != data or (metadata.st_dev, metadata.st_ino, metadata.st_mtime_ns, metadata.st_mode, metadata.st_uid, metadata.st_gid) != (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_mode, info.st_uid, info.st_gid):
            raise ValueError('configuration changed')


def repair_default():
    try:
        snapshots, custom = configuration()
    except UnsupportedConfiguration:
        return 'preserved'
    original, info = snapshots[CONFIG]
    if custom:
        # A prior interrupted default repair can safely finish its validated
        # reload. Every other explicit administrator value remains untouched.
        if original.startswith(MARKER):
            validate(CONFIG)
            if 'logingracetime 30' not in effective():
                raise ValueError('owned setting differs')
            reload_listener(listener())
            return 'ready'
        return 'preserved'
    opts = Path('/etc/conf.d/sshd')
    if opts.exists():
        data, _ = read_file(opts)
        for line in data.decode('utf-8').splitlines():
            if re.match(r'^\s*(?:SSHD_OPTS|sshd_opts)\s*=', line):
                value = shlex.split(line.split('=', 1)[1], comments=True)
                if value not in [[], ['']]:
                    return 'preserved'
    baseline = effective()
    if baseline.count('logingracetime 120') != 1:
        return 'preserved'
    pid = listener()
    candidate = MARKER + original
    temporary = stage(candidate, info)
    installed = False
    try:
        validate(temporary)
        expected = sorted('logingracetime 30' if line == 'logingracetime 120' else line for line in baseline)
        if effective(temporary) != expected:
            raise ValueError('unexpected policy change')
        unchanged(snapshots)
        if listener() != pid:
            raise ValueError('listener changed')
        os.replace(temporary, CONFIG)
        installed = True
        unchanged(snapshots, True)
        reload_listener(pid)
        validate(CONFIG)
        if effective() != expected:
            raise ValueError('effective policy differs')
        return 'ready'
    except BaseException:
        if installed:
            current, _ = read_file(CONFIG)
            if current != candidate:
                raise ValueError('concurrent configuration change')
            restore = stage(original, info)
            try:
                validate(restore)
                os.replace(restore, CONFIG)
                # The first owned HUP may already have replaced its daemon.
                # Revalidate the live listener before restoring the old policy.
                reload_listener(listener())
                if effective() != baseline:
                    raise ValueError('rollback verification failed')
            finally:
                restore.unlink(missing_ok=True)
        raise
    finally:
        temporary.unlink(missing_ok=True)


def main(node_id):
    if os.geteuid() != 0 or str(uuid.UUID(node_id)) != node_id:
        raise ValueError('invalid authority')
    identity, _ = read_file(Path('/etc/incudal-onboarding-id'))
    if identity.decode('ascii').strip() != node_id:
        raise ValueError('original identity differs')
    release = Path('/etc/os-release').read_text()
    if not re.search(r'^ID=[\"\x27]?alpine[\"\x27]?$', release, re.M):
        return 'preserved'
    directory = Path('/root/.incudal-onboarding') / node_id
    trusted_directory(directory)
    # Package/installer/maintenance replay never grants SSH-policy authority.
    if any(path.exists() or path.is_symlink() for path in [directory / 'install.phase', directory / 'install.exit',
        Path('/var/lib/incus'), Path('/var/lib/lxd'), Path('/etc/wireguard/incudal-mgmt.conf')]):
        return 'preserved'
    return repair_default()


if __name__ == '__main__':
    try:
        print('INCUDAL_SSH_ADMISSION:' + main(sys.argv[1]))
    except Exception:
        print('INCUDAL_ERROR:HOST_SSH_ADMISSION_PENDING')
        sys.exit(1)
