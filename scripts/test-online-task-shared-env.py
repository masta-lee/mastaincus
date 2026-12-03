"""Check the exact atomic shared-env exception with real root file metadata."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
import shlex
if sys.platform=='linux':
    import grp
    import pwd

SOURCE=Path(__file__).resolve().parents[1]/'deploy/incudal-online-task.sh.example'
if not SOURCE.exists():SOURCE=Path(__file__).with_name('incudal-online-task.sh.example')
BODY=SOURCE.read_text()
MATCH=re.search(r'^verify_shared_env_alias\(\) \{\n.*?^\}',BODY,re.M|re.S)
if MATCH is None:raise AssertionError('SHARED_ENV_GUARD_MISSING')
FUNCTION=MATCH.group()
SCRIPT='set -Eeuo pipefail\nINSTALL_DIR="$1"\nRUN_GROUP="$2"\n'+FUNCTION+'\nverify_shared_env_alias "$3" "$4" "$5"\n'


class SourceContractTests(unittest.TestCase):
    def test_complete_seal_checks_still_precede_the_single_environment_exception(self):
        body=BODY[BODY.index('verify_manifest() {'):BODY.index('seal_release() {')]
        self.assertLess(body.index('cmp -s'),body.index('verify_shared_env_alias'))
        self.assertIn('LC_ALL=C sort -- "$manifest"',body)
        self.assertIn('LC_ALL=C sort -- "$link_manifest"',body)
        self.assertIn('sha256sum --check --strict --quiet "$manifest"',body)
        self.assertIn('[[ "$target" == "$app_dir/"* ]] || verify_shared_env_alias "$link" "$target" "$app_dir"',body)


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:1)()==0,'requires native Linux root metadata')
class NativeSharedEnvTests(unittest.TestCase):
    def setUp(self):
        self.scope=tempfile.TemporaryDirectory(prefix='incudal-shared-env-guard-',dir='/var/lib')
        self.root=Path(self.scope.name);self.root.chmod(0o700)
        self.install=self.root/'install';self.install.mkdir(mode=0o751)
        self.releases=self.install/'releases';self.releases.mkdir(mode=0o755)
        self.app=self.releases/'fixture';self.app.mkdir(mode=0o755)
        # The shipped fixed incudal identity is both the account and group.
        # Pre-install Ubuntu runners instead have nobody with group nogroup;
        # id -g requires the existing account name, not its group name.
        try:self.account=pwd.getpwnam('incudal')
        except KeyError:self.account=pwd.getpwuid(65534)
        self.group=grp.getgrgid(self.account.pw_gid)
        self.assertGreater(self.group.gr_gid,0)
        self.env=self.install/'.env';self.env.write_bytes(b'FIXTURE_ONLY=true\n')
        self.env.chmod(0o640);os.chown(self.env,0,self.group.gr_gid)
        self.alias=self.app/'.env';self.alias.symlink_to(self.env)

    def tearDown(self):
        self.scope.cleanup()

    def accepted(self,alias=None,target=None,app=None):
        alias=self.alias if alias is None else alias
        target=os.path.realpath(alias)if target is None else str(target)
        result=subprocess.run(['/bin/bash','-c',SCRIPT,'shared-env-guard',str(self.install),
            self.account.pw_name,str(alias),target,str(self.app if app is None else app)],
            capture_output=True,timeout=5,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        self.assertEqual(result.stdout,b'')
        return result.returncode==0

    def test_exact_root_owned_640_shared_environment_is_accepted_without_mutation(self):
        before=self.env.stat();body=self.env.read_bytes();link=os.readlink(self.alias)
        self.assertTrue(self.accepted())
        after=self.env.stat()
        self.assertEqual((before.st_ino,before.st_mode,before.st_uid,before.st_gid,before.st_mtime_ns,before.st_ctime_ns),
                         (after.st_ino,after.st_mode,after.st_uid,after.st_gid,after.st_mtime_ns,after.st_ctime_ns))
        self.assertEqual(self.env.read_bytes(),body);self.assertEqual(os.readlink(self.alias),link)

    def test_private_600_environment_is_also_accepted(self):
        self.env.chmod(0o600);self.assertTrue(self.accepted())

    def test_existing_fallback_account_primary_group_is_verified(self):
        self.account=pwd.getpwuid(65534);self.group=grp.getgrgid(self.account.pw_gid)
        self.assertGreater(self.group.gr_gid,0)
        os.chown(self.env,0,self.group.gr_gid)
        self.assertTrue(self.accepted())

    def test_unknown_account_cannot_authorize_a_shared_environment_group(self):
        account=self.account
        self.account=type('MissingAccount',(),{'pw_name':'incudal-shared-env-guard-absent'})()
        try:self.assertFalse(self.accepted())
        finally:self.account=account

    def test_relative_root_is_rejected_before_metadata_or_parent_walk(self):
        result=subprocess.run(['/bin/bash','-c',SCRIPT,'shared-env-guard','relative',
            self.account.pw_name,'relative/releases/fixture/.env','relative/.env','relative/releases/fixture'],
            capture_output=True,timeout=5,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        self.assertNotEqual(result.returncode,0);self.assertEqual(result.stdout,b'')

    def test_other_release_link_cannot_use_the_environment_exception(self):
        other=self.app/'library';other.symlink_to(self.env)
        self.assertFalse(self.accepted(alias=other))

    def test_environment_link_to_another_root_owned_file_is_rejected(self):
        other=self.root/'other.env';other.write_bytes(b'preserved fixture');other.chmod(0o640)
        os.chown(other,0,self.group.gr_gid);self.alias.unlink();self.alias.symlink_to(other)
        self.assertFalse(self.accepted());self.assertEqual(other.read_bytes(),b'preserved fixture')

    def test_shared_environment_symlink_is_rejected(self):
        other=self.root/'other.env';self.env.rename(other);self.env.symlink_to(other)
        self.assertFalse(self.accepted(target=self.env))

    def test_shared_environment_directory_is_rejected(self):
        self.env.unlink();self.env.mkdir(mode=0o640);os.chown(self.env,0,self.group.gr_gid)
        self.assertFalse(self.accepted())

    def test_shared_environment_hardlink_is_rejected(self):
        os.link(self.env,self.root/'second.env');self.assertFalse(self.accepted())

    def test_foreign_environment_owner_is_rejected(self):
        os.chown(self.env,65534,self.group.gr_gid);self.assertFalse(self.accepted())

    def test_other_environment_group_is_rejected(self):
        os.chown(self.env,0,0);self.assertFalse(self.accepted())

    def test_world_readable_or_writable_environment_is_rejected(self):
        for mode in (0o644,0o660,0o666):
            with self.subTest(mode=mode):self.env.chmod(mode);self.assertFalse(self.accepted())

    def test_foreign_link_owner_is_rejected(self):
        os.lchown(self.alias,65534,0);self.assertFalse(self.accepted())

    def test_writable_release_parent_is_rejected(self):
        self.releases.chmod(0o777);self.assertFalse(self.accepted())

    def test_foreign_release_parent_is_rejected(self):
        os.chown(self.releases,65534,0);self.assertFalse(self.accepted())

    def test_empty_or_oversize_environment_is_rejected(self):
        for body in (b'',b'#'*(1048576+1)):
            with self.subTest(bytes=len(body)):self.env.write_bytes(body);self.assertFalse(self.accepted())


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:1)()==0,'requires native GNU tools and private root fixtures')
class NativeLinkBatchTests(unittest.TestCase):
    def setUp(self):
        self.scope=tempfile.TemporaryDirectory(prefix='incudal-link-batch-',dir='/var/lib')
        self.root=Path(self.scope.name);self.root.chmod(0o700)
        self.app=self.root/'app';self.app.mkdir(mode=0o755)
        self.bin=self.root/'bin';self.bin.mkdir(mode=0o700)
        self.calls=self.root/'readlink.calls';self.failure=self.root/'readlink.failure'
        self.files=['alpha','beta','target with space\nline']
        for name in self.files:(self.app/name).write_bytes(b'original fixture')
        self.links=[f'link-{index:03}' for index in range(128)]+['space link','line\nbreak','back\\slash']
        for name in self.links:(self.app/name).symlink_to(self.files[-1] if name=='space link' else 'alpha')
        self.manifest=self.root/'manifest';self.link_manifest=self.root/'manifest.links'
        self.manifest.write_bytes(subprocess.check_output(['/usr/bin/sha256sum','--',*['./'+name for name in self.files]],cwd=self.app))
        functions={name:re.search(r'^'+name+r'\(\) \{\n.*?^\}',BODY,re.M|re.S).group() for name in ('static_files','static_links','link_entries','verify_manifest')}
        self.functions='\n'.join(functions.values())+'\n'+FUNCTION+'\n'
        self.old_links='while IFS= read -r -d "" link; do printf "%q -> %q\\n" "$link" "$(/usr/bin/readlink -- "$link")"; done < <(static_links | sort -z)\n'
        self.refresh_link_manifest()
        wrapper='#!/bin/sh\nprintf "call\\n" >> '+shlex.quote(str(self.calls))+'\n/usr/bin/readlink "$@"\nstatus=$?\n'
        wrapper+='if [ -f '+shlex.quote(str(self.failure))+' ]; then mode=$(cat '+shlex.quote(str(self.failure))+'); if [ "$mode" = all ] || [ "$mode" = "$1" ]; then exit 1; fi; fi\nexit "$status"\n'
        (self.bin/'readlink').write_text(wrapper);(self.bin/'readlink').chmod(0o755)

    def tearDown(self):self.scope.cleanup()

    def refresh_link_manifest(self):
        static=re.search(r'^static_links\(\) \{\n.*?^\}',BODY,re.M|re.S).group()
        self.link_manifest.write_bytes(subprocess.check_output(['/usr/bin/bash','-c','set -Eeuo pipefail\n'+static+'\n'+self.old_links],cwd=self.app,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'}))

    def checked(self):
        self.calls.write_bytes(b'')
        script='set -Eeuo pipefail\nINSTALL_DIR='+shlex.quote(str(self.root))+'\nRUN_GROUP=nobody\nMANIFEST_DIR='+shlex.quote(str(self.root))+'\n'
        script+='resolve_app_dir(){ printf "%s\\n" '+shlex.quote(str(self.app))+'; }\nmanifest_path(){ printf "%s\\n" '+shlex.quote(str(self.manifest))+'; }\n'
        result=subprocess.run(['/usr/bin/bash','-c',script+self.functions+'\nverify_manifest\n'],cwd=self.root,capture_output=True,timeout=12,
            env={'PATH':str(self.bin)+':/usr/bin:/bin','LC_ALL':'C'})
        return result.returncode,len(self.calls.read_text().splitlines())

    def test_original_serialized_links_and_full_file_hashes_use_two_tool_batches(self):
        before=(self.manifest.read_bytes(),self.link_manifest.read_bytes())
        code,calls=self.checked();self.assertEqual(code,0);self.assertEqual(calls,2)
        self.assertEqual(before,(self.manifest.read_bytes(),self.link_manifest.read_bytes()))

    def test_changed_file_extra_file_and_changed_raw_link_still_fail(self):
        (self.app/'alpha').write_bytes(b'tampered');self.assertNotEqual(self.checked()[0],0)
        (self.app/'alpha').write_bytes(b'original fixture')
        extra=self.app/'extra';extra.write_bytes(b'unknown');self.assertNotEqual(self.checked()[0],0);extra.unlink()
        link=self.app/self.links[0];link.unlink();link.symlink_to('beta');self.assertNotEqual(self.checked()[0],0)

    def test_external_and_broken_chain_fail_even_with_matching_link_records(self):
        link=self.app/self.links[0]
        for target in ('/etc/passwd','missing-parent/leaf'):
            link.unlink();link.symlink_to(target);self.refresh_link_manifest();self.assertNotEqual(self.checked()[0],0)

    def test_each_failed_producer_is_rejected_after_emitting_complete_records(self):
        for mode in ('all','-fz'):
            with self.subTest(mode=mode):
                self.failure.write_text(mode);self.assertNotEqual(self.checked()[0],0)

    def test_no_links_needs_no_readlink_process(self):
        for name in self.links:(self.app/name).unlink()
        self.link_manifest.write_bytes(b'');code,calls=self.checked();self.assertEqual(code,0);self.assertEqual(calls,0)

if __name__=='__main__':unittest.main()
