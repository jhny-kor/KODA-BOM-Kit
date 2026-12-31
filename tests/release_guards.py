#!/usr/bin/env python3
"""Check release tool selection and verifier startup without a target or Docker."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
QA_ENTRY_POINTS = (
    'scripts/finalize-release.py',
    'tests/check_binary.py',
    'tests/integration.py',
    'tests/docker_integration.py',
    'tests/directory_integration.py',
    'tests/livepatch_integration.py',
)


class ReleaseGuards(unittest.TestCase):
    def run_command(self, args, env=None):
        return subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True, timeout=20)

    def test_optimized_python_cannot_start_release_qa(self):
        for script in QA_ENTRY_POINTS:
            args = [str(ROOT / script), '--help']
            with self.subTest(script=script):
                normal_env = {name: value for name, value in os.environ.items() if name != 'PYTHONOPTIMIZE'}
                normal = self.run_command([sys.executable, *args], normal_env)
                self.assertEqual(normal.returncode, 0, normal.stderr)
                for flags, env in ((['-O'], normal_env), ([], {**normal_env, 'PYTHONOPTIMIZE': '1'})):
                    optimized = self.run_command([sys.executable, *flags, *args], env)
                    self.assertNotEqual(optimized.returncode, 0)
                    self.assertFalse(optimized.stdout)
                    self.assertIn('Python optimization', optimized.stderr)

    def test_alternate_go_requires_matching_trusted_digest(self):
        # The ordinary Python executable stands in for an unrelated absolute tool.
        cmd = [str(ROOT / 'scripts/build-release.sh')]
        env = {**os.environ, 'GO_BIN': sys.executable}
        for args, message in (
            ([], 'require a matching --go'),
            (['--go', sys.executable], 'require --go-sha256'),
            (['--go', sys.executable, '--go-sha256', '0' * 64], 'does not match'),
        ):
            with self.subTest(args=args):
                failed = self.run_command([*cmd, *args], env)
                self.assertEqual(failed.returncode, 2, failed.stderr)
                self.assertFalse(failed.stdout)
                self.assertIn(message, failed.stderr)


class ReleaseRetention(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        scripts = root / 'scripts'
        scripts.mkdir()
        for name in ('publish-release.sh', 'retain-latest-release.py'):
            shutil.copy2(ROOT / 'scripts' / name, scripts / name)
        self.publish = scripts / 'publish-release.sh'
        gh = root / 'gh'
        gh.write_text('#!/bin/sh\ncase "$1" in\n'
                      'release) exit "$EXIT_CODE" ;;\n'
                      'api) cat latest.json ;;\n'
                      '*) exit 2 ;;\nesac\n')
        gh.chmod(0o755)
        self.env = dict(os.environ, PATH=str(root) + os.pathsep + os.environ['PATH'], EXIT_CODE='0')
        self.dist = root / 'dist'
        self.releases = self.dist / 'releases'
        self.old = self.package('0.2.9')
        self.new = self.package('0.2.10')
        checksum = self.new.with_name(self.new.name + '.sha256')
        checksum.write_text(hashlib.sha256(self.new.read_bytes()).hexdigest() + '  ' + self.new.name + '\n')
        assets = [dict(name=f.name, state='uploaded', digest='sha256:' + hashlib.sha256(f.read_bytes()).hexdigest())
                  for f in (self.new, checksum)]
        (root / 'latest.json').write_text(json.dumps(dict(tag_name='v0.2.10', draft=False, prerelease=False, assets=assets)))

    def package(self, number):
        folder = self.releases / ('v' + number)
        folder.mkdir(parents=True)
        archive = folder / f'koda-bom-linux-amd64-{number}-20261231T123903Z-27d9b74ba491.tar.gz'
        archive.write_bytes(b'archive')
        return archive

    def publish_result(self, tag='v0.2.10'):
        return subprocess.run([self.publish, tag, '--latest'], env=self.env, capture_output=True, timeout=10)

    def test_success_preserves_newer_and_unrelated_files(self):
        future = self.package('0.3.0')
        keep = self.old.parent / 'notes.txt'
        keep.touch()
        module = self.dist / 'go.mod'
        module.touch()
        direct = self.dist / self.old.name
        direct.touch()
        link = self.releases / 'v0.1.0'
        link.symlink_to(self.new.parent)
        result = self.publish_result()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.old.exists() or direct.exists())
        for path in (self.new, future, keep, module, link):
            self.assertTrue(path.exists(), path)

    def test_failure_retains_previous_release(self):
        self.env['EXIT_CODE'] = '1'
        self.assertNotEqual(self.publish_result().returncode, 0)
        self.assertTrue(self.old.exists())
        self.env['EXIT_CODE'] = '0'
        self.assertNotEqual(self.publish_result('v0.2.11').returncode, 0)
        self.assertTrue(self.old.exists())
        self.new.write_bytes(b'corrupt')
        self.assertNotEqual(self.publish_result().returncode, 0)
        self.assertTrue(self.old.exists())


if __name__ == '__main__':
    unittest.main()
