#!/usr/bin/env python3
"""Exercise the Unix installer without contacting a GitHub release."""

import hashlib
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "install.sh"

MOCK_CURL = """#!/usr/bin/env python3
import os
from pathlib import Path
import sys

args = sys.argv[1:]
assert args[0] == "-q"
assert args[args.index("--proto") + 1] == "=https"
assert args[args.index("--proto-redir") + 1] == "=https"
repository = "https://github.com/jhny-kor/KODA-BOM-Kit"
url = args[-1]
if url == repository + "/releases/latest":
    print(repository + "/releases/tag/v9.8.7")
else:
    release = Path(os.environ["KODA_TEST_RELEASE"])
    name = url.removeprefix(repository + "/releases/download/v9.8.7/")
    assert "/" not in name
    Path(args[args.index("--output") + 1]).write_bytes((release / name).read_bytes())
"""


class UnixInstaller(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.release = root / "release"
        self.release.mkdir()
        command_dir = root / "commands"
        command_dir.mkdir()
        curl = command_dir / "curl"
        curl.write_text(MOCK_CURL)
        curl.chmod(0o755)
        self.env = {
            **os.environ,
            "PATH": f'{command_dir}:{os.environ["PATH"]}',
            "KODA_TEST_RELEASE": str(self.release),
        }
        self.prefix = root / "prefix with spaces"
        self.target = self.prefix / "bin" / "koda-bom"
        arch = {"x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}[platform.machine().lower()]
        self.asset = f"koda-bom-{platform.system().lower()}-{arch}"

    def assets(self, content, *, valid=True):
        digest = hashlib.sha256(content).hexdigest() if valid else "0" * 64
        (self.release / self.asset).write_bytes(content)
        (self.release / (self.asset + ".sha256")).write_text(f"{digest}  {self.asset}\n")

    def install(self, *options, success=True):
        result = subprocess.run(
            ["bash", str(INSTALLER), "--prefix", str(self.prefix), *options],
            env=self.env, text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode == 0, success, (result.stdout, result.stderr))
        self.assertEqual(list(self.target.parent.glob(".koda-bom-install.*")), [])
        return result

    def test_latest_and_replacement(self):
        # Text data stands in for the binary and cannot report a valid version if executed.
        self.assets(b"first")
        self.assertIn("v9.8.7", self.install().stdout)
        self.assertTrue(os.access(self.target, os.X_OK))
        self.assertEqual(self.target.read_bytes(), b"first")
        self.assets(b"next")
        self.assertIn("--replace", self.install(success=False).stderr)
        self.assertEqual(self.target.read_bytes(), b"first")
        self.install("--version", "v9.8.7", "--replace")
        self.assertEqual(self.target.read_bytes(), b"next")
        self.install("--uninstall")
        self.assertFalse(self.target.exists())
        self.install("--uninstall")

    def test_failed_validation_leaves_existing_installation(self):
        self.assets(b"first")
        self.install()
        self.assets(b"tampered", valid=False)
        self.assertIn("checksum mismatch", self.install("--replace", success=False).stderr)
        self.assertEqual(self.target.read_bytes(), b"first")

    def test_rejects_symlink(self):
        self.target.parent.mkdir(parents=True)
        unowned = self.release / "unowned"
        unowned.write_bytes(b"original")
        self.target.symlink_to(unowned)
        self.install("--replace", success=False)
        self.install("--uninstall", success=False)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(unowned.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
