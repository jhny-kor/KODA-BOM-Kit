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
        self.home = root / "home"
        self.home.mkdir(mode=0o700)
        self.env = {
            **os.environ,
            "HOME": str(self.home),
            "PATH": f'{command_dir}:{os.environ["PATH"]}',
            "KODA_TEST_RELEASE": str(self.release),
        }
        self.env.pop("ZDOTDIR", None)
        self.prefix = root / "prefix with spaces and 'quote'"
        self.target = self.prefix / "bin" / "koda-bom"
        self.private = self.prefix / "libexec" / "koda-bom"
        self.binary = self.private / "koda-bom" if platform.system() == "Darwin" else self.target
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
        self.assertEqual(self.binary.read_bytes(), b"first")
        self.assets(b"next")
        self.assertIn("--replace", self.install(success=False).stderr)
        self.assertEqual(self.binary.read_bytes(), b"first")
        self.install("--version", "v9.8.7", "--replace")
        self.assertEqual(self.binary.read_bytes(), b"next")
        self.install("--uninstall")
        self.assertFalse(self.target.exists())
        self.assertFalse(self.private.exists())
        self.install("--uninstall")

    def test_failed_validation_leaves_existing_installation(self):
        self.assets(b"first")
        self.install()
        self.assets(b"tampered", valid=False)
        self.assertIn("checksum mismatch", self.install("--replace", success=False).stderr)
        self.assertEqual(self.binary.read_bytes(), b"first")

    def test_configure_bash_and_zsh_and_preserve_user_edits(self):
        self.assets(b"test")
        login = self.home / ".bash_profile"
        login.write_bytes(b"# Existing profile with no final newline")
        bashrc = self.home / ".bashrc"
        bashrc.write_bytes(b"# Existing Bash configuration\n")
        zsh_directory = self.home / "zsh"
        zsh_directory.mkdir(mode=0o700)
        self.env["ZDOTDIR"] = str(zsh_directory)
        zshrc = zsh_directory / ".zshrc"
        zshrc.write_bytes(b"# Existing Zsh configuration\n\n")
        external = self.release / "untouched"
        external.write_bytes(b"# Symlink target\n")
        (zsh_directory / ".zprofile").symlink_to(external)
        originals = {p: p.read_bytes() for p in (login, bashrc, zshrc)}
        for profile in originals:
            profile.chmod(0o644)

        result = self.install()
        update = self.install("--replace")
        for profile in originals:
            self.assertEqual(profile.read_text().count("# >>> KODA BOM Kit PATH"), 1,
                             (profile, result.stderr, update.stderr))
        for shell, profile in (("bash", bashrc), ("zsh", zshrc)):
            if not any((Path(directory) / shell).is_file() for directory in self.env["PATH"].split(":")):
                continue
            run = subprocess.run(
                [shell, "-c", '. "$1"; . "$1"; command -v koda-bom; . "$2"; printf "%s\n" "$PATH"',
                 shell, str(profile), str(self.private / "unpath.sh")],
                env=self.env, text=True, capture_output=True, check=True, timeout=15,
            )
            self.assertEqual(run.stdout.splitlines(), [str(self.target), self.env["PATH"]])

        with login.open("ab") as stream:
            stream.write(b"# Added after installation\n")
        # An edited installer block becomes user content and is left intact.
        zshrc.write_bytes(zshrc.read_bytes().replace(b"    . ", b"    : # user edit\n    . "))
        edited_zshrc = zshrc.read_bytes()
        self.install("--uninstall")
        self.assertEqual(login.read_bytes(), originals[login] + b"\n# Added after installation\n")
        self.assertEqual(bashrc.read_bytes(), originals[bashrc])
        self.assertEqual(zshrc.read_bytes(), edited_zshrc)
        self.assertEqual(external.read_bytes(), b"# Symlink target\n")

    def test_current_shell_deactivation_leaves_preexisting_path_entry(self):
        self.assets(b"test")
        self.install()
        existing_path = f'{self.target.parent}:{self.env["PATH"]}'
        run = subprocess.run(
            ["bash", "-c", '. "$1"; . "$2"; printf "%s\n" "$PATH"',
             "bash", str(self.private / "path.sh"), str(self.private / "unpath.sh")],
            env={**self.env, "PATH": existing_path}, text=True, capture_output=True,
            check=True, timeout=15,
        )
        self.assertEqual(run.stdout.strip(), existing_path)

    @unittest.skipUnless(platform.system() == "Darwin", "macOS command wrapper")
    def test_macos_wrapper_uses_inventory_only_with_no_arguments(self):
        self.assets(b'#!/bin/sh\nprintf "%s\\n" "$@"\n')
        self.install()
        no_args = subprocess.check_output([self.target], text=True)
        self.assertEqual(no_args.splitlines(), ["platform-inventory", "--output-dir", "./bom-output"])
        args = subprocess.check_output([self.target, "version", "value with spaces"], text=True)
        self.assertEqual(args.splitlines(), ["version", "value with spaces"])

    def test_rejects_unrelated_regular_executable(self):
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(b"unrelated")
        self.install("--replace", success=False)
        self.install("--uninstall", success=False)
        self.assertEqual(self.target.read_bytes(), b"unrelated")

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
