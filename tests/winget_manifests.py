#!/usr/bin/env python3
"""Exercise the WinGet archive generator without network access."""

import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from release_assets import ReleaseError, latest_verified_assets


GENERATOR = runpy.run_path(str(SCRIPTS / "winget-manifests.py"))
VERSION = "1.2.3"
BINARY = "koda-bom-windows-amd64.exe"
URL = f"https://github.com/jhny-kor/KODA-BOM-Kit/releases/download/v{VERSION}/{BINARY}"
SHA = "a1234b5678cdef00" * 4


class WinGetManifests(unittest.TestCase):
    def test_release_and_community_commands_explicitly_decode_utf8(self):
        # U+2010 contains a UTF-8 continuation byte that cp1252 cannot decode.
        description = "KODA BOM Kit \u2010 배포"
        release = {"body": description}
        requests = {
            "incomplete_results": False, "total_count": 1,
            "items": [{"title": f"Update: {GENERATOR['PACKAGE']} to {VERSION} ({description})"}],
        }

        def decode_gh(args, *, encoding="cp1252", **kwargs):
            payload = release if any(arg.endswith("/releases/latest") for arg in args) else requests
            return json.dumps(payload, ensure_ascii=False).encode("utf-8").decode(encoding)

        def missing_path(args, *, encoding="cp1252", **kwargs):
            diagnostic = description.encode("utf-8").decode(encoding)
            return subprocess.CompletedProcess(args, 1, "HTTP/2.0 404 Not Found\n", diagnostic)

        with (
            patch("subprocess.check_output", side_effect=decode_gh),
            patch("subprocess.run", side_effect=missing_path),
            patch("release_assets.verified_assets", return_value=(VERSION, {})) as verify_release,
        ):
            self.assertEqual(latest_verified_assets((BINARY,)), (VERSION, {}))
            self.assertEqual(verify_release.call_args.args[0]["body"], description)
            self.assertEqual(GENERATOR["community_status"](f"v{VERSION}"), "pending")

    def test_archive_is_reproducible_and_layout_matches_winget_repository(self):
        render = GENERATOR["archive_bytes"]
        content = render(VERSION, URL, SHA)
        self.assertEqual(content, render(VERSION, URL, SHA))
        package = GENERATOR["PACKAGE"]
        prefix = f"manifests/j/jhny-kor/KODA-BOM-Kit/{VERSION}/{package}"
        with ZipFile(io.BytesIO(content)) as archive:
            self.assertEqual(set(archive.namelist()), {
                f"{prefix}.yaml", f"{prefix}.installer.yaml", f"{prefix}.locale.en-US.yaml",
            })
            documents = {name: archive.read(name).decode("utf-8") for name in archive.namelist()}
        for document in documents.values():
            self.assertIn(f"PackageIdentifier: {package}\n", document)
            self.assertIn(f"PackageVersion: {VERSION}\n", document)
            self.assertIn("ManifestVersion: 1.28.0\n", document)
            self.assertTrue(document.startswith("# yaml-language-server:"))
        installer = documents[f"{prefix}.installer.yaml"]
        self.assertIn("InstallerType: portable\nCommands:\n- koda-bom\n", installer)
        self.assertIn(f"  InstallerUrl: {URL}\n", installer)
        self.assertIn(f"  InstallerSha256: {SHA.upper()}\n", installer)
        self.assertIn("- Architecture: x64\n", installer)
        self.assertIn("License: Apache-2.0\n", documents[f"{prefix}.locale.en-US.yaml"])

    def test_repeated_writes_accept_only_identical_archive_bytes(self):
        render = GENERATOR["archive_bytes"]
        write = GENERATOR["write_archive"]
        verify = GENERATOR["verify_archive"]
        content = render(VERSION, URL, SHA)
        different = render("1.2.4", URL.replace("v1.2.3", "v1.2.4"), SHA)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            path = write(output, content)
            self.assertEqual(path.name, "KODA-BOM-Kit-winget.zip")
            self.assertEqual(path, write(output, content))
            verify(path, content)
            with self.assertRaisesRegex(ReleaseError, "does not match"):
                write(output, different)
            with self.assertRaisesRegex(ReleaseError, "does not match"):
                verify(path, different)
            self.assertEqual(path.read_bytes(), content)


if __name__ == "__main__":
    unittest.main()
