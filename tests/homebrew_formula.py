#!/usr/bin/env python3
"""Check formula rendering and stable-release verification without network access."""

import hashlib
from pathlib import Path
import runpy
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from release_assets import REPOSITORY_URL, ReleaseError, verified_assets


GENERATOR = runpy.run_path(str(SCRIPTS / "homebrew-formula.py"))
NAMES = GENERATOR["ASSET_NAMES"]


def fixture(version="1.2.3"):
    tag = f"v{version}"
    release = {
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "html_url": f"{REPOSITORY_URL}/releases/tag/{tag}",
        "assets": [],
    }
    sidecars = {}
    for name in NAMES:
        url = f"{REPOSITORY_URL}/releases/download/{tag}/{name}"
        digest = hashlib.sha256(name.encode()).hexdigest()
        content = f"{digest}  {name}\n".encode()
        sidecars[f"{url}.sha256"] = content
        for asset_name, digest in ((name, digest), (f"{name}.sha256", hashlib.sha256(content).hexdigest())):
            release["assets"].append({
                "name": asset_name,
                "state": "uploaded",
                "browser_download_url": f"{REPOSITORY_URL}/releases/download/{tag}/{asset_name}",
                "digest": f"sha256:{digest}",
            })
    return release, sidecars


class HomebrewFormula(unittest.TestCase):
    def test_four_verified_assets_render_with_a_version_smoke_test(self):
        release, sidecars = fixture()
        version, assets = verified_assets(release, NAMES, sidecars.__getitem__)
        text = GENERATOR["formula"](version, assets)
        self.assertIn('version "1.2.3"', text)
        self.assertIn('license "Apache-2.0"', text)
        self.assertIn('bin.install File.basename(stable.url) => "koda-bom"', text)
        self.assertIn("test do", text)
        self.assertIn("shell_output", text)
        for url, digest in assets.values():
            self.assertIn(f'url "{url}", using: :nounzip', text)
            self.assertIn(f'sha256 "{digest}"', text)

    def test_rejects_invalid_or_missing_release_assets(self):
        for change in ("draft", "prerelease", "tag", "url", "missing", "duplicate", "digest", "checksum"):
            with self.subTest(change=change):
                release, sidecars = fixture()
                if change in ("draft", "prerelease"):
                    release[change] = True
                elif change == "tag":
                    release["tag_name"] = "v1.2.3-rc.1"
                elif change == "url":
                    release["assets"][0]["browser_download_url"] = "https://example.com/binary"
                elif change == "missing":
                    release["assets"].pop()
                elif change == "duplicate":
                    release["assets"].append(release["assets"][0].copy())
                elif change == "digest":
                    release["assets"][0]["digest"] = "sha256:" + "0" * 64
                elif change == "checksum":
                    first = next(iter(sidecars))
                    sidecars[first] += b" "
                with self.assertRaises(ReleaseError):
                    verified_assets(release, NAMES, sidecars.__getitem__)

    def test_formula_updates_monotonically_and_protects_published_hashes(self):
        def resolve(version):
            release, sidecars = fixture(version)
            return verified_assets(release, NAMES, sidecars.__getitem__)

        update = GENERATOR["update_formula"]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "Formula" / "koda-bom.rb"
            update(output, *resolve("1.9.0"))
            update(output, *resolve("1.10.0"))
            original = output.read_bytes()
            original_ns = output.stat().st_mtime_ns
            update(output, *resolve("1.10.0"))
            self.assertEqual(output.stat().st_mtime_ns, original_ns)
            with self.assertRaisesRegex(ReleaseError, "downgrade"):
                update(output, *resolve("1.9.0"))
            version, assets = resolve("1.10.0")
            assets[NAMES[0]] = (assets[NAMES[0]][0], "0" * 64)
            with self.assertRaisesRegex(ReleaseError, "assets changed"):
                update(output, version, assets)
            self.assertEqual(output.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
