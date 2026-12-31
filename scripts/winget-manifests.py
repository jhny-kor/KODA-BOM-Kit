#!/usr/bin/env python3
"""Generate or verify the WinGet archive for the latest official release."""

import argparse
import io
import json
from pathlib import Path
import re
import subprocess
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from release_assets import REPOSITORY_URL, VERSION_PATTERN, ReleaseError, latest_verified_assets


PACKAGE = "jhny-kor.KODA-BOM-Kit"
MANIFEST_ROOT = "manifests/j/jhny-kor/KODA-BOM-Kit"
SCHEMA = "1.28.0"
WINDOWS_BINARY = "koda-bom-windows-amd64.exe"
ARCHIVE_NAME = "KODA-BOM-Kit-winget.zip"


def manifests(version, url, digest):
    def render(manifest_type, fields):
        return (
            f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.{manifest_type}.{SCHEMA}.schema.json\n"
            f"\nPackageIdentifier: {PACKAGE}\nPackageVersion: {version}\n"
            f"{fields}ManifestType: {manifest_type}\nManifestVersion: {SCHEMA}\n"
        ).encode("utf-8")

    return {
        f"{PACKAGE}.yaml": render("version", "DefaultLocale: en-US\n"),
        f"{PACKAGE}.installer.yaml": render("installer", (
            "InstallerType: portable\n"
            "Commands:\n"
            "- koda-bom\n"
            "Installers:\n"
            "- Architecture: x64\n"
            f"  InstallerUrl: {url}\n"
            f"  InstallerSha256: {digest.upper()}\n"
        )),
        f"{PACKAGE}.locale.en-US.yaml": render("defaultLocale", (
            "PackageLocale: en-US\n"
            "Publisher: jhny-kor\n"
            "PublisherUrl: https://github.com/jhny-kor\n"
            f"PublisherSupportUrl: {REPOSITORY_URL}/issues\n"
            "PackageName: KODA BOM Kit\n"
            f"PackageUrl: {REPOSITORY_URL}\n"
            "License: Apache-2.0\n"
            f"LicenseUrl: {REPOSITORY_URL}/blob/v{version}/LICENSE\n"
            "ShortDescription: Offline host inventory and bill of materials collector\n"
            "Description: Collect Windows platform inventory and store the results locally.\n"
            "Moniker: koda-bom\n"
            "Tags:\n"
            "- inventory\n"
            "- sbom\n"
            f"ReleaseNotesUrl: {REPOSITORY_URL}/releases/tag/v{version}\n"
        )),
    }


def archive_bytes(version, url, digest):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_STORED) as archive:
        for filename, content in sorted(manifests(version, url, digest).items()):
            info = ZipInfo(f"{MANIFEST_ROOT}/{version}/{filename}")
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def verify_archive(path, expected):
    if (path.is_symlink() or not path.is_file() or path.stat().st_size != len(expected) or
        path.read_bytes() != expected):
        raise ReleaseError(f"Archive does not match the expected verified release: {path}")


def write_archive(output_dir, content):
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / ARCHIVE_NAME
    try:
        with path.open("xb") as output:
            output.write(content)
    except FileExistsError:
        verify_archive(path, content)
    return path


def community_status(tag):
    if not tag.startswith("v") or not VERSION_PATTERN.fullmatch(tag[1:]):
        raise ReleaseError("Expected a stable vX.Y.Z release tag")
    version = tag[1:]
    upstream = "microsoft/winget-pkgs"
    path = f"repos/{upstream}/contents/{MANIFEST_ROOT}"

    def exists(endpoint):
        response = subprocess.run(
            ["gh", "api", "--include", "--silent", endpoint],
            capture_output=True, encoding="utf-8", timeout=45,
        )
        if response.returncode == 0:
            return True
        if re.match(r"HTTP/\S+ 404\b", response.stdout):
            return False
        raise ReleaseError(f"Could not check the WinGet community repository: {response.stderr.strip()}")

    if exists(f"{path}/{version}"):
        return "published"
    query = f'repo:{upstream} is:pr is:open in:title "{PACKAGE}" "{version}"'
    requests = json.loads(subprocess.check_output(
        ["gh", "api", "--method", "GET", "search/issues", "-f", f"q={query}", "-f", "per_page=100",
         "--jq", "{incomplete_results,total_count,items:[.items[] | {title}]}"],
        encoding="utf-8", timeout=45,
    ))
    if requests.get("incomplete_results") is not False or requests.get("total_count", 0) > len(requests["items"]):
        raise ReleaseError("GitHub could not confirm whether a matching WinGet submission already exists")
    version_in_title = re.compile(rf"(?<![\d.]){re.escape(version)}(?![\d.])")
    if any(PACKAGE.casefold() in item["title"].casefold() and version_in_title.search(item["title"])
           for item in requests["items"]):
        return "pending"
    return "update" if exists(path) else "new"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output-dir", type=Path)
    mode.add_argument("--verify-archive", type=Path)
    mode.add_argument("--community-status", metavar="TAG")
    args = parser.parse_args()
    try:
        if args.community_status is not None:
            print(community_status(args.community_status))
            return
        version, assets = latest_verified_assets((WINDOWS_BINARY,))
        content = archive_bytes(version, *assets[WINDOWS_BINARY])
        if args.output_dir is not None:
            write_archive(args.output_dir, content)
        else:
            verify_archive(args.verify_archive, content)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"WinGet archive failed: {error}") from error
    print(f"v{version}")


if __name__ == "__main__":
    main()
