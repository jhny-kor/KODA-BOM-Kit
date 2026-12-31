"""Read verified assets from the official latest stable KODA BOM Kit release."""

import hashlib
import json
import re
import subprocess
import urllib.request
from urllib.parse import urlsplit


REPOSITORY = "jhny-kor/KODA-BOM-Kit"
REPOSITORY_URL = f"https://github.com/{REPOSITORY}"
VERSION_PART = r"(?:0|[1-9][0-9]{0,8})"
VERSION_PATTERN = re.compile(rf"{VERSION_PART}\.{VERSION_PART}\.{VERSION_PART}")
DIGEST_PATTERN = re.compile(r"sha256:([0-9a-f]{64})")
MAX_CHECKSUM_BYTES = 512


class ReleaseError(ValueError):
    """GitHub release metadata or a downloaded checksum failed validation."""


class GitHubAssetRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urlsplit(newurl)
        hosts = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
        if (parts.scheme != "https" or parts.netloc not in hosts):
            raise ReleaseError("Release asset redirected outside the GitHub HTTPS download hosts")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_checksum(url):
    opener = urllib.request.build_opener(GitHubAssetRedirects())
    with opener.open(url, timeout=30) as response:
        content = response.read(MAX_CHECKSUM_BYTES + 1)
    if len(content) > MAX_CHECKSUM_BYTES:
        raise ReleaseError("Release checksum file exceeds the expected size")
    return content


def verified_assets(release, binary_names, get_checksum=download_checksum):
    """Return the stable version and an ordered mapping of verified URLs and hashes."""
    tag = release.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v") or not VERSION_PATTERN.fullmatch(tag[1:]):
        raise ReleaseError("Expected a stable vX.Y.Z release tag")
    if (release.get("draft") is not False or release.get("prerelease") is not False or
        release.get("html_url") != f"{REPOSITORY_URL}/releases/tag/{tag}"):
        raise ReleaseError("Expected an official published stable release")
    all_assets = release.get("assets")
    if not isinstance(all_assets, list) or any(not isinstance(asset, dict) for asset in all_assets):
        raise ReleaseError("Expected a list of GitHub release assets")

    def asset_details(name):
        matches = [asset for asset in all_assets if asset.get("name") == name]
        if len(matches) != 1:
            raise ReleaseError(f"Expected one asset named {name} in {tag}")
        asset, = matches
        url = f"{REPOSITORY_URL}/releases/download/{tag}/{name}"
        if asset.get("browser_download_url") != url or asset.get("state") != "uploaded":
            raise ReleaseError(f"Unexpected download URL or state for {name}")
        value = asset.get("digest")
        digest = DIGEST_PATTERN.fullmatch(value) if isinstance(value, str) else None
        if digest is None:
            raise ReleaseError(f"Missing SHA-256 digest for {name}")
        return url, digest[1]

    binaries = {}
    for name in binary_names:
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", name):
            raise ReleaseError("Invalid expected release asset name")
        url, digest = asset_details(name)
        checksum_url, checksum_digest = asset_details(f"{name}.sha256")
        checksum = get_checksum(checksum_url)
        expected = f"{digest}  {name}\n".encode("ascii")
        if hashlib.sha256(checksum).hexdigest() != checksum_digest or checksum != expected:
            raise ReleaseError(f"Checksum file disagrees with GitHub's SHA-256 digests for {name}")
        binaries[name] = (url, digest)
    return tag[1:], binaries


def latest_verified_assets(binary_names):
    release = json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{REPOSITORY}/releases/latest", "--jq",
         "{tag_name,draft,prerelease,html_url,assets:[.assets[] | {name,browser_download_url,digest,state}]}"],
        encoding="utf-8", timeout=45,
    ))
    if not isinstance(release, dict):
        raise ReleaseError("Expected GitHub release metadata")
    return verified_assets(release, binary_names)
