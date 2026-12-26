#!/usr/bin/env python3
"""Check the offline Linux scan, export, signing and comparison workflow."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from bomset_integration import checksum, entities, read_document, write_document
from default_bom_integration import PROFILES
from domain_bom_integration import properties
from validate_outputs import require, require_unoptimized, validate


def exercise(binary, platform, image):
    require_unoptimized()
    binary = binary.resolve(strict=True)
    binary_sha256 = checksum(binary)
    with tempfile.TemporaryDirectory(prefix="koda-offline-qa-") as temporary:
        work = Path(temporary)
        target = work / "models"
        target.mkdir()
        keys = work / "keys"
        keys.mkdir(mode=0o700)
        private, public = keys / "sign.pem", keys / "verify.pem"
        # The host creates an ephemeral test key with the runner's OpenSSL.
        # The isolated collector container needs only the prebuilt executable.
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private)],
                       check=True, capture_output=True, timeout=15)
        private.chmod(0o600)
        subprocess.run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
                       check=True, capture_output=True, timeout=15)

        def local_path(value):
            path = Path(value)
            require(path.is_relative_to("/work"), ("output is outside the mounted directory", value))
            return work / path.relative_to("/work")

        def call(*args, expected=(0,)):
            translated = [str(Path("/work") / arg.relative_to(work)) if isinstance(arg, Path) else arg for arg in args]
            command = ["docker", "run", "--rm", "--pull", "never", "--platform", platform,
                       "--network", "none", "--read-only", "--cap-drop", "ALL",
                       "--security-opt", "no-new-privileges", "--memory", "2g", "--cpus", "2",
                       "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
                       "-v", f"{binary}:/koda-bom:ro", "-v", f"{work}:/work",
                       image, "/koda-bom", *translated]
            result = subprocess.run(command, capture_output=True, text=True, timeout=180)
            require(result.returncode in expected, (args, result.returncode, result.stdout, result.stderr))
            return result.stdout.strip()

        model = target / "weight.safetensors"
        header = b'{"weight":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
        write_document(target / "config.json", {"model_type": "fixture", "architectures": ["FixtureModel"]})
        package = target / "node_modules" / "fixture-dependency"
        package.mkdir(parents=True)
        version = json.loads(call("version"))["version"]

        def scan(name, weight, package_version):
            model.write_bytes(struct.pack("<Q", len(header)) + header + struct.pack("<f", weight))
            write_document(package / "package.json", {"name": "fixture-dependency", "version": package_version})
            digest = checksum(model)
            output = work / name
            result = local_path(call("scan", "--target", target, "--no-context", "--hash-model-weights",
                                     "--cyclonedx-17", "--output-dir", output, expected=(0, 3)))
            require(result.parent == output and result.is_dir(), ("missing result directory", result))
            validate(result)
            validate(result / "boms")
            collection = read_document(result / "collection.json")
            require(collection["tool"]["version"] == version and
                    collection["tool"]["executableSha256"] == binary_sha256, "collector identity differs")
            require(collection["completeness"]["modelArtifacts"]["fullHashPaths"] == 1, "missing model hash coverage")
            for suffix in (".cdx.json", ".cdx-1.7.json"):
                profiles = {path.name.removesuffix(suffix) for path in (result / "boms").glob(f"*{suffix}")}
                require(profiles == PROFILES - {"obom"}, ("incorrect profile set", name, suffix, profiles))
                individual = read_document(result / "boms" / ("aibom" + suffix))
                merged = read_document(result / ("bom" + suffix))
                weights = [item for item in entities(individual).values() if item["name"] == model.name]
                require(len(weights) == 1, ("missing model weight", name, suffix))
                item = weights[0]
                require(item["hashes"] == [{"alg": "SHA-256", "content": digest}], ("incorrect model digest", name, suffix))
                require(properties(item)["koda:domain:weight-digest-source"] == "full-read", "incorrect weight evidence source")
                require(entities(merged)[item["bom-ref"]] == item, "merged BOM lost weight evidence")
            signed = call("sign", "--input", result, "--private-key", private)
            require(local_path(signed) == result / "signature.json", ("unexpected signature path", signed))
            verified = json.loads(call("verify", "--input", result, "--public-key", public))
            require(verified["status"] == "verified" and verified["algorithm"] == "Ed25519" and
                    verified["signer"]["executableSha256"] == binary_sha256, "signature or signer evidence incorrect")
            return result, digest

        before, old_hash = scan("before", 1.0, "1.0.0")
        after, new_hash = scan("after", 2.0, "2.0.0")
        remerged = local_path(call("bom-merge", "--set", after / "boms", "--cyclonedx-17",
                                   "--output-dir", work / "remerged"))
        for name in ("bom.cdx.json", "bom.cdx-1.7.json"):
            require(checksum(remerged / name) == checksum(after / name), ("remerge changed product", name))

        diff = local_path(call("diff", "--before", before, "--after", after, "--output-dir", work / "diff"))
        report = read_document(diff)
        require(report["scope"]["target"] == "matched", ("same target did not match", report["scope"]))
        modified = [row for row in report["changes"] if row["category"] == "model_artifact"]
        require(len(modified) == 1 and modified[0]["status"] == "changed" and
                modified[0]["before"]["sha256"] == [old_hash] and modified[0]["after"]["sha256"] == [new_hash],
                ("weight payload change missing from diff", modified))
        require(any(row["category"] == "software" and row["status"] == "changed" and
                    "fixture-dependency" in row["identity"] for row in report["changes"]),
                "software version change missing from diff")

        with (after / "boms" / "aibom.cdx.json").open("ab") as stream:
            stream.write(b"\n")
        call("verify", "--input", after, "--public-key", public, expected=(2,))
        return {"passed": True, "binarySHA256": binary_sha256, "version": version,
                "cases": ["offline scans and split/merged model hashes", "sign and verify both collections",
                          "remerge signed collection", "compare package and model changes", "reject nested tampering"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--docker-platform", choices=("linux/arm64", "linux/amd64"), default="linux/amd64")
    parser.add_argument("--image", default="alpine:3.21")
    args = parser.parse_args()
    print(json.dumps(exercise(args.binary, args.docker_platform, args.image), indent=2))
