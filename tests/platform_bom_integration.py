#!/usr/bin/env python3
"""Verify native macOS and Windows runs without retaining host inventory."""
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from bomset_integration import checksum, read_document, verify_references
from domain_bom_integration import CANARY, create_fixtures
from validate_outputs import SCHEMAS, require, validate_schema

KINDS = "sbom hbom cbom obom aibom saasbom mbom".split()


def main(binary):
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)

        home = work / "profile"
        store = home / ".lmstudio" / "models" / "example" / "offline-model"
        store.mkdir(parents=True)
        (store / "config.json").write_text(
            '{"model_type":"qwen3","architectures":["Qwen3ForCausalLM"],"max_position_embeddings":4096}')
        env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
        for key in ("HF_HOME", "HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "TRANSFORMERS_CACHE",
                    "LM_STUDIO_MODELS", "LMSTUDIO_MODELS", "OLLAMA_MODELS", "XDG_CACHE_HOME"):
            env.pop(key, None)

        def run(args, target, expected=(0, 3)):
            result = subprocess.run([binary, *args], cwd=work, env=env, capture_output=True, timeout=240)
            require(result.returncode in expected, ("unexpected exit", target, result.returncode))
            folders = list((work / target).glob("*"))
            require(len(folders) == 1, ("expected a single run", target))
            return folders[0]

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            bare = run([], "bom-output")
        runtime = read_document(bare / "platform-inventory.json")
        require(any(s["pid"] == os.getpid() and s["port"] == port and s["bindScope"] == "loopback"
                    for s in runtime.get("sockets", [])), "missing local listener ownership")
        for name in ("boms/aibom.cdx.json", "bom.cdx.json"):
            require("offline-model" in (bare / name).read_text(encoding="utf-8"), "model not discovered")
        standalone = run(["ai-bom", "--output-dir", "standalone"], "standalone", (0,))
        require("offline-model" in (standalone / "aibom.cdx.json").read_text(encoding="utf-8"),
                "standalone model discovery failed")
        require(read_document(standalone / "model-discovery.json"), "missing standalone diagnostics")
        skipped = run(["--skip-model-discovery", "--skip-service-discovery", "--output-dir", "skipped"], "skipped")
        require(not read_document(skipped / "boms/aibom.cdx.json").get("components"), "model opt-out ignored")
        require(not read_document(skipped / "boms/saasbom.cdx.json").get("services"), "service opt-out ignored")
        for name in ("assets.json", "collection.json", "sbom.spdx.json", "sbom.cdx.json"):
            require((bare / name).is_file(), name)
        f = create_fixtures(work)
        enriched = run(["platform-inventory", "--output-dir", "extra", "--cyclonedx-17",
                        "--saas-evidence", f["services"], "--model-evidence", f["model"],
                        "--model-artifact", f["weights"], "--provenance", f["provenance"],
                        "--provenance-artifact", f["artifact"]], "extra")
        for root in (bare, enriched):
            quality = read_document(root / 'collection-quality.json')
            require(len(quality['profiles']) == 7, 'quality profiles')
            for item in quality['profiles']:
                profile = root / 'boms' / (item['kind'] + '.cdx.json')
                require(item['coveragePercent'] is None, 'unknown population')
                require((item['state'] == 'not_generated') == (not profile.exists()), 'profile status')
                if profile.exists():
                    doc = read_document(profile)
                    for key in ('components', 'services', 'formulation'):
                        require(item['formulations' if key == 'formulation' else key] == len(doc.get(key, [])), key)
            for ext in ('json', 'html'):
                filename = 'collection-quality.' + ext
                require((root / filename).stat().st_size and filename in (root / 'SHA256SUMS').read_text(), filename)
            dual = root == enriched
            out = "dual" if dual else "single"
            args = ["bom-merge", "--set", root / "boms", "--output-dir", out]
            merged = run(args + (["--cyclonedx-17"] if dual else []), out, (0,))
            for base in (root, root / "boms"):
                for line in (base / "SHA256SUMS").read_text().splitlines():
                    digest, name = line.split("  ", 1)
                    require(checksum(base / name) == digest, ("checksum mismatch", name))
            versions = read_document(root / "boms/bom-set.json")["versions"]
            require(len(versions) == 1 + int(dual), "unexpected version count")
            for version in versions:
                require({p["kind"] for p in version["profiles"]} == set(KINDS), "missing profile")
                modern = version["specVersion"] == "1.7"
                suffix = ".cdx-1.7.json" if modern else ".cdx.json"
                schema = "cyclonedx-1.7/bom-1.7.schema.json" if modern else "bom-1.6.schema.json"
                name = "bom" + suffix
                require(checksum(root / name) == checksum(merged / name), "merge mismatch")
                for kind in [*KINDS, "bom"]:
                    path = (root if kind == "bom" else root / "boms") / (kind + suffix)
                    doc = read_document(path)
                    verify_references(doc)
                    validate_schema(doc, SCHEMAS / schema)
                    require(CANARY not in path.read_text(encoding="utf-8"), "private fixture leaked")
                    populated = any(doc.get(k) for k in ("components", "services", "formulation"))
                    if kind == "mbom":
                        require(populated == dual, ("unexpected evidence", kind))
                    elif kind != "saasbom" or dual:
                        require(populated, ("empty profile", kind))
                    if kind == "obom":
                        require(doc.get("services") and doc.get("components"), "missing services or processes")
                print(out, version["specVersion"], "seven profiles and reproducible merge verified")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
