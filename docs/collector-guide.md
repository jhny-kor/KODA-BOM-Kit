# KODA BOM Kit — Collection commands and output files

<!-- koda-doc-nav -->
<p align="center">
  <strong>English</strong>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="collector-guide.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="collector-guide.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="collector-guide.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="collector-guide.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="collector-guide.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="collector-guide.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="collector-guide.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="collector-guide.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="collector-guide.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.5"><img src="badges/release.svg" alt="v0.2.5"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## First run

[Installation and first run](../README.md)

The installer adds the command to your user `PATH`. Run the commands below in Bash, Zsh or Windows PowerShell. Keep the installer for updates and removal.

Run `koda-bom` in a writable directory. All three systems write seven BOMs and a merged BOM. The last line shows the new results folder under `./bom-output/`.

```sh
koda-bom
```

Uninstall removes only the `PATH` entry added by the installer. Existing entries and reports stay in place. Reopen other terminals to pick up the change.

Use `koda-bom` in place of `./koda-bom` after installation. The offline archive includes the helper scripts.

Check status and issues in `collection.json` (`status`, `issues`). **0** — complete · **3** — partial results · **2** — failed.

On macOS and Windows, code 3 with `platform_scope` means the inventory covers only part of the system. Review other issues separately.

On macOS and Windows, `koda-bom` automatically checks LM Studio, Ollama and Hugging Face model stores. Use `--model-dir` to select a different directory or `--skip-model-discovery` to disable automatic discovery. Model files alone cannot confirm active inference.

On Linux, `koda-bom` and `koda-bom ai-bom` automatically discover model metadata on visible, already mounted supported shares, including NFS, CIFS/SMB and CephFS. macOS and Windows continue to inspect known local model stores. Use `--skip-shared-model-discovery` to disable automatic shared discovery or `--shared-model-dir /mnt/models` to select a shared directory.

Automatic shared scans run in isolated processes with time and entry limits, inspect metadata without hashing entire weight files, and use the current account's read permissions. Equivalent mounts are deduplicated. The collector does not mount storage or request credentials. Review permission failures, timeouts and scan limits in `collection.json` → `modelDiscovery` or standalone `model-discovery.json`. A process declaration alone does not confirm inference.

Automatic shared discovery accompanies the default Linux host scan and path-free AI-BOM. Explicit local targets, excluded paths, image scans and supplied-input-only runs retain their scope. Docker volumes and Kubernetes PVCs are eligible only when their supported mounted filesystem is visible in the collector's mount namespace. Unmounted shares and inaccessible storage remain outside coverage.

## 0.1.17 · Model weight hashes

Append these flags to a Linux scan. Only signed entries for unchanged files from the same boot are reusable. Interrupted files restart from the beginning. Keep cache keys outside the scan target. `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

On ext4, XFS, Btrfs and tmpfs the default cache lifetime is 24 hours. The following limits apply to the hashing worker alone. The percentage sets its active time, the buffer is in MiB and the read rate is in MiB/s.

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · Offline signatures

Keep the Ed25519 private key (PKCS#8 PEM) outside the results. Verify with an independently trusted public key (SPKI PEM). `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · Process and certificate evidence

Check the process identity and loaded library together. A certificate path in a service configuration records a declaration. It does not establish which certificate clients received.

## 0.1.14 · NVIDIA observations

On the same Linux host, capture a fresh observation with nvidia-smi and scan immediately. A launch option alone cannot confirm the effective model context. `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · Compare scans

Use two run directories and a fresh output path. If coverage is uncertain, review `not_observed` before inferring removals. `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · Collection completeness

In `collection.json`, `completeness` counts observed license, executable ownership, firmware and model evidence where available. In `integrity.packages`, divide `checkedFiles` by `targetFiles` for coverage. A mismatch counts as checked. Review `modifiedFiles`, `missingFiles` and `skipReasons` separately. Shared paths count once globally and once per owner. For multiple targets, inspect `targets[].integrity`.

## Choose a scope

Run the executable on the live host to inventory the operating system, packages, containers and readable hardware. A directory scan inventories that tree. An image scan reads an exported Docker or OCI archive. Choose one input type per run. The defaults are one million regular files and 30 minutes. Setting `--max-files 0 --timeout 0` removes those two limits. Permissions, filesystem boundaries and archive parsing limits still apply.

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## Scan one or more directories

The shell helper takes a target directory and an optional output parent. It runs with `--no-context` and rejects `/`. Quote paths that contain spaces. Use `--exclude-dir` for a directory and `--exclude` for a pattern. With multiple targets, choose disjoint directories and use absolute exclusion paths. Findings retain `target-1`, `target-2` and their locations after merging.

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## Read live patch evidence

The host scan reads kernel livepatch state from sysfs. The optional helper queries installed Canonical Livepatch, Ksplice or Uptrack clients and sanitizes their output. Imported reports must match this boot and kernel and be at most 24 hours old to count as current. A missing entry cannot establish whether a particular CVE was fixed.

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## Recreate the operating graph or merge a set

The host OBOM relates listening sockets, processes and installed packages. A local bind address alone does not establish external reachability. Add `--kubernetes-evidence` or `--network-evidence` for matching exported observations. Set `set_dir` to the directory containing `bom-set.json` from the split operation. Keep the relationship files and checksums together. Archived sets using `mlbom.cdx.json` can still be merged. A process component is named after its executable and keeps the PID in `koda:obom:pid`.

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## Supply evidence for other BOMs

Point the AI collector at the directory containing the installed model. For SaaS or manufacturing records, supply a service or process manifest. Use `--asset-evidence` for Redfish devices, firmware or exported cryptographic observations. A build SBOM is linked to the scanned artifact only when its SHA-256 matches. Inputs and evidence schemas are listed in the guides below.

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## Import IBM AIX and Oracle records

Run the shell helper on AIX, then run the importer on the Linux analysis host. Supply OPatch output saved by the Oracle Home owner and optional SQL patch history from the DBA. Up to eight distinct Homes are supported. A Listener version requires evidence from the same Home. Evaluate patch IDs against the applicable vendor bulletin.

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## Identify deployed dependencies

For npm and pnpm, installed locations, peer resolution and versions determine the edges. Static JavaScript detection covers jQuery, jQuery UI and Fancytree. Go binaries require embedded build information and Rust ELF binaries require cargo-auditable data. For .NET, pair .deps.json records with deployed managed DLLs. Ruby uses installed gemspecs. Java scans nested WAR, EAR and Spring Boot libraries and preserves archive paths. The JARs in an unpacked `WEB-INF/lib` are linked by their embedded POMs as inside a WAR. A declaration whose coordinate and version exactly match a deployed JAR links even when that JAR has no Maven metadata, as with Spring 5. Missing coordinates remain unresolved.

## Compare a deployment with its supplier SBOM

Provide one WAR or EAR and a CycloneDX 1.4–1.7 or SPDX 2.3 document with the SHA-256 of that exact archive. Review `common`, `observedOnly`, `supplierOnly` and `unresolved` in `reconcile.json`. Submit the observed SBOM to Tracker. Limits are 512 MiB for the deployment and 32 MiB for the supplier SBOM.

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## Check inventory coverage

On a build or QA host, compare the same immutable deployment with KODA, Syft and Trivy. The comparison script requires Python 3.11 or later. Use `--expected` for verified components and dependency pairs or `--baseline` for regressions. Optional Tracker tests upload data to the specified test service. For stored graph checks, supply `--normalized-bom-command`.

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## Register in Tracker

KODA SBOM Tracker accepts one SBOM file per run. The limits below are Tracker defaults.

- Upload **one** SBOM file. An archive of the whole result directory is rejected; an archive must contain only that file (ZIP, TAR, TAR.GZ or 7Z). A gzip-only file such as `sbom.cdx.json.gz` is not supported.
- **Prefer CycloneDX.** Tracker converts SPDX to CycloneDX; SPDX file entries, `koda:host:*`/`koda:container:*` annotations and hardware `CONTAINS` relationships remain only in the stored document properties.
- A run holds up to 50,000 components (`TRACKER_MAX_SBOM_COMPONENTS`). CycloneDX 1.6/1.7 JSON over 128 MiB uses the large-document path.
- SPDX is limited to 128 MiB after whitespace removal, 4 million JSON items (`TRACKER_MAX_SBOM_JSON_ITEMS`) and 50,000 packages. A whole-host result with many file entries can exceed this even when the file is small. SPDX over 128 MiB is not accepted, so register large hosts as CycloneDX.
- A large-host CycloneDX result registers as one run once the Tracker administrator raises the component, dependency and reference limits in **Settings > 처리 한도** or the server `.env` (`TRACKER_MAX_SBOM_*`). The screen also shows a recommended maximum computed from server memory; the settings and an example are in the Tracker troubleshooting guide's large-SBOM section. If the limits cannot be raised, register the per-container SBOMs under `containers/<name>/` separately, or collect application directories separately.
- Keep `inventory.syft.json`, `assets.json`, `collection.json`, `context.json` and `SHA256SUMS` as evidence; the collection summary travels inside the SBOM as properties.

## Interpret a collection

Set `run_dir` to the result path printed by the collector. The exit codes are 0 for complete, 3 for partial results and 2 for failure. Review `collection.json` for limits, omissions and errors, `context.json` for runtime relationships, and `assets.json` for device or certificate evidence. Each container or image directory has its own checksums. Package versions and dates alone cannot determine vulnerability status.

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` records the organization that ran the collector as the SBOM author, in `metadata.authors` and as the SPDX `Organization:` creator, in every document of the run. A scan, `aix-import`, `asset-import`, `platform-inventory`, `obom`, `domain-bom` and `ai-bom` accept it. Without it no author is written and `metadata.tools` names only koda-bom. `metadata.lifecycles` is `operations` for a live host, its containers and imported host records, and `post-build` for a directory, an image or a standalone `domain-bom`. The launchers `scan-directory.sh` and `collect-livepatch-status.sh` pass `--author` on. `sbom.cdx.json` and its 1.7 file share one `serialNumber`.

A recorded organization such as an RPM vendor becomes the component `supplier`. Each software component states what the collector could not determine in `koda:component:unknown` and what it knows but leaves out in `koda:component:withheld`, as a comma-separated list of `producer`, `version`, `identifier`, `hash` and `license`. A maintainer or author recorded for a package is withheld because it is a personal contact detail. A package database holds no hash of the installed package itself. Each executable and shared library that RPM, dpkg or apk recorded is therefore read, and its SHA-256 and path are recorded on the package as a `koda:integrity:sha256` property (an annotation in SPDX), in the form `sha256sum -c` reads; `hash` stays unknown only for a package without such a file. The scanned target depends on every component that no other component depends on, and `compositions` names the target that its `incomplete` claim covers.

The collector does not sign its output. For an author signature, sign `SHA256SUMS` with your organization's key, for example `gpg --detach-sign SHA256SUMS`, and deliver the signature with the collection.

## Build on a separate machine

The release build uses Go and Python 3 on the build host. Go 1.26.11 was used for this release. Use a verified Go binary and SHA-256 for an alternate toolchain. Offline builds require a populated module cache. The release archive targets Linux amd64, and the source also builds for Linux ARM64. Build provenance is written to `release.json`.

```sh
VERSION=0.2.5 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## Documentation

- [Offline installation and result checks](air-gapped.md)
- [Hardware, cryptography and operating evidence](asset-inventory.md)
- [Service, AI model and manufacturing manifests](additional-bom.md)
- [Supported platforms and collection limits](support-matrix.md)
- [Build and verification procedures](verification.md)
- [Recorded test results and their scope](verification-results.md)
