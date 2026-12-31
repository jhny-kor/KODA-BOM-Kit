<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <strong>English</strong>
  <a href="docs/README.ja.md"><img src="docs/badges/ja.svg" alt="日本語"></a>
  <a href="docs/README.zh.md"><img src="docs/badges/zh.svg" alt="简体中文"></a>
  <a href="docs/README.zh-hant.md"><img src="docs/badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="docs/README.ko.md"><img src="docs/badges/ko.svg" alt="한국어"></a>
  <a href="docs/README.es.md"><img src="docs/badges/es.svg" alt="Español"></a>
  <a href="docs/README.fr.md"><img src="docs/badges/fr.svg" alt="Français"></a>
  <a href="docs/README.vi.md"><img src="docs/badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="docs/README.pt.md"><img src="docs/badges/pt.svg" alt="Português"></a>
  <a href="docs/README.th.md"><img src="docs/badges/th.svg" alt="ไทย"></a>
  <a href="docs/README.tr.md"><img src="docs/badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.0"><img src="docs/badges/release.svg" alt="v0.2.0"></a>
  <a href="LICENSE"><img src="docs/badges/license.svg" alt="Apache-2.0"></a>
  <a href="docs/support-matrix.md"><img src="docs/badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

<p align="center"><strong>Collect a Linux host’s software, hardware and operating evidence with one offline executable. KODA BOM Kit writes seven CycloneDX bills of materials, a merged BOM and an SPDX software inventory.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.0"><b>Download v0.2.0</b></a> ·
  Original author <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Official repository</a>
</p>

> **[KODA BOM Kit 0.2.0](docs/collector-guide.md)** — Compare scans, capture NVIDIA observations, sign results offline and resume model weight hashing.

## Install from GitHub

The installer checks SHA-256 and installs the latest release for your account. Run the command for your OS. Linux supports a full scan. macOS and Windows collect basic system and application inventory.

**Linux · macOS** (x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh && bash install.sh
"$HOME/.local/bin/koda-bom" version
```

Update — `bash install.sh --replace` · Remove — `bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
& "$env:LOCALAPPDATA\Programs\KODA-BOM-Kit\bin\koda-bom.exe" version
```

Update — `.\install.ps1 -Replace` · Remove — `.\install.ps1 -Uninstall`

### First run

The installer prints the executable path and leaves `PATH` unchanged. Use the full path immediately, or run the following in each new terminal to use the short command. No Go installation or restart is needed.

Run only the command for your OS from a writable directory. The last line shows the new results directory.

**Linux**

```sh
"$HOME/.local/bin/koda-bom" --output-dir ./bom-output
```

**macOS**

```sh
"$HOME/.local/bin/koda-bom" platform-inventory --output-dir ./bom-output
```

**Windows PowerShell**

```powershell
& "$env:LOCALAPPDATA\Programs\KODA-BOM-Kit\bin\koda-bom.exe" platform-inventory --output-dir .\bom-output
```

**`PATH` · `koda-bom version`**

- Linux / macOS — `export PATH="$HOME/.local/bin:$PATH"`
- Windows PowerShell — `$env:Path = "$env:LOCALAPPDATA\Programs\KODA-BOM-Kit\bin;$env:Path"`

| OS | `bom-output/<run>/` |
|---|---|
| Linux host scan | `bom.cdx.json` · `boms/` · `collection.json` |
| macOS / Windows | `assets.json` · `sbom.cdx.json` · `collection.json` |

Check status and issues in `collection.json` (`status`, `issues`). **0** — complete · **3** — partial results · **2** — failed.

On macOS and Windows, code 3 with `platform_scope` means the inventory covers only part of the system. Review other issues separately.

## Offline installation · Linux amd64

Download the Linux amd64 archive and its matching SHA-256 file. Transfer both to an empty directory on the target server and run these commands there. The target needs no Go installation, package download or vulnerability database.

```sh
(
  set -eu
  set -- koda-bom-linux-amd64-0.2.0-*.tar.gz
  test "$#" -eq 1 && test -f "$1" || exit 1
  sha256sum -c "$1.sha256"
  tar -xzf "$1"
  cd "${1%.tar.gz}"
  sha256sum -c SHA256SUMS
  ./koda-bom version
  sudo ./koda-bom
)
```

## What the collector writes · Linux

The last line gives the new directory under `bom-output/`. Open `bom.cdx.json` for the merged inventory. The seven source BOMs live in `boms/`.

| File | What it describes |
|---|---|
| `boms/sbom.cdx.json` | Installed packages, libraries and applications |
| `boms/hbom.cdx.json` | Devices, firmware and drivers |
| `boms/cbom.cdx.json` | Cryptographic assets such as certificates and algorithms |
| `boms/obom.cdx.json` | Observed relationships between services, processes, sockets and packages |
| `boms/aibom.cdx.json` | Local model files, weights and supplied model metadata |
| `boms/saasbom.cdx.json` | Services described by an OpenAPI document or service manifest, and backends declared in proxy configuration |
| `boms/mbom.cdx.json` | Manufacturing and build workflows described by supplied evidence |

A host can produce a BOM with no entries. Check its evidence status and `collection.json` for the reason. Submit one top-level `sbom.cdx.json` (preferred) or `sbom.spdx.json` to Tracker; see [Tracker registration limits](docs/collector-guide.md#register-in-tracker). The default formats are CycloneDX 1.6 and SPDX 2.3. Add `--cyclonedx-17` to generate CycloneDX 1.7 alongside 1.6.

To merge again, copy the entire `boms/` directory, including its manifest, relationships and checksums. Set `run_dir` to the path printed by the collector.

```sh
(
  cd koda-bom-linux-amd64-0.2.0-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## Documentation

- [Offline installation and result checks](docs/air-gapped.md)
- [Collector commands and output files](docs/collector-guide.md)
- [Hardware, cryptography and operating evidence](docs/asset-inventory.md)
- [Service, AI model and manufacturing manifests](docs/additional-bom.md)
- [Supported platforms and collection limits](docs/support-matrix.md)
- [Build and verification procedures](docs/verification.md)
- [Recorded test results and their scope](docs/verification-results.md)

### Source and test guides

- [External asset imports](docs/internal/assetimport/README.md)
- [Platform inventory](docs/internal/platforminventory/README.md)
- [Product identification](docs/internal/products/README.md)
- [Oracle Linux VM](docs/tests/oracle-vm/README.md)
- [Ubuntu VM](docs/tests/ubuntu-vm/README.md)

## License and attribution

KODA BOM Kit is licensed under Apache-2.0. See the original author notice and the notices for bundled dependencies. [Apache-2.0](LICENSE) · [Author notice](NOTICE) · [Third-party notices](docs/THIRD_PARTY_NOTICES.md)
