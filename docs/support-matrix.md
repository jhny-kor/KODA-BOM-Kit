# Collection support and evidence limits

<!-- koda-doc-nav -->
<p align="center">
  <strong>English</strong>
  <a href="support-matrix.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="support-matrix.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="support-matrix.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="support-matrix.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="support-matrix.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="support-matrix.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="support-matrix.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="support-matrix.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="support-matrix.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="support-matrix.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.5"><img src="badges/release.svg" alt="v0.2.5"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

[Installation and first run](../README.md)

Run `koda-bom` in a writable directory. All three systems write seven BOMs and a merged BOM. The last line shows the new results folder under `./bom-output/`.

| OS | `bom-output/<run>/` |
|---|---|
| Linux host scan | `bom.cdx.json` · `boms/` · `collection.json` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` |

Check status and issues in `collection.json` (`status`, `issues`). **0** — complete · **3** — partial results · **2** — failed.

On macOS and Windows, code 3 with `platform_scope` means the inventory covers only part of the system. Review other issues separately.

On macOS and Windows, `koda-bom` automatically checks LM Studio, Ollama and Hugging Face model stores. Use `--model-dir` to select a different directory or `--skip-model-discovery` to disable automatic discovery. Model files alone cannot confirm active inference.

On Linux, `koda-bom` and `koda-bom ai-bom` automatically discover model metadata on visible, already mounted supported shares, including NFS, CIFS/SMB and CephFS. macOS and Windows continue to inspect known local model stores. Use `--skip-shared-model-discovery` to disable automatic shared discovery or `--shared-model-dir /mnt/models` to select a shared directory.

Automatic shared scans run in isolated processes with time and entry limits, inspect metadata without hashing entire weight files, and use the current account's read permissions. Equivalent mounts are deduplicated. The collector does not mount storage or request credentials. Review permission failures, timeouts and scan limits in `collection.json` → `modelDiscovery` or standalone `model-discovery.json`. A process declaration alone does not confirm inference.

Automatic shared discovery accompanies the default Linux host scan and path-free AI-BOM. Explicit local targets, excluded paths, image scans and supplied-input-only runs retain their scope. Docker volumes and Kubernetes PVCs are eligible only when their supported mounted filesystem is visible in the collector's mount namespace. Unmounted shares and inaccessible storage remain outside coverage.

This matrix describes identifiable evidence. Review the status and reasons in `collection.json` for each run. Completeness depends on readable metadata, installation format and permissions. Vulnerability assessment requires matching advisory evidence.

## Coverage by operating system

An empty BOM means no evidence was collected. It does not prove absence. Embedded libraries, peripheral firmware and socket ownership can be missing on macOS and Windows. Access depends on permissions.

| BOM | Linux | macOS | Windows |
|---|---|---|---|
| SBOM | Packages and libraries | Applications · system_profiler · Homebrew · pkg · package.json | Registry apps and hotfixes · Appx · EXE · package.json |
| HBOM | DMI · PCI · USB · NVMe | System and firmware · Apple / Boot ROM / OS Loader · GPU · RAM · NVMe · USB · PCI | System and firmware · CIM/BIOS · CPU · GPU · RAM · PnP · Win32_PnPSignedDriver |
| CBOM | X.509 · SSH · TLS · JKS | Certificates · System / System Roots | Certificates · LocalMachine (Root, CA) · CurrentUser (Root, CA) |
| OBOM | /proc · systemd · TCP/UDP | Processes and services · launchctl · PID · TCP/UDP | Processes and services · Windows Services · PID · TCP/UDP |
| AI-BOM | GGUF · safetensors · ONNX | LM Studio · Ollama · Hugging Face | LM Studio · Ollama · Hugging Face |
| SaaSBOM | nginx · Apache · HAProxy · OpenAPI | nginx · Apache · HAProxy | IIS Rewrite · nginx · Apache |
| MBOM | Supplied files only | Supplied files only | Supplied files only |

- **Linux** host scans depend on namespaces, drivers and read permissions. Directory and image scans do not inherit the running host’s devices or processes.
- **macOS** associates visible launchd jobs and sockets with observed PIDs and checks system keychains. **Windows** correlates services and local ports by PID and checks computer and current-user Root and CA stores. Neither collector verifies trust or revocation, or exports private keys, process arguments or raw socket IP addresses.
- Model stores include `~/.lmstudio/models`, `~/.cache/lm-studio/models`, `~/.ollama/models`, `~/.cache/huggingface/hub` and `~/Models`. The collector also checks LM Studio’s configured download folder and overrides including `OLLAMA_MODELS`, `HF_HOME` and `HF_HUB_CACHE`. Use `--hash-model-weights` to request full weight hashes.
- SaaSBOM records declared proxy backends in standard configuration locations. It cannot establish active use or subscription status. Disable this lookup with `--skip-service-discovery` or add OpenAPI evidence with `--saas-evidence`.
- App coverage depends on installed metadata and unpacked manifests. Custom portable installations, encrypted stores and short-lived processes may be missed. MBOM requires manufacturing records or build provenance matching the artifact’s SHA-256.

**macOS · Windows**

```sh
koda-bom
koda-bom --skip-model-discovery --skip-service-discovery
koda-bom --model-dir ./models
koda-bom --saas-evidence openapi.json
koda-bom --provenance provenance.json --provenance-artifact app.zip

koda-bom platform-inventory --output-dir ./bom-output --model-evidence model.json --model-artifact model.safetensors --saas-evidence openapi.json --provenance provenance.json --provenance-artifact app.zip
```

## Seven CycloneDX BOMs

A default host `/` scan produces individual documents under `boms/` and a merged `bom.cdx.json`. `--cyclonedx-17` adds 1.7 versions. Unsupported or absent domain evidence is marked explicitly, including `no-evidence` and unknown coverage. [CycloneDX categories](https://github.com/CycloneDX/specification#readme)

| BOM | Available evidence | Additional evidence |
|---|---|---|
| SBOM | OS/language packages, versions/PURLs, available licenses/dependencies, JARs, embedded modules, containers | Supplier/CI CycloneDX or SPDX tied to artifact SHA-256 for static/build dependencies, emitted as `build-sbom.cdx.json` |
| HBOM | CPU/board/devices/drivers/firmware, SMBIOS memory modules (manufacturer, part number, speed), power supplies and slots, EDAC DIMMs and power/fan sensors | Redfish or asset registers for invisible parts, part numbers, suppliers and lifecycle |
| CBOM | Public certificates/keys/algorithms, verified issuer relations, TLS/SSH configuration, SSH host public keys, system crypto policy and OpenSSL protocol/cipher/group declarations, JKS metadata | Measured TLS negotiation and exported public HSM/KMS/protected-keystore metadata |
| OBOM | Host/container/process/executable/package/socket relations, established outbound TCP endpoints per process, systemd units and timers, cron jobs, declared firewall rules | Same-cluster Kubernetes JSON for Pod/workload/Service/Ingress, deployment labels, host-matched `--network-evidence` |
| SaaSBOM | Service specifications and OpenAPI JSON/YAML, plus backends declared in nginx, Apache and HAProxy configuration, become `saasbom.cdx.json` | Provider/catalog/API evidence, external dependencies, authentication, trust boundaries and classified data flows |
| AI-BOM | Local configuration, quantization/context, weight indexes, GGUF/safetensors/ONNX headers, PyTorch pickle import safety, Hugging Face model cards and cache refs, Ollama layers, model servers' start-up model. Explicit artifacts receive full SHA-256. Output is `aibom.cdx.json` | Model identity/revision/weights, parent lineage, model cards/licenses, training/evaluation data sources |
| MBOM | Matching SLSA provenance or declared/reported physical assembly/testing becomes `mbom.cdx.json` `formulation` | CI steps/tools/inputs/outputs/run records or manufacturer assembly/process/inspection history |

## Collection layers

| Layer | Evidence and boundaries |
|---|---|
| OS packages | os-release/vendor release and RPM/DEB/APK DBs. Permissions, corruption and missing source-package/module-stream data can limit results. |
| Hardware/firmware | CPU/microcode/CPUID/topology/ARM identity, DMI, BIOS/UEFI/ESRT, PCI, NVMe/SCSI, USB, TPM. Supported RAID/HBA, RDMA, GPU VBIOS and NIC ioctl fields vary by driver. megaraid_sas needs exports. BMC IPMI needs root/modules and vendor revision reconciliation. VM/container devices may describe the physical host. |
| External assets | Expanded Redfish, fwupd, devlink or common JSON files. Preserve reported version/state and review unmatched devices. |
| Runtime software | Executable/mapped-library file identity and package ownership within the same filesystem scope. Replaced files supply restart-review evidence. |
| Host identity | SHA-256 machine-id/DMI UUID/serial and explicit asset tag for host `/`. Serial permissions and shared placeholders affect availability. Hashing is pseudonymization. |
| Listening sockets | TCP LISTEN/bound UDP in the collector namespace, attributed via process FDs. Binding alone cannot determine firewall reachability. Unowned sockets remain `unattributedSockets`. |
| Outbound connections | Established TCP whose local port is not listening, per process and remote endpoint, up to 16,384 sockets. A fixed local port talking to a peer's ephemeral port counts as accepted. Short-lived connections between collections are not seen. Host processes only. A connection to a port this host listens on links the client process to that listener and its owning process. |
| Scheduled jobs | `/etc/crontab`, `/etc/cron.d`, user crontabs and `cron.{hourly,daily,weekly,monthly}` scripts, plus enabled systemd timers with their `On*` schedule. Only the absolute program path is kept; arguments are dropped. |
| Firewall | iptables-save files (RHEL/Debian/ufw), the firewalld default zone with its services, and nftables input-hook chains with literal includes. These are file declarations; the loaded kernel ruleset is not read. A base chain without a policy accepts; ufw with `ENABLED=no` is recorded as `disabled`, and a framework whose systemd unit is installed but neither enabled nor running, or is masked, as `not-enabled`; neither counts as active; loopback-only, established-state and negated rules are not treated as open ports, and a protocol-wide TCP or UDP accept opens every port of that protocol. Non-loopback listening sockets in the host network namespace get `firewall-declared`: `accept-declared`, `accept-declared-restricted`, `policy-accept-declared`, `no-accept-declared`, `undetermined`, or `none-observed` when no active declaration was read. Container sockets live in network namespaces of their own and get no value. Ports that containers publish through NAT pass FORWARD rules, which are not evaluated. |
| Settings/reboot | SELinux, AppArmor, lockdown, FIPS, allowlisted boot options, `y`/`m` kernel configuration, reboot-required, running module tree and newer same-family kernels. These observations need interpretation. An absent signal does not prove a reboot unnecessary. |
| SSH | Global declarations in sshd configuration files. `Match` is excluded and effective `Include` precedence is not calculated. |
| Taint/modules | `kernel.tainted`, `/proc/modules` flags and sysfs version/srcversion when provided. |
| Unknown executables | Same-root running files without package/component/product attribution. Other mount namespaces are excluded. Classification requires further investigation. |
| Package origin | apt Packages plain/gz/lz4, dnf history and yumdb. apt matches names. Deleted lists, dnf5 and apk are unsupported. URLs/local paths are omitted. |
| Boot services | systemd wants/requires, units/drop-ins and cgroup v1/v2. Only first ExecStart. Relative executables lack package association. Custom slices may appear stopped. SysV is unsupported. Enabled timers record their `On*` schedule and the service they start. |
| Hardware CPE | Supported Intel Xeon/Core, AMD EPYC/Ryzen, Dell PowerEdge device/BIOS, Lenovo ThinkSystem device. Dictionary/model gaps can prevent matching. HPE/BMC CPEs are omitted. |
| Package integrity | Executable/library hashes in RPM/dpkg/apk DBs. Excludes config/ghost files. Budgets are 8 GiB host and 1 GiB container. prelink may cause false mismatches. |
| CBOM/certificates | PEM/DER X.509, SSH host public keys, public keys/algorithms, JKS v1/v2 public chains and alias hashes. `crypto-policies` and `openssl.cnf` MinProtocol/CipherString/Ciphersuites/Groups are declarations; `.include` and section activation are not resolved. Encrypted key payloads are skipped and JKS integrity remains unverified. Subject/issuer names, private keys, PKCS#12 contents, distro trust stores and bundles over 20 certificates are excluded. |
| Kernel | uname, installed images/modules, vermagic and RPM versions. Running and installed kernels remain distinguishable. Missing module evidence may reflect built-in functionality. |
| Livepatch | Linux livepatch sysfs, Oracle raw Ksplice stage and optional Ksplice/Uptrack/Canonical helper reports. Boot/kernel/time mismatches invalidate application evidence. CVE applicability requires separate analysis. |
| Java | JDK/JRE release, JAR/WAR/EAR manifest and Maven metadata. Modified or removed shaded metadata can limit identification. |
| PHP | Package/interpreter, installed Composer and PEAR evidence. Lock-only uninstalled packages are excluded. Exploitability depends on configuration. |
| snap/flatpak/conda | snap current revision/meta and embedded DEB, flatpak active/AppStream, conda-meta. Generic snap/flatpak PURLs, absent versions without AppStream, conda channel names only. |
| Python | dist-info/egg-info, venv and actual `.pyz`/`.pex` bundle metadata. Removed/unreadable metadata limits collection. |
| Node.js/static JS | node_modules/runtime, jQuery/jQuery UI/Fancytree evidence in files and EAR/WAR/ZIP/JAR web resources. Filenames alone are insufficient. Supported layouts and scan limits apply. |
| Go/Rust | Go build info and cargo-auditable ELF dependencies. Missing data leaves dependencies unknown. Corrupt/oversized metadata produces partial results. |
| .NET | Published `.deps.json`, managed DLLs and standalone DLL version resources. Standalone DLLs receive no NuGet PURL. Single-file bundles need further verification. |
| Ruby | Installed specifications/gem files and default gems. Gemfile.lock alone or removed installation metadata is insufficient. |
| Native servers | Package/binary evidence for httpd, nginx, OpenSSL, OpenSSH, Redis, PostgreSQL, MySQL and MariaDB. Custom/stripped/static copies can remain unknown. |
| Java servers | Tomcat ServerInfo/manifest/catalina.jar. WebLogic/JBoss/WildFly product/install/patch metadata. `.patch_storage` alone does not prove active patches. JEUS/commercial versions lacking real fixtures remain unverified. |
| Stopped containers/images | Docker overlay2, containerd overlayfs including k3s/RKE2, rootful Podman/CRI-O overlay. Temporary reconstruction is bounded to 16 GiB/root and checked free space. Other drivers/rootless Podman are unsupported. No listening sockets. |
| Running containers | procfs roots and runtime disk metadata, individual `containers/<name>/` SBOMs. Excludes volumes/bind mounts and Kubernetes sandboxes. Invisible roots get a reason. No runtime API/socket connection. Only sockets owned by the container's processes are attributed. |
| Image archives | Explicit Linux amd64 Docker/OCI tar, archive hash and supported verified manifest digest. Scope is the image contents. Host kernel/runtime require separate observations. |
| AIX/Oracle | `aix-import` filesets, interim fixes, per-Home OPatch and optional SQL patch history from up to eight Homes on one AIX server. Execution state needs separate evidence. |

Manual installations retain directory/instance identity. Matching names and versions can still represent different locations or patch states. Undetermined CPEs are left unset. Use confirmed identifiers and their evidence for downstream review.

Default formats are CycloneDX 1.6 and SPDX 2.3, with optional CycloneDX 1.7. [Asset inventory and assessment](asset-inventory.md) explains `assess`, exact-version OSV/CSAF support and evidence schemas. [Additional BOM evidence](additional-bom.md) covers services, models and manufacturing.

## Regression scenarios

Regression cases exercise PHP runtime versus Composer, Node runtime versus node_modules, full JDK builds, WebLogic installation/patch identity, manual Tomcat and AJP/HTTP2 declarations, httpd/mod_http2 distro releases, nginx source/alias/rewrite declarations, separate OpenSSL CLI/libssl/libcrypto copies, and running versus installed UEK/RHCK kernels. A regression fixture supplies identification evidence. An advisory match is needed for a vulnerability conclusion.
