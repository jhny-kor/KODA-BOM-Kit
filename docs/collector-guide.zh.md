# KODA BOM Kit — 采集命令与输出文件

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <strong>简体中文</strong>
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
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## 采集质量与范围 · 0.2.6

默认的分离BOM采集及 `ai-bom` / `domain-bom` 会生成 `collection-quality.json` 和 `collection-quality.html`。单独合并和仅SPDX输出不生成这些报告。HTML可直接在本地打开。计数表示已发现候选项和记录的失败。没有独立基准清单时，全部资产的采集率未知。

Linux还识别wheel元数据和声明版本的复制式Python模块，但这些证据不能证明已安装。SaaSBOM读取允许范围内的nginx/Apache include、OpenAPI JSON及应用URL声明，不能证明实际使用。MBOM自动发现扫描范围内支持的制造JSON和in-toto构建证据。构建证据必须匹配本地产物，签名真实性仍未验证。

AI采集支持具有充分模型证据的 `settings.json`。元数据读取默认限制32,768次，可用 `--model-metadata-read-limit` 设置至262,144次。要继续单个本地 `--model-dir` 中的独立模型文件采集，将相对路径 `nextCursor` 传给 `ai-bom --model-start-after`。请保留两次结果并检查诊断。共享存储仍有独立的时间和条目限制。

HBOM记录可获得的macOS和Windows物理、逻辑CPU数。Linux CBOM读取超过20张证书的包及允许的信任库，并报告解析、权限和大小限制。Windows也读取My库中的公开证书。不导出私钥，PFX/P12需要导出公开证书。Linux OBOM保留文件排除规则，同时观测 `/run` 进程和套接字元数据并报告未知所有者。


## 首次运行

[安装与首次运行](README.zh.md)

安装程序会将命令加入用户 `PATH`。请在 Bash、Zsh 或 Windows PowerShell 中执行以下命令，并保留脚本以便更新和卸载。

在可写目录中运行 `koda-bom`。三种系统均生成七种 BOM 和合并版。最后一行显示 `./bom-output/` 下新建的结果目录。

```sh
koda-bom
```

卸载只移除安装程序添加的 `PATH` 条目，保留原有路径和结果。请重新打开其他终端。

安装后，请将示例中的 `./koda-bom` 换成 `koda-bom`。辅助脚本包含在离线压缩包中。

查看状态和缺失原因的文件 `collection.json` (`status`, `issues`). **0** — 完成 · **3** — 部分采集 · **2** — 失败.

macOS 和 Windows 的清单范围有限，因此会显示退出码 3 和 `platform_scope`。请同时检查其他问题。

在 macOS 和 Windows 上，`koda-bom` 自动检查 LM Studio、Ollama 和 Hugging Face 模型目录。使用 `--model-dir` 指定其他目录，或使用 `--skip-model-discovery` 关闭自动查找。仅凭文件无法判断模型是否正在推理。

在 Linux 上，`koda-bom` 和 `koda-bom ai-bom` 自动发现当前可见、已挂载且受支持的共享存储中的模型元数据，包括 NFS、CIFS/SMB 和 CephFS。macOS 和 Windows 继续检查已知本地模型目录。使用 `--skip-shared-model-discovery` 关闭自动共享发现，或使用 `--shared-model-dir /mnt/models` 选择共享目录。

自动共享扫描在独立进程中运行，并限制时间和条目数量。仅以当前账户的读取权限检查元数据，不对整个权重文件计算哈希。等效挂载会去重。采集器不会挂载存储或请求凭据。请在 `collection.json` 的 `modelDiscovery` 或单独运行的 `model-discovery.json` 中查看权限错误、超时和扫描限额。启动参数本身不能证明模型正在推理。

自动共享发现适用于默认 Linux 主机扫描和不指定路径的 AI-BOM。显式本地目标、排除路径、镜像扫描以及仅使用输入文件的运行保留原有范围。Docker 卷和 Kubernetes PVC 仅在采集器的挂载命名空间中以受支持文件系统可见时才纳入扫描。未挂载或无法访问的存储不在覆盖范围内。

## 0.1.17 · 模型权重哈希

将以下选项添加到 Linux 采集命令。仅复用本次启动以来未更改文件的已签名完成记录。中断的文件从头读取。密钥放在采集范围外。 `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

ext4、XFS、Btrfs 和 tmpfs 上的缓存默认有效期为 24 小时。下列参数仅控制哈希任务的工作时间比例（%）、缓冲区（MiB）和读取速度（MiB/s）。

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · 离线签名

将 Ed25519 私钥（PKCS#8 PEM）保存在结果目录外。使用独立确认可信的公钥（SPKI PEM）验证。 `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · 进程和证书证据

同时核对进程标识和已加载的库。服务配置中声明的证书路径无法证明客户端实际收到的证书。

## 0.1.14 · NVIDIA 观测

在同一 Linux 主机上用 nvidia-smi 记录后立即采集。仅凭启动参数无法确认实际上下文长度。 `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · 比较采集结果

指定两个采集结果目录和新的输出路径。范围不明确时，`not_observed` 不代表已删除。 `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · 采集完整性

`collection.json` 的 `completeness` 统计许可证、可执行文件所属包、固件和模型的观测数据。`integrity.packages` 中的 `checkedFiles` 除以 `targetFiles` 得到核查率。核查数包含不匹配项，请同时查看 `modifiedFiles`、`missingFiles` 和 `skipReasons`。共享文件在全局计一次，在每个所属包中各计一次。多个目标请查看 `targets[].integrity`。

## 选择采集范围

在运行中的主机上执行，可采集操作系统、软件包、容器和有权读取的硬件信息。目录扫描仅采集指定目录树。镜像扫描读取已导出的 Docker 或 OCI 压缩包。每次运行选择一种输入。默认上限为一百万个普通文件和 30 分钟。`--max-files 0 --timeout 0` 可解除这两项上限，权限、文件系统边界和归档解析限制仍然有效。

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## 扫描一个或多个目录

脚本接受目标目录和可选的输出父目录，以 `--no-context` 运行，拒绝将 `/` 作为目标。带空格的路径需加引号。用 `--exclude-dir` 排除目录，用 `--exclude` 排除匹配模式。多个目标不能重叠，排除目录要写绝对路径。合并后仍会保留 `target-1`、`target-2` 和实际发现位置。

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## 读取内核热补丁证据

主机扫描从 sysfs 读取内核热补丁状态。可选脚本查询已安装的 Canonical Livepatch、Ksplice 或 Uptrack 客户端并清理其输出。导入的报告必须匹配本次启动和内核，且采集时间不超过 24 小时，才可作为当前状态。缺少条目不能判断某个 CVE 是否已修复。

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## 重建运行关系或合并清单

主机 OBOM 关联监听套接字、进程和已安装的软件包。本地绑定地址不足以确定外部可达性。可用 `--kubernetes-evidence` 或 `--network-evidence` 导入对应的观测。将 `set_dir` 设为拆分后包含 `bom-set.json` 的目录，保留关系文件和校验和。旧名为 `mlbom.cdx.json` 的已归档集合仍可合并。进程组件以其可执行文件命名，PID 保存在 `koda:obom:pid` 中。

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## 为其他清单提供证据

将 AI 采集器指向本地模型目录。SaaS 和制造流程需要提供服务或工艺清单。用 `--asset-evidence` 导入 Redfish 设备、固件或密码资产证据。仅在 SHA-256 一致时才会将构建清单与实物关联。输入格式见文末指南。

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## 导入 IBM AIX 和 Oracle 记录

在 AIX 上运行采集脚本，然后在 Linux 分析主机上导入。提供 Oracle Home 所有者保存的 OPatch 输出，还可提供 DBA 导出的 SQL 补丁历史。支持最多八个不同的 Home。识别 Listener 版本需要同一 Home 的证据。应按对应厂商公告核实补丁 ID。

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## 识别已部署的依赖

npm 和 pnpm 通过实际安装位置、peer 解析结果及版本确定依赖。静态 JavaScript 识别覆盖 jQuery、jQuery UI 和 Fancytree。Go 使用内嵌构建信息，Rust ELF 读取 cargo-auditable 数据。.NET 将 .deps.json 与已部署的托管 DLL 对照，Ruby 使用已安装的 gemspec。Java 保留嵌套 WAR、EAR 和 Spring Boot 库的路径。已解压的 `WEB-INF/lib` 中的 JAR 也与 WAR 内相同，按内嵌 POM 建立关系。声明的坐标和版本与已部署的 JAR 完全一致时，即使该 JAR 没有 Maven 元数据（如 Spring 5）也会建立关系。坐标不明的条目保持未解析。

## 对照部署包与供应商清单

提供一个 WAR 或 EAR，并提供含该归档自身 SHA-256 的 CycloneDX 1.4–1.7 或 SPDX 2.3 文档。在 `reconcile.json` 中查看 `common`、`observedOnly`、`supplierOnly` 和 `unresolved`。向 Tracker 提交实测 SBOM。部署包上限为 512 MiB，供应商 SBOM 上限为 32 MiB。

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## 验证覆盖范围

在构建或测试主机上，用 KODA、Syft 和 Trivy 对照同一份未变动的部署。比较脚本需要 Python 3.11 或更高版本。通过 `--expected` 指定确认过的组件和依赖，通过 `--baseline` 检查回归。可选的 Tracker 测试会上传至指定测试服务。可通过 `--normalized-bom-command` 检查保存后的关系图。

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## 登记到 Tracker

KODA SBOM Tracker 每次登记只接受一个 SBOM 文件。以下上限为 Tracker 默认值。

- 只上传**一个** SBOM 文件。包含整个结果目录的压缩包会被拒绝；压缩包只能放入该 SBOM 文件（ZIP、TAR、TAR.GZ 或 7Z）。不支持 `sbom.cdx.json.gz` 这类仅用 gzip 压缩的文件。
- **建议使用 CycloneDX。** Tracker 会把 SPDX 转换为 CycloneDX；SPDX 的文件条目、`koda:host:*`/`koda:container:*` 注释和硬件上下级关系（`CONTAINS`）只保留在已存储原始文档的属性中。
- 每次登记最多 50,000 个组件（`TRACKER_MAX_SBOM_COMPONENTS`）。超过 128 MiB 的 CycloneDX 1.6/1.7 JSON 走大文档处理路径。
- SPDX 在去除空白后上限为 128 MiB、JSON 条目 400 万个（`TRACKER_MAX_SBOM_JSON_ITEMS`）和软件包 50,000 个。文件条目很多的整机采集结果，即使文件不大也可能超过上限。不接受超过 128 MiB 的 SPDX，大型主机请用 CycloneDX 登记。
- 大型主机的 CycloneDX 结果，在 Tracker 管理员通过 **설정 > 처리 한도**（设置 > 处理上限）页面或服务器 `.env`（`TRACKER_MAX_SBOM_*`）提高组件、依赖关系和引用数上限后，即可一次登记。页面还会显示根据服务器内存计算的推荐最大值；设置项和示例见 Tracker 故障排查文档的大型 SBOM 部分。如果无法提高上限，请分别登记 `containers/<名称>/` 下各容器的 SBOM，或按应用目录分开采集。
- `inventory.syft.json`、`assets.json`、`collection.json`、`context.json` 和 `SHA256SUMS` 不登记，作为证据保存；采集摘要会以属性形式随 SBOM 一起传递。

## 解读采集结果

将 `run_dir` 设为采集器输出的路径。退出码 0 表示完成，3 表示部分结果，2 表示失败。在 `collection.json` 查看上限、遗漏和错误，在 `context.json` 查看运行关系，在 `assets.json` 查看设备或证书证据。每个容器或镜像目录均有独立校验和。仅凭版本和日期无法判断漏洞状态。

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` 将运行采集器的组织记录为 SBOM 作者，写入本次运行每份文档的 `metadata.authors`，以及 SPDX 的 `Organization:` 创建者。扫描、`aix-import`、`asset-import`、`platform-inventory`、`obom`、`domain-bom` 和 `ai-bom` 均可使用。不指定时不写入作者，`metadata.tools` 只包含 koda-bom。`metadata.lifecycles` 对在线主机、其容器和导入的主机记录为 `operations`，对目录、镜像和独立的 `domain-bom` 为 `post-build`。启动脚本 `scan-directory.sh` 和 `collect-livepatch-status.sh` 也会原样传递 `--author`。`sbom.cdx.json` 与其1.7文件使用同一个 `serialNumber`。

记录到的组织（例如 RPM 的 vendor）成为组件的 `supplier`。每个软件组件在 `koda:component:unknown` 中说明采集器无法确定的内容，在 `koda:component:withheld` 中说明已知但有意省略的内容，取值为 `producer`、`version`、`identifier`、`hash`、`license` 的逗号分隔列表。软件包中记录的维护者或作者属于个人联系方式，因此被省略。软件包数据库不保存已安装软件包本身的哈希。因此收集器读取 RPM、dpkg 或 apk 记录的可执行文件和共享库，并将其 SHA-256 和路径以 `sha256sum -c` 可读取的格式记录在所属软件包的 `koda:integrity:sha256` 属性中（SPDX 中为注释）；只有没有此类文件的软件包，`hash` 才保持 unknown。被扫描的目标依赖所有未被其他组件依赖的组件，`compositions` 列出其 `incomplete` 声明所涵盖的目标。

采集器不会为其输出签名。如需作者签名，请用贵组织的密钥对 `SHA256SUMS` 签名，例如 `gpg --detach-sign SHA256SUMS`，并将签名随采集结果一并交付。

## 在独立主机构建

构建主机需要 Go 和 Python 3。此版本使用 Go 1.26.11。使用其他 Go 时需提供经过验证的可执行文件及其 SHA-256。离线构建需要已填充的模块缓存。发布的压缩包面向 Linux amd64，源码也支持构建 Linux ARM64。构建信息写入 `release.json`。

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## 文档

- [离线部署与结果核查](air-gapped.zh.md)
- [硬件、密码与运行证据](asset-inventory.zh.md)
- [服务、AI 模型与制造流程清单](additional-bom.zh.md)
- [支持范围与采集限制](support-matrix.zh.md)
- [构建与验证步骤](verification.zh.md)
- [测试记录与验证范围](verification-results.zh.md)
