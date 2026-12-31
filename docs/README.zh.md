<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <a href="README.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <strong>简体中文</strong>
  <a href="README.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="README.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="README.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="README.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="README.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="README.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="README.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="README.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.zh.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## 采集质量与范围 · 0.2.6

默认的分离BOM采集及 `ai-bom` / `domain-bom` 会生成 `collection-quality.json` 和 `collection-quality.html`。单独合并和仅SPDX输出不生成这些报告。HTML可直接在本地打开。计数表示已发现候选项和记录的失败。没有独立基准清单时，全部资产的采集率未知。

Linux还识别wheel元数据和声明版本的复制式Python模块，但这些证据不能证明已安装。SaaSBOM读取允许范围内的nginx/Apache include、OpenAPI JSON及应用URL声明，不能证明实际使用。MBOM自动发现扫描范围内支持的制造JSON和in-toto构建证据。构建证据必须匹配本地产物，签名真实性仍未验证。

AI采集支持具有充分模型证据的 `settings.json`。元数据读取默认限制32,768次，可用 `--model-metadata-read-limit` 设置至262,144次。要继续单个本地 `--model-dir` 中的独立模型文件采集，将相对路径 `nextCursor` 传给 `ai-bom --model-start-after`。请保留两次结果并检查诊断。共享存储仍有独立的时间和条目限制。

HBOM记录可获得的macOS和Windows物理、逻辑CPU数。Linux CBOM读取超过20张证书的包及允许的信任库，并报告解析、权限和大小限制。Windows也读取My库中的公开证书。不导出私钥，PFX/P12需要导出公开证书。Linux OBOM保留文件排除规则，同时观测 `/run` 进程和套接字元数据并报告未知所有者。


<p align="center"><strong>Linux · macOS · Windows — 三种系统均生成七种 BOM 和合并版。</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>下载 v0.2.6</b></a> ·
  原作者 <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">官方仓库</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.zh.md)** — 了解如何比较采集结果、记录 NVIDIA 观测数据、离线签名和恢复模型权重哈希计算。

## 从 GitHub 安装

安装程序会将命令加入用户 `PATH`。请在 Bash、Zsh 或 Windows PowerShell 中执行以下命令，并保留脚本以便更新和卸载。

安装前会校验 SHA-256。如果已经安装，请下载最新脚本并改用更新命令。

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

更新 — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · 卸载 — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

更新 — `.\install.ps1 -Replace` · 卸载 — `.\install.ps1 -Uninstall`

卸载只移除安装程序添加的 `PATH` 条目，保留原有路径和结果。请重新打开其他终端。

### 首次运行

在可写目录中运行 `koda-bom`。三种系统均生成七种 BOM 和合并版。最后一行显示 `./bom-output/` 下新建的结果目录。 [各操作系统的采集范围](support-matrix.zh.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Linux 主机采集 | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

查看状态和缺失原因的文件 `collection.json` (`status`, `issues`). **0** — 完成 · **3** — 部分采集 · **2** — 失败.

macOS 和 Windows 的清单范围有限，因此会显示退出码 3 和 `platform_scope`。请同时检查其他问题。

在 macOS 和 Windows 上，`koda-bom` 自动检查 LM Studio、Ollama 和 Hugging Face 模型目录。使用 `--model-dir` 指定其他目录，或使用 `--skip-model-discovery` 关闭自动查找。仅凭文件无法判断模型是否正在推理。

在 Linux 上，`koda-bom` 和 `koda-bom ai-bom` 自动发现当前可见、已挂载且受支持的共享存储中的模型元数据，包括 NFS、CIFS/SMB 和 CephFS。macOS 和 Windows 继续检查已知本地模型目录。使用 `--skip-shared-model-discovery` 关闭自动共享发现，或使用 `--shared-model-dir /mnt/models` 选择共享目录。

自动共享扫描在独立进程中运行，并限制时间和条目数量。仅以当前账户的读取权限检查元数据，不对整个权重文件计算哈希。等效挂载会去重。采集器不会挂载存储或请求凭据。请在 `collection.json` 的 `modelDiscovery` 或单独运行的 `model-discovery.json` 中查看权限错误、超时和扫描限额。启动参数本身不能证明模型正在推理。

自动共享发现适用于默认 Linux 主机扫描和不指定路径的 AI-BOM。显式本地目标、排除路径、镜像扫描以及仅使用输入文件的运行保留原有范围。Docker 卷和 Kubernetes PVC 仅在采集器的挂载命名空间中以受支持文件系统可见时才纳入扫描。未挂载或无法访问的存储不在覆盖范围内。

## 离线安装 · Linux amd64

下载 Linux amd64 压缩包及对应的 SHA-256 校验文件，将两者复制到目标服务器的空目录，然后执行以下命令。目标服务器无需安装 Go、下载软件包或配置漏洞数据库。

```sh
(
  set -eu
  set -- koda-bom-linux-amd64-0.2.6-*.tar.gz
  test "$#" -eq 1 && test -f "$1" || exit 1
  sha256sum -c "$1.sha256"
  tar -xzf "$1"
  cd "${1%.tar.gz}"
  sha256sum -c SHA256SUMS
  ./koda-bom version
  sudo ./koda-bom
)
```

## 输出文件 · Linux / macOS / Windows

最后一行显示在 `bom-output/` 下新建的目录。合并清单位于 `bom.cdx.json`，七份独立清单位于 `boms/`。

| 文件 | 记录内容 |
|---|---|
| `boms/sbom.cdx.json` | 已安装的软件包、库和应用程序 |
| `boms/hbom.cdx.json` | 设备、固件和驱动程序 |
| `boms/cbom.cdx.json` | 证书、算法等密码资产 |
| `boms/obom.cdx.json` | 观测到的服务、进程、套接字与软件包之间的关系 |
| `boms/aibom.cdx.json` | 本地模型文件、权重及提供的模型元数据 |
| `boms/saasbom.cdx.json` | OpenAPI 文档或服务清单中描述的服务，以及代理配置中声明的后端 |
| `boms/mbom.cdx.json` | 自动发现扫描范围内支持的制造JSON和in-toto构建证据。构建证据必须匹配本地产物，签名真实性仍未验证。 |

如果未找到相应证据，某份清单的条目可能为空。请查看该清单中的证据状态和 `collection.json` 了解原因。向 Tracker 提交顶层的一个 `sbom.cdx.json`（推荐）或 `sbom.spdx.json`；参见 [Tracker 登记上限](collector-guide.zh.md#登记到-tracker)。 默认输出 CycloneDX 1.6 和 SPDX 2.3。添加 `--cyclonedx-17` 可同时输出 CycloneDX 1.7。

重新合并时请复制整个 `boms/` 目录，保留清单、关系文件和校验和。将 `run_dir` 设置为采集结束时输出的路径。

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## 文档

- [离线部署与结果核查](air-gapped.zh.md)
- [采集命令与输出文件](collector-guide.zh.md)
- [硬件、密码与运行证据](asset-inventory.zh.md)
- [服务、AI 模型与制造流程清单](additional-bom.zh.md)
- [支持范围与采集限制](support-matrix.zh.md)
- [构建与验证步骤](verification.zh.md)
- [测试记录与验证范围](verification-results.zh.md)

### 源码与测试指南

- [导入外部资产](internal/assetimport/README.zh.md)
- [平台清单](internal/platforminventory/README.zh.md)
- [产品识别](internal/products/README.zh.md)
- [Oracle Linux VM](tests/oracle-vm/README.zh.md)
- [Ubuntu VM](tests/ubuntu-vm/README.zh.md)

## 许可证与署名

KODA BOM Kit 以 Apache-2.0 许可发布。原作者及随包分发的依赖项许可请参阅以下声明。 [Apache-2.0](../LICENSE) · [原作者声明](../NOTICE) · [第三方声明](THIRD_PARTY_NOTICES.zh.md)
