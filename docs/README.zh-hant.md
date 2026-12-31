<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <a href="README.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="README.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <strong>繁體中文</strong>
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
  <a href="support-matrix.zh-hant.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## 收集品質與範圍 · 0.2.6

預設的個別BOM收集及 `ai-bom` / `domain-bom` 會產生 `collection-quality.json` 和 `collection-quality.html`。單獨合併與僅SPDX輸出不產生這些報告。HTML可直接在本機開啟。計數表示已發現候選項與記錄的失敗。沒有獨立基準清單時，全部資產的收集率未知。

Linux也識別wheel中繼資料與宣告版本的複製式Python模組，但這些證據不能證明已安裝。SaaSBOM讀取允許範圍內的nginx/Apache include、OpenAPI JSON及應用程式URL宣告，不能證明實際使用。MBOM自動發現掃描範圍內支援的製造JSON與in-toto建置證據。建置證據必須匹配本機產物，簽章真實性仍未驗證。

AI收集支援具有充分模型證據的 `settings.json`。中繼資料讀取預設限制32,768次，可用 `--model-metadata-read-limit` 設定至262,144次。要繼續單一本機 `--model-dir` 中的獨立模型檔案收集，將相對路徑 `nextCursor` 傳給 `ai-bom --model-start-after`。請保留兩次結果並檢查診斷。共用儲存仍有獨立的時間與項目限制。

HBOM記錄可取得的macOS和Windows實體、邏輯CPU數。Linux CBOM讀取超過20張憑證的包與允許的信任庫，並報告解析、權限和大小限制。Windows也讀取My庫中的公開憑證。不匯出私密金鑰，PFX/P12需要匯出公開憑證。Linux OBOM保留檔案排除規則，同時觀測 `/run` 程序與通訊端中繼資料並報告未知擁有者。


<p align="center"><strong>Linux · macOS · Windows — 三種系統都會產生七種 BOM 和合併版。</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>下載 v0.2.6</b></a> ·
  原作者 <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">官方儲存庫</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.zh-hant.md)** — 瞭解如何比較收集結果、記錄 NVIDIA 觀測資料、離線簽章及繼續計算模型權重雜湊。

## 從 GitHub 安裝

安裝程式會將指令加入使用者 `PATH`。請在 Bash、Zsh 或 Windows PowerShell 中執行以下指令，並保留指令碼以供更新和解除安裝。

安裝前會驗證 SHA-256。如果已安裝，請下載最新指令碼並改用更新指令。

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

更新 — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · 移除 — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

更新 — `.\install.ps1 -Replace` · 移除 — `.\install.ps1 -Uninstall`

解除安裝只會移除安裝程式新增的 `PATH` 項目，保留既有路徑與結果。請重新開啟其他終端機。

### 首次執行

在可寫入的目錄中執行 `koda-bom`。三種系統都會產生七種 BOM 和合併版。最後一行顯示 `./bom-output/` 下新建的結果目錄。 [各作業系統的蒐集範圍](support-matrix.zh-hant.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Linux 主機收集 | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

查看狀態和缺漏原因的檔案 `collection.json` (`status`, `issues`). **0** — 完成 · **3** — 部分收集 · **2** — 失敗.

macOS 和 Windows 的清查範圍有限，因此會顯示結束代碼 3 和 `platform_scope`。請一併檢查其他問題。

在 macOS 和 Windows 上，`koda-bom` 會自動檢查 LM Studio、Ollama 和 Hugging Face 模型目錄。使用 `--model-dir` 指定其他目錄，或以 `--skip-model-discovery` 關閉自動搜尋。僅憑檔案無法確認模型是否正在推論。

在 Linux 上，`koda-bom` 和 `koda-bom ai-bom` 自動探索目前可見、已掛載且受支援的共用儲存空間中的模型中繼資料，包括 NFS、CIFS/SMB 和 CephFS。macOS 和 Windows 繼續檢查已知的本機模型目錄。使用 `--skip-shared-model-discovery` 關閉自動共用探索，或使用 `--shared-model-dir /mnt/models` 選擇共用目錄。

自動共用掃描在獨立程序中執行，並限制時間和項目數量。僅以目前帳戶的讀取權限檢查中繼資料，不對整個權重檔案計算雜湊。等效掛載會去除重複。收集器不會掛載儲存空間或要求認證資訊。請在 `collection.json` 的 `modelDiscovery` 或單獨執行的 `model-discovery.json` 查看權限錯誤、逾時和掃描上限。啟動參數本身無法證明模型正在推論。

自動共用探索適用於預設 Linux 主機掃描和不指定路徑的 AI-BOM。明確指定的本機目標、排除路徑、映像掃描及僅使用輸入檔案的執行保留原有範圍。Docker 磁碟區和 Kubernetes PVC 僅在收集器的掛載命名空間中以受支援檔案系統可見時才納入掃描。未掛載或無法存取的儲存空間不在涵蓋範圍內。

## 離線安裝 · Linux amd64

下載 Linux amd64 壓縮檔與對應的 SHA-256 校驗檔，將兩者複製到目標伺服器的空目錄，再執行下列指令。目標伺服器無須安裝 Go、下載套件或設定弱點資料庫。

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

## 輸出檔案 · Linux / macOS / Windows

最後一行會顯示在 `bom-output/` 下建立的目錄。合併清單位於 `bom.cdx.json`，七份獨立清單則位於 `boms/`。

| 檔案 | 記錄內容 |
|---|---|
| `boms/sbom.cdx.json` | 已安裝的套件、函式庫與應用程式 |
| `boms/hbom.cdx.json` | 裝置、韌體與驅動程式 |
| `boms/cbom.cdx.json` | 憑證、演算法等密碼資產 |
| `boms/obom.cdx.json` | 實際觀測到的服務、程序、通訊端與套件之間的關係 |
| `boms/aibom.cdx.json` | 本機模型檔、權重及提供的模型中繼資料 |
| `boms/saasbom.cdx.json` | OpenAPI 文件或服務清單所描述的服務，以及代理配置中聲明的後端 |
| `boms/mbom.cdx.json` | 自動發現掃描範圍內支援的製造JSON與in-toto建置證據。建置證據必須匹配本機產物，簽章真實性仍未驗證。 |

若無對應證據，個別清單的項目可能為空。請查看該清單的證據狀態與 `collection.json` 瞭解原因。請將頂層的一個 `sbom.cdx.json`（建議）或 `sbom.spdx.json` 提交至 Tracker；參見 [Tracker 登錄上限](collector-guide.zh-hant.md#登錄到-tracker)。 預設輸出 CycloneDX 1.6 與 SPDX 2.3。加入 `--cyclonedx-17` 即可同時輸出 CycloneDX 1.7。

重新合併時請複製整個 `boms/` 目錄，保留資訊清單、關係檔及校驗和。將 `run_dir` 設為收集結束時顯示的路徑。

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## 文件

- [離線部署與結果核對](air-gapped.zh-hant.md)
- [收集指令與輸出檔案](collector-guide.zh-hant.md)
- [硬體、密碼與運作證據](asset-inventory.zh-hant.md)
- [服務、AI 模型與製造流程清單](additional-bom.zh-hant.md)
- [支援範圍與收集限制](support-matrix.zh-hant.md)
- [建置與驗證步驟](verification.zh-hant.md)
- [測試紀錄與驗證範圍](verification-results.zh-hant.md)

### 原始碼與測試指南

- [匯入外部資產](internal/assetimport/README.zh-hant.md)
- [平台清單](internal/platforminventory/README.zh-hant.md)
- [產品辨識](internal/products/README.zh-hant.md)
- [Oracle Linux VM](tests/oracle-vm/README.zh-hant.md)
- [Ubuntu VM](tests/ubuntu-vm/README.zh-hant.md)

## 授權與著作人標示

KODA BOM Kit 採用 Apache-2.0 授權。原作者與隨附相依套件的授權資訊請見下列聲明。 [Apache-2.0](../LICENSE) · [原作者聲明](../NOTICE) · [第三方聲明](THIRD_PARTY_NOTICES.zh-hant.md)
