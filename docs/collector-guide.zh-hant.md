# KODA BOM Kit — 收集指令與輸出檔案

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="collector-guide.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <strong>繁體中文</strong>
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

## 收集品質與範圍 · 0.2.6

預設的個別BOM收集及 `ai-bom` / `domain-bom` 會產生 `collection-quality.json` 和 `collection-quality.html`。單獨合併與僅SPDX輸出不產生這些報告。HTML可直接在本機開啟。計數表示已發現候選項與記錄的失敗。沒有獨立基準清單時，全部資產的收集率未知。

Linux也識別wheel中繼資料與宣告版本的複製式Python模組，但這些證據不能證明已安裝。SaaSBOM讀取允許範圍內的nginx/Apache include、OpenAPI JSON及應用程式URL宣告，不能證明實際使用。MBOM自動發現掃描範圍內支援的製造JSON與in-toto建置證據。建置證據必須匹配本機產物，簽章真實性仍未驗證。

AI收集支援具有充分模型證據的 `settings.json`。中繼資料讀取預設限制32,768次，可用 `--model-metadata-read-limit` 設定至262,144次。要繼續單一本機 `--model-dir` 中的獨立模型檔案收集，將相對路徑 `nextCursor` 傳給 `ai-bom --model-start-after`。請保留兩次結果並檢查診斷。共用儲存仍有獨立的時間與項目限制。

HBOM記錄可取得的macOS和Windows實體、邏輯CPU數。Linux CBOM讀取超過20張憑證的包與允許的信任庫，並報告解析、權限和大小限制。Windows也讀取My庫中的公開憑證。不匯出私密金鑰，PFX/P12需要匯出公開憑證。Linux OBOM保留檔案排除規則，同時觀測 `/run` 程序與通訊端中繼資料並報告未知擁有者。


## 首次執行

[安裝與首次執行](README.zh-hant.md)

安裝程式會將指令加入使用者 `PATH`。請在 Bash、Zsh 或 Windows PowerShell 中執行以下指令，並保留指令碼以供更新和解除安裝。

在可寫入的目錄中執行 `koda-bom`。三種系統都會產生七種 BOM 和合併版。最後一行顯示 `./bom-output/` 下新建的結果目錄。

```sh
koda-bom
```

解除安裝只會移除安裝程式新增的 `PATH` 項目，保留既有路徑與結果。請重新開啟其他終端機。

安裝後請將範例中的 `./koda-bom` 換成 `koda-bom`。離線壓縮檔包含輔助指令碼。

查看狀態和缺漏原因的檔案 `collection.json` (`status`, `issues`). **0** — 完成 · **3** — 部分收集 · **2** — 失敗.

macOS 和 Windows 的清查範圍有限，因此會顯示結束代碼 3 和 `platform_scope`。請一併檢查其他問題。

在 macOS 和 Windows 上，`koda-bom` 會自動檢查 LM Studio、Ollama 和 Hugging Face 模型目錄。使用 `--model-dir` 指定其他目錄，或以 `--skip-model-discovery` 關閉自動搜尋。僅憑檔案無法確認模型是否正在推論。

在 Linux 上，`koda-bom` 和 `koda-bom ai-bom` 自動探索目前可見、已掛載且受支援的共用儲存空間中的模型中繼資料，包括 NFS、CIFS/SMB 和 CephFS。macOS 和 Windows 繼續檢查已知的本機模型目錄。使用 `--skip-shared-model-discovery` 關閉自動共用探索，或使用 `--shared-model-dir /mnt/models` 選擇共用目錄。

自動共用掃描在獨立程序中執行，並限制時間和項目數量。僅以目前帳戶的讀取權限檢查中繼資料，不對整個權重檔案計算雜湊。等效掛載會去除重複。收集器不會掛載儲存空間或要求認證資訊。請在 `collection.json` 的 `modelDiscovery` 或單獨執行的 `model-discovery.json` 查看權限錯誤、逾時和掃描上限。啟動參數本身無法證明模型正在推論。

自動共用探索適用於預設 Linux 主機掃描和不指定路徑的 AI-BOM。明確指定的本機目標、排除路徑、映像掃描及僅使用輸入檔案的執行保留原有範圍。Docker 磁碟區和 Kubernetes PVC 僅在收集器的掛載命名空間中以受支援檔案系統可見時才納入掃描。未掛載或無法存取的儲存空間不在涵蓋範圍內。

## 0.1.17 · 模型權重雜湊

在 Linux 收集命令中加入下列選項。僅重用此次開機期間未變更檔案的已簽署完成紀錄。中斷的檔案從頭讀取。金鑰放在收集範圍外。 `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

ext4、XFS、Btrfs 和 tmpfs 的快取預設有效期為 24 小時。下列參數僅控制雜湊工作的執行時間比例（%）、緩衝區（MiB）和讀取速度（MiB/s）。

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · 離線簽章

將 Ed25519 私密金鑰（PKCS#8 PEM）存放於結果目錄外。使用另行確認可信的公開金鑰（SPKI PEM）驗證。 `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · 程序與憑證證據

同時核對程序識別資訊和已載入的函式庫。服務設定中的憑證路徑無法證明用戶端實際收到的憑證。

## 0.1.14 · NVIDIA 觀測

在同一 Linux 主機以 nvidia-smi 記錄後立即收集。僅靠啟動參數無法確認實際上下文長度。 `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · 比較收集結果

指定兩個收集結果目錄與新的輸出路徑。範圍不明時，`not_observed` 不表示已刪除。 `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · 收集完整性

`collection.json` 的 `completeness` 統計授權、執行檔所屬套件、韌體和模型的觀測資料。`integrity.packages` 中的 `checkedFiles` 除以 `targetFiles` 即為查核率。查核數包含不符項目，請一併查看 `modifiedFiles`、`missingFiles` 和 `skipReasons`。共用檔案在全域計一次，在每個所屬套件各計一次。多個目標請查看 `targets[].integrity`。

## 選擇收集範圍

在運作中的主機上執行，可收集作業系統、套件、容器及有權讀取的硬體資料。目錄掃描僅涵蓋指定目錄樹，映像掃描則讀取已匯出的 Docker 或 OCI 封存檔。每次執行選擇一種輸入。預設上限為一百萬個一般檔案與 30 分鐘。`--max-files 0 --timeout 0` 可解除這兩項上限，但權限、檔案系統邊界及封存檔解析限制仍然有效。

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## 掃描一個或多個目錄

腳本接受目標目錄及選用的輸出父目錄，以 `--no-context` 執行，且不接受 `/` 作為目標。含空白的路徑要加引號。用 `--exclude-dir` 排除目錄，以 `--exclude` 排除符合模式的項目。多個目標不得重疊，排除目錄要使用絕對路徑。合併後會保留 `target-1`、`target-2` 與實際發現位置。

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## 讀取核心即時修補證據

主機掃描從 sysfs 讀取核心即時修補狀態。選用腳本會查詢已安裝的 Canonical Livepatch、Ksplice 或 Uptrack 用戶端並整理輸出。匯入的報告必須符合這次開機及核心，且在 24 小時內取得，才算作目前狀態。缺少項目無法判定某個 CVE 是否已修補。

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## 重建運作關係或合併清單

主機 OBOM 關聯接聽通訊端、程序與已安裝的套件。單憑本機繫結位址無法判斷外部是否可連線。可用 `--kubernetes-evidence` 或 `--network-evidence` 匯入對應觀測。將 `set_dir` 設為分割後含 `bom-set.json` 的目錄，保留關係檔與校驗和。採用舊檔名 `mlbom.cdx.json` 的封存資料集也可合併。程序元件以其可執行檔命名，PID 保存在 `koda:obom:pid`。

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## 為其他清單提供證據

將 AI 收集器指向本機模型目錄。SaaS 與製造流程需要服務或製程清單。用 `--asset-evidence` 匯入 Redfish 裝置、韌體或密碼資產證據。僅在 SHA-256 相符時，才會將建置清單與實際產物連結。輸入格式請見文末指南。

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## 匯入 IBM AIX 與 Oracle 紀錄

在 AIX 上執行收集腳本，然後在 Linux 分析主機上匯入。提供 Oracle Home 擁有者儲存的 OPatch 輸出，也可提供 DBA 匯出的 SQL 修補歷程。最多支援八個不同的 Home。判定 Listener 版本需要同一 Home 的證據。請依適用的廠商公告核對修補程式 ID。

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## 辨識已部署的相依項目

npm 與 pnpm 依實際安裝位置、peer 解析結果及版本判定相依關係。靜態 JavaScript 涵蓋 jQuery、jQuery UI 與 Fancytree。Go 使用內嵌建置資訊，Rust ELF 讀取 cargo-auditable 資料。.NET 將 .deps.json 與部署的受控 DLL 比對，Ruby 使用已安裝的 gemspec。Java 保留巢狀 WAR、EAR 與 Spring Boot 函式庫的路徑。已解開的 `WEB-INF/lib` 中的 JAR 也與 WAR 內相同，依內嵌 POM 建立關係。宣告的座標與版本和已部署的 JAR 完全一致時，即使該 JAR 沒有 Maven 中繼資料（如 Spring 5）也會建立關係。座標不明的項目維持未解析狀態。

## 比對部署檔與供應商清單

提供一個 WAR 或 EAR，以及含該封存檔本身 SHA-256 的 CycloneDX 1.4–1.7 或 SPDX 2.3 文件。在 `reconcile.json` 查看 `common`、`observedOnly`、`supplierOnly` 與 `unresolved`。向 Tracker 提交實測 SBOM。部署檔上限為 512 MiB，供應商 SBOM 為 32 MiB。

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## 驗證涵蓋範圍

在建置或測試主機上，以 KODA、Syft、Trivy 比對同一份未變動的部署內容。比較腳本需要 Python 3.11 以上版本。透過 `--expected` 指定已確認的元件及相依關係，以 `--baseline` 檢查迴歸。選用的 Tracker 測試會上傳至指定測試服務。可透過 `--normalized-bom-command` 核對儲存後的關係圖。

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## 登錄到 Tracker

KODA SBOM Tracker 每次登錄只接受一個 SBOM 檔案。以下上限為 Tracker 預設值。

- 只上傳**一個** SBOM 檔案。包含整個結果目錄的壓縮檔會被拒絕；壓縮檔只能放入該 SBOM 檔案（ZIP、TAR、TAR.GZ 或 7Z）。不支援 `sbom.cdx.json.gz` 這類僅以 gzip 壓縮的檔案。
- **建議使用 CycloneDX。** Tracker 會將 SPDX 轉換為 CycloneDX；SPDX 的檔案項目、`koda:host:*`/`koda:container:*` 註記與硬體上下關係（`CONTAINS`）只保留在已儲存原始文件的屬性中。
- 每次登錄最多 50,000 個元件（`TRACKER_MAX_SBOM_COMPONENTS`）。超過 128 MiB 的 CycloneDX 1.6/1.7 JSON 會走大型文件處理路徑。
- SPDX 在移除空白後上限為 128 MiB、JSON 項目 400 萬個（`TRACKER_MAX_SBOM_JSON_ITEMS`）與套件 50,000 個。檔案項目眾多的整台主機收集結果，即使檔案不大也可能超過上限。不接受超過 128 MiB 的 SPDX，大型主機請以 CycloneDX 登錄。
- 大型主機的 CycloneDX 結果，在 Tracker 管理員於 **설정 > 처리 한도**（設定 > 處理上限）畫面或伺服器 `.env`（`TRACKER_MAX_SBOM_*`）提高元件、相依關係與參照數上限後，即可一次登錄。畫面也會顯示依伺服器記憶體計算的建議最大值；設定值與範例見 Tracker 疑難排解文件的大型 SBOM 章節。若無法提高上限，請分別登錄 `containers/<名稱>/` 下各容器的 SBOM，或依應用程式目錄分開收集。
- `inventory.syft.json`、`assets.json`、`collection.json`、`context.json` 與 `SHA256SUMS` 不登錄，作為證據保存；收集摘要會以屬性形式隨 SBOM 一併傳遞。

## 解讀收集結果

將 `run_dir` 設為收集器輸出的路徑。結束碼 0 表示完成、3 表示部分結果、2 表示失敗。在 `collection.json` 查看上限、遺漏與錯誤，在 `context.json` 查看執行時關係，在 `assets.json` 查看裝置或憑證證據。每個容器或映像目錄均有獨立校驗和。僅憑版本與日期無法判斷弱點狀態。

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` 將執行收集器的組織記錄為 SBOM 作者，寫入本次執行每份文件的 `metadata.authors`，以及 SPDX 的 `Organization:` 建立者。掃描、`aix-import`、`asset-import`、`platform-inventory`、`obom`、`domain-bom` 與 `ai-bom` 皆可使用。未指定時不寫入作者，`metadata.tools` 只包含 koda-bom。`metadata.lifecycles` 對線上主機、其容器與匯入的主機紀錄為 `operations`，對目錄、映像與獨立的 `domain-bom` 為 `post-build`。啟動腳本 `scan-directory.sh` 與 `collect-livepatch-status.sh` 也會原樣傳遞 `--author`。`sbom.cdx.json` 與其1.7檔案使用同一個 `serialNumber`。

記錄到的組織（例如 RPM 的 vendor）會成為元件的 `supplier`。每個軟體元件在 `koda:component:unknown` 中說明收集器無法判定的內容，在 `koda:component:withheld` 中說明已知但刻意省略的內容，值為 `producer`、`version`、`identifier`、`hash`、`license` 的逗號分隔清單。套件中記錄的維護者或作者屬於個人聯絡資訊，因此省略。套件資料庫不保存已安裝套件本身的雜湊。因此收集器會讀取 RPM、dpkg 或 apk 記錄的可執行檔和共享程式庫，並將其 SHA-256 和路徑以 `sha256sum -c` 可讀取的格式記錄在所屬套件的 `koda:integrity:sha256` 屬性中（SPDX 中為註解）；只有沒有這類檔案的套件，`hash` 才維持 unknown。被掃描的目標相依於所有未被其他元件相依的元件，`compositions` 列出其 `incomplete` 聲明所涵蓋的目標。

收集器不會為其輸出簽章。如需作者簽章，請以貴組織的金鑰對 `SHA256SUMS` 簽章，例如 `gpg --detach-sign SHA256SUMS`，並將簽章隨收集結果一併交付。

## 在另一台主機建置

建置主機需要 Go 與 Python 3。此版本使用 Go 1.26.11。使用其他 Go 時需提供已驗證的執行檔及 SHA-256。離線建置需要事先填妥的模組快取。發行封存檔適用於 Linux amd64，原始碼也能建置 Linux ARM64 執行檔。建置資訊寫入 `release.json`。

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## 文件

- [離線部署與結果核對](air-gapped.zh-hant.md)
- [硬體、密碼與運作證據](asset-inventory.zh-hant.md)
- [服務、AI 模型與製造流程清單](additional-bom.zh-hant.md)
- [支援範圍與收集限制](support-matrix.zh-hant.md)
- [建置與驗證步驟](verification.zh-hant.md)
- [測試紀錄與驗證範圍](verification-results.zh-hant.md)
