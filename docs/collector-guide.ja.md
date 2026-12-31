# KODA BOM Kit — 収集コマンドと出力ファイル

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <strong>日本語</strong>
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
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## 収集品質と範囲 · 0.2.6

個別BOMを出力する既定の収集と `ai-bom` / `domain-bom` は `collection-quality.json` と `collection-quality.html` を生成します。単独マージとSPDX専用出力では生成しません。HTMLはサーバーなしで開けます。件数は観測候補と記録された失敗を示します。独立した基準台帳がなければ、全資産の収集率は不明です。

Linuxではwheelメタデータとバージョン宣言のあるコピー済みPythonモジュールも識別します。インストール済みとは断定できません。SaaSBOMは許可範囲のnginx・Apache include、OpenAPI JSON、アプリのURL宣言を読みます。実際の使用は確認しません。MBOMは範囲内の対応製造JSONとin-totoビルド証拠を検出します。ビルド証拠には一致するローカル成果物が必要で、署名の真正性は未検証です。

AI検出は十分なモデル根拠を持つ `settings.json` に対応します。メタデータ読み取りは既定32,768回、`--model-metadata-read-limit` で最大262,144回です。単一のローカル `--model-dir` で単独モデルファイル検出を続けるには、相対パス `nextCursor` を `ai-bom --model-start-after` に渡してください。両方の結果を保存して診断を確認します。共有検出の時間・件数制限は別です。

HBOMは取得できるmacOS・Windowsの物理・論理CPU数を記録します。Linux CBOMは20件超の証明書束と許可された信頼ストアを読み、解析・権限・サイズ制限を報告します。WindowsのMyストアも公開証明書のみ対象です。秘密鍵は出力せず、PFX/P12には公開証明書のエクスポートが必要です。Linux OBOMはファイル除外を保ち、`/run` のプロセス・ソケットを観測して所有者不明を報告します。


## インストール後の初回実行

[インストールと初回実行](README.ja.md)

インストーラーがユーザーの `PATH` にコマンドを登録します。Bash、Zsh または Windows PowerShell で以下を実行し、更新と削除に使うスクリプトを保管してください。

書き込み可能な場所で `koda-bom` を実行します。3 つの OS すべてで 7 種類の BOM と統合版を生成します。最後の行に `./bom-output/` 内の新しい結果フォルダーが表示されます。

```sh
koda-bom
```

削除時はインストーラーが追加した `PATH` 項目だけを取り除き、既存のパスと結果は残します。ほかの端末は開き直してください。

インストール後は例の `./koda-bom` を `koda-bom` に置き換えます。補助スクリプトはオフライン版に含まれます。

状態と不足の理由を確認するファイル `collection.json` (`status`, `issues`). **0** — 完了 · **3** — 部分収集 · **2** — 失敗.

macOS と Windows では収集範囲が限定されるため、終了コード 3 と `platform_scope` が表示されます。他の問題も確認してください。

macOS と Windows でも `koda-bom` は LM Studio、Ollama、Hugging Face のモデル保存先を自動検索します。`--model-dir` で検索先を指定し、`--skip-model-discovery` で自動検索を無効にできます。ファイルだけでは推論中かどうかは分かりません。

Linux では `koda-bom` と `koda-bom ai-bom` が、現在見えるマウント済みの共有ストレージからモデルのメタデータを自動検出します。NFS、CIFS/SMB、CephFS などに対応します。macOS と Windows は既知のローカルモデル保存先を調べます。自動共有検出を無効にするには `--skip-shared-model-discovery`、共有ディレクトリを選ぶには `--shared-model-dir /mnt/models` を使います。

共有の自動検出は時間と件数を制限した別プロセスで実行します。現在のアカウントの読み取り権限でメタデータを確認し、重みファイル全体のハッシュは計算しません。同じマウントの重複検査を防ぎます。ストレージのマウントや認証情報の要求は行いません。権限不足、タイムアウト、検査上限は `collection.json` の `modelDiscovery` または単独実行の `model-discovery.json` で確認できます。起動引数だけでは推論を確認できません。

自動共有検出は既定の Linux ホスト収集とパス指定のない AI-BOM に適用されます。指定したローカル対象、除外パス、イメージ検査、入力ファイルのみの実行は既存の範囲を維持します。Docker ボリュームと Kubernetes PVC は、収集プロセスのマウント名前空間に対応ファイルシステムとして見える場合のみ対象です。未マウントまたはアクセス不能なストレージは対象外です。

## 0.1.17 · モデル重みのハッシュ

Linux の収集コマンドに追加します。同じ起動中に完了した変更のないファイルの署名済み記録だけを再利用します。中断したファイルは先頭から読み直します。鍵は対象外に置きます。 `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

ext4、XFS、Btrfs、tmpfs でのキャッシュの既定期限は24時間です。次の値はハッシュ処理だけの稼働率（%）、バッファー（MiB）、読み取り速度（MiB/s）です。

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · オフライン署名

Ed25519 秘密鍵（PKCS#8 PEM）は結果の外に保管します。別途信頼を確認した公開鍵（SPKI PEM）で検証します。 `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · プロセスと証明書の証拠

プロセス識別情報と読み込んだライブラリを照合します。設定に記載された証明書のパスだけでは、クライアントが受け取った証明書を確認できません。

## 0.1.14 · NVIDIA の観測

同じ Linux ホストで nvidia-smi による記録直後に収集します。起動引数だけでは実際のコンテキスト長は確定できません。 `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · 収集結果の比較

収集結果のディレクトリを2つと新しい出力先を指定します。範囲が不明な場合、`not_observed` は削除を意味しません。 `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · 収集の網羅性

`collection.json` の `completeness` はライセンス、実行ファイルの所有元、ファームウェア、モデルの観測数を示します。`integrity.packages` の `checkedFiles` を `targetFiles` で割った確認率には不一致も含むため、`modifiedFiles`、`missingFiles`、`skipReasons` も確認します。共有ファイルは全体で一度、各所有元で一度数えます。複数の対象は `targets[].integrity` を参照してください。

## 対象を選ぶ

実行中のホストでは OS、パッケージ、コンテナと読み取り可能なハードウェアを収集します。ディレクトリを指定するとその配下を、イメージを指定するとエクスポート済みの Docker／OCI アーカイブを調べます。1 回の実行で選べる入力形式は 1 種類です。既定の上限は通常ファイル 100 万件と 30 分です。`--max-files 0 --timeout 0` でこの 2 つを解除しても、アクセス権やアーカイブ解析の上限は残ります。

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## 複数のディレクトリを調べる

シェルスクリプトには対象と、任意で出力先の親ディレクトリを渡します。`--no-context` で実行し、対象に `/` は指定できません。空白のあるパスは引用符で囲みます。`--exclude-dir` はディレクトリ、`--exclude` はパターンを除外します。複数の対象は範囲が重ならないようにし、除外ディレクトリは絶対パスで指定します。統合後も `target-1`、`target-2` と検出位置が残ります。

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## ライブパッチの状態を読む

ホスト収集は sysfs のカーネル状態を読みます。任意のスクリプトはインストール済みの Canonical Livepatch、Ksplice、Uptrack に問い合わせ、出力を整形します。現在の証跡として扱うには、ブートとカーネルが一致し、取得から 24 時間以内である必要があります。記録がない場合、個別の CVE が修正されたかどうかは判断できません。

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## 運用グラフの再生成と再統合

OBOM は待ち受けソケット、プロセス、インストール済みパッケージを関連付けます。バインド先だけでは外部からの到達性は分かりません。エクスポートした観測を `--kubernetes-evidence` や `--network-evidence` で追加できます。`set_dir` には分割で作成した `bom-set.json` のディレクトリを指定し、関係ファイルとチェックサムも一緒に保管します。旧名 `mlbom.cdx.json` のセットも再統合できます。プロセスのコンポーネントは実行ファイル名で命名され、PID は `koda:obom:pid` に保持されます。

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## ほかの BOM に証跡を与える

AI モデルの配置ディレクトリを指定します。SaaS や製造工程にはサービス定義や工程のマニフェストを渡します。`--asset-evidence` は Redfish デバイス、ファームウェア、暗号資産の証跡を取り込みます。ビルド SBOM と実物の対応は SHA-256 の一致で確認します。入力形式は末尾のガイドに掲載しています。

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## IBM AIX と Oracle の記録を取り込む

スクリプトを AIX 上で実行し、Linux の解析ホストで取り込みます。Oracle Home の所有者が保存した OPatch 出力と、必要に応じ DBA の SQL パッチ履歴を指定します。異なる Home を最大 8 件扱えます。Listener のバージョン判定には同じ Home の証拠を使い、パッチ ID は該当するベンダーの告知と照合します。

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## 配備済みの依存関係を調べる

npm と pnpm は配置場所、peer の解決先、バージョンを照合します。静的 JavaScript は jQuery、jQuery UI、Fancytree が対象です。Go は埋め込みビルド情報、Rust ELF は cargo-auditable、.NET は .deps.json と配備済みのマネージド DLL、Ruby はインストール済み gemspec を使用します。Java は WAR、EAR、Spring Boot の入れ子アーカイブ内の位置を保持します。展開済みの `WEB-INF/lib` にある JAR も、WAR 内と同じく内蔵 POM で関連付けます。宣言した座標とバージョンが配備済み JAR と完全に一致すれば、Spring 5 のように Maven メタデータのない JAR にも関連付けます。座標が不明な項目は未確定のままです。

## 配備物と供給元の SBOM を比較する

WAR または EAR と、そのアーカイブ自体の SHA-256 を含む CycloneDX 1.4–1.7 または SPDX 2.3 文書を指定します。`reconcile.json` の `common`、`observedOnly`、`supplierOnly`、`unresolved` を確認し、Tracker には観測した SBOM を登録します。上限は配備物 512 MiB、供給元の SBOM 32 MiB です。

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## 収集範囲を検証する

ビルドまたは QA ホストで変更のない同一の配備物を KODA、Syft、Trivy で比較します。比較スクリプトには Python 3.11 以降が必要です。確認済みの構成要素と依存関係には `--expected`、回帰検査には `--baseline` を使います。任意の Tracker 検証では指定したテストサービスにアップロードします。保存後のグラフは `--normalized-bom-command` で照合できます。

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## Tracker に登録する

KODA SBOM Tracker は 1 回の登録につき SBOM ファイルを 1 つ受け付けます。以下の上限は Tracker の既定値です。

- SBOM ファイルを **1 つ**だけアップロードします。結果ディレクトリ全体をまとめたアーカイブは拒否されます。アーカイブにする場合は、その SBOM ファイルだけを ZIP・TAR・TAR.GZ・7Z に入れます。`sbom.cdx.json.gz` のように gzip だけで圧縮したファイルには対応していません。
- **CycloneDX を推奨します。** Tracker は SPDX を CycloneDX に変換します。SPDX のファイル項目、`koda:host:*`・`koda:container:*` 注釈、ハードウェアの上下関係（`CONTAINS`）は保存された原本文書のプロパティにだけ残ります。
- 1 回の登録で扱える構成要素は 50,000 個（`TRACKER_MAX_SBOM_COMPONENTS`）までです。128 MiB を超える CycloneDX 1.6/1.7 JSON は大容量処理の経路で扱います。
- SPDX は空白を除いた後で 128 MiB、JSON 項目 400 万個（`TRACKER_MAX_SBOM_JSON_ITEMS`）、パッケージ 50,000 個までです。ファイル項目が多いホスト全体の収集結果は、ファイルが小さくてもこの上限を超えることがあります。128 MiB を超える SPDX は受け付けないため、大規模ホストは CycloneDX で登録します。
- 大規模ホストの CycloneDX は、Tracker 管理者が **설정 > 처리 한도**（設定 > 処理上限）画面またはサーバーの `.env`（`TRACKER_MAX_SBOM_*`）で構成要素・依存関係・参照数の上限を上げれば 1 回で登録できます。画面にはサーバーのメモリから計算した推奨最大値も表示されます。設定値と例は Tracker のトラブルシューティング文書の大容量 SBOM の項にあります。上限を上げられない場合は、`containers/<名前>/` のコンテナー別 SBOM を個別に登録するか、アプリケーションのディレクトリごとに分けて収集します。
- `inventory.syft.json`、`assets.json`、`collection.json`、`context.json`、`SHA256SUMS` は登録せず証跡として保管します。収集の要約は SBOM 内のプロパティとして一緒に渡されます。

## 結果を読む

`run_dir` に収集結果のパスを設定します。終了コードは 0 が完了、3 が部分収集、2 が失敗です。上限・欠落・エラーは `collection.json`、稼働時の関係は `context.json`、機器や証明書の証跡は `assets.json` を確認します。各コンテナとイメージにも個別のチェックサムがあります。バージョンと日付だけでは脆弱性は判定できません。

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` は、コレクターを実行した組織を SBOM の作成者として、実行で生成されるすべての文書の `metadata.authors` と SPDX の `Organization:` 作成者に記録します。スキャン、`aix-import`、`asset-import`、`platform-inventory`、`obom`、`domain-bom`、`ai-bom` で指定できます。指定しない場合は作成者を書き込まず、`metadata.tools` には koda-bom だけが入ります。`metadata.lifecycles` は、稼働中のホスト、そのコンテナ、取り込んだホスト記録では `operations`、ディレクトリ、イメージ、単独の `domain-bom` では `post-build` です。起動スクリプト `scan-directory.sh` と `collect-livepatch-status.sh` も `--author` をそのまま渡します。`sbom.cdx.json` とその1.7ファイルは同じ `serialNumber` を持ちます。

RPM のベンダーなど記録された組織は、コンポーネントの `supplier` になります。各ソフトウェアコンポーネントは、コレクターが判定できなかった項目を `koda:component:unknown` に、把握していても書き出さない項目を `koda:component:withheld` に、`producer`、`version`、`identifier`、`hash`、`license` のカンマ区切りの一覧で示します。パッケージに記録されたメンテナーや作者は個人の連絡先なので書き出しません。パッケージデータベースにはインストール済みパッケージ自体のハッシュがありません。そのため、RPM・dpkg・apk が記録した実行ファイルと共有ライブラリを読み取り、SHA-256 とパスをそのパッケージの `koda:integrity:sha256` プロパティ（SPDX では注釈）に `sha256sum -c` が読める形式で記録します。そうしたファイルがないパッケージだけ `hash` が unknown のままです。スキャン対象は、ほかのどのコンポーネントからも依存されていないすべてのコンポーネントに依存し、`compositions` は `incomplete` の主張が対象とするターゲットを示します。

コレクターは出力に署名しません。作成者の署名が必要な場合は、組織の鍵で、たとえば `gpg --detach-sign SHA256SUMS` のように `SHA256SUMS` に署名し、署名を収集結果と一緒に渡してください。

## 別のマシンでビルドする

ビルドホストには Go と Python 3 が必要です。このリリースでは Go 1.26.11 を使いました。別の Go を使う場合は検証済み実行ファイルと SHA-256 を指定します。オフラインビルドには取得済みモジュールのキャッシュが必要です。配布アーカイブは Linux amd64 用で、ソースからは Linux ARM64 にもビルドできます。来歴は `release.json` に保存されます。

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## ドキュメント

- [閉域網への持ち込みと結果の確認](air-gapped.ja.md)
- [ハードウェア・暗号・稼働状況の証跡](asset-inventory.ja.md)
- [サービス・AI モデル・製造工程の定義](additional-bom.ja.md)
- [対応範囲と収集の制約](support-matrix.ja.md)
- [ビルドと検証の手順](verification.ja.md)
- [試験結果と検証範囲](verification-results.ja.md)
