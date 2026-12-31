<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <strong>日本語</strong>
  <a href="README.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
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
  <a href="support-matrix.ja.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## 収集品質と範囲 · 0.2.6

個別BOMを出力する既定の収集と `ai-bom` / `domain-bom` は `collection-quality.json` と `collection-quality.html` を生成します。単独マージとSPDX専用出力では生成しません。HTMLはサーバーなしで開けます。件数は観測候補と記録された失敗を示します。独立した基準台帳がなければ、全資産の収集率は不明です。

Linuxではwheelメタデータとバージョン宣言のあるコピー済みPythonモジュールも識別します。インストール済みとは断定できません。SaaSBOMは許可範囲のnginx・Apache include、OpenAPI JSON、アプリのURL宣言を読みます。実際の使用は確認しません。MBOMは範囲内の対応製造JSONとin-totoビルド証拠を検出します。ビルド証拠には一致するローカル成果物が必要で、署名の真正性は未検証です。

AI検出は十分なモデル根拠を持つ `settings.json` に対応します。メタデータ読み取りは既定32,768回、`--model-metadata-read-limit` で最大262,144回です。単一のローカル `--model-dir` で単独モデルファイル検出を続けるには、相対パス `nextCursor` を `ai-bom --model-start-after` に渡してください。両方の結果を保存して診断を確認します。共有検出の時間・件数制限は別です。

HBOMは取得できるmacOS・Windowsの物理・論理CPU数を記録します。Linux CBOMは20件超の証明書束と許可された信頼ストアを読み、解析・権限・サイズ制限を報告します。WindowsのMyストアも公開証明書のみ対象です。秘密鍵は出力せず、PFX/P12には公開証明書のエクスポートが必要です。Linux OBOMはファイル除外を保ち、`/run` のプロセス・ソケットを観測して所有者不明を報告します。


<p align="center"><strong>Linux · macOS · Windows — 3 つの OS すべてで 7 種類の BOM と統合版を生成します。</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>v0.2.6 をダウンロード</b></a> ·
  原作者 <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">公式リポジトリ</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.ja.md)** — 収集結果の比較、NVIDIA の観測、オフライン署名、モデル重みのハッシュ計算の再開方法を紹介します。

## GitHub からインストール

インストーラーがユーザーの `PATH` にコマンドを登録します。Bash、Zsh または Windows PowerShell で以下を実行し、更新と削除に使うスクリプトを保管してください。

インストール前に SHA-256 を確認します。すでにインストール済みの場合は最新のスクリプトを取得し、更新コマンドを実行してください。

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

更新 — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · 削除 — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

更新 — `.\install.ps1 -Replace` · 削除 — `.\install.ps1 -Uninstall`

削除時はインストーラーが追加した `PATH` 項目だけを取り除き、既存のパスと結果は残します。ほかの端末は開き直してください。

### インストール後の初回実行

書き込み可能な場所で `koda-bom` を実行します。3 つの OS すべてで 7 種類の BOM と統合版を生成します。最後の行に `./bom-output/` 内の新しい結果フォルダーが表示されます。 [OS 別の収集範囲](support-matrix.ja.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Linux ホストの収集 | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

状態と不足の理由を確認するファイル `collection.json` (`status`, `issues`). **0** — 完了 · **3** — 部分収集 · **2** — 失敗.

macOS と Windows では収集範囲が限定されるため、終了コード 3 と `platform_scope` が表示されます。他の問題も確認してください。

macOS と Windows でも `koda-bom` は LM Studio、Ollama、Hugging Face のモデル保存先を自動検索します。`--model-dir` で検索先を指定し、`--skip-model-discovery` で自動検索を無効にできます。ファイルだけでは推論中かどうかは分かりません。

Linux では `koda-bom` と `koda-bom ai-bom` が、現在見えるマウント済みの共有ストレージからモデルのメタデータを自動検出します。NFS、CIFS/SMB、CephFS などに対応します。macOS と Windows は既知のローカルモデル保存先を調べます。自動共有検出を無効にするには `--skip-shared-model-discovery`、共有ディレクトリを選ぶには `--shared-model-dir /mnt/models` を使います。

共有の自動検出は時間と件数を制限した別プロセスで実行します。現在のアカウントの読み取り権限でメタデータを確認し、重みファイル全体のハッシュは計算しません。同じマウントの重複検査を防ぎます。ストレージのマウントや認証情報の要求は行いません。権限不足、タイムアウト、検査上限は `collection.json` の `modelDiscovery` または単独実行の `model-discovery.json` で確認できます。起動引数だけでは推論を確認できません。

自動共有検出は既定の Linux ホスト収集とパス指定のない AI-BOM に適用されます。指定したローカル対象、除外パス、イメージ検査、入力ファイルのみの実行は既存の範囲を維持します。Docker ボリュームと Kubernetes PVC は、収集プロセスのマウント名前空間に対応ファイルシステムとして見える場合のみ対象です。未マウントまたはアクセス不能なストレージは対象外です。

## オフラインインストール · Linux amd64

Linux amd64 用のアーカイブと対応する SHA-256 ファイルをダウンロードし、対象サーバーの空のディレクトリに移して次のコマンドを実行します。対象サーバーに Go や脆弱性データベースを導入する必要はなく、パッケージのダウンロードも不要です。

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

## 出力ファイル · Linux / macOS / Windows

最後の行に、`bom-output/` 配下に作成したディレクトリが表示されます。統合版は `bom.cdx.json`、7 種類の個別 BOM は `boms/` にあります。

| ファイル | 記録内容 |
|---|---|
| `boms/sbom.cdx.json` | インストール済みのパッケージ、ライブラリ、アプリケーション |
| `boms/hbom.cdx.json` | デバイス、ファームウェア、ドライバー |
| `boms/cbom.cdx.json` | 証明書やアルゴリズムなどの暗号資産 |
| `boms/obom.cdx.json` | サービス、プロセス、ソケット、パッケージ間で観測した関係 |
| `boms/aibom.cdx.json` | ローカルのモデルファイル、重み、提供されたメタデータ |
| `boms/saasbom.cdx.json` | OpenAPI 文書またはサービス定義に記載されたサービスと、プロキシ設定で宣言されたバックエンド |
| `boms/mbom.cdx.json` | は範囲内の対応製造JSONとin-totoビルド証拠を検出します。ビルド証拠には一致するローカル成果物が必要で、署名の真正性は未検証です。 |

ホストで証跡が見つからなかった BOM の項目は空になる場合があります。各 BOM の証跡ステータスと `collection.json` で理由を確認してください。Tracker には最上位の `sbom.cdx.json`（推奨）または `sbom.spdx.json` を 1 つ登録します。[Tracker の登録上限](collector-guide.ja.md#tracker-に登録する)を参照してください。 既定の形式は CycloneDX 1.6 と SPDX 2.3 です。`--cyclonedx-17` を追加すると CycloneDX 1.7 も同時に出力します。

再統合するには、マニフェスト、関係、チェックサムを含む `boms/` ディレクトリ全体をコピーします。`run_dir` には収集の最後に表示されたパスを設定してください。

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## ドキュメント

- [閉域網への持ち込みと結果の確認](air-gapped.ja.md)
- [収集コマンドと出力ファイル](collector-guide.ja.md)
- [ハードウェア・暗号・稼働状況の証跡](asset-inventory.ja.md)
- [サービス・AI モデル・製造工程の定義](additional-bom.ja.md)
- [対応範囲と収集の制約](support-matrix.ja.md)
- [ビルドと検証の手順](verification.ja.md)
- [試験結果と検証範囲](verification-results.ja.md)

### ソースと検証環境

- [外部資産の取り込み](internal/assetimport/README.ja.md)
- [プラットフォーム別の収集](internal/platforminventory/README.ja.md)
- [製品の識別](internal/products/README.ja.md)
- [Oracle Linux VM](tests/oracle-vm/README.ja.md)
- [Ubuntu VM](tests/ubuntu-vm/README.ja.md)

## ライセンスと著作者表示

KODA BOM Kit のライセンスは Apache-2.0 です。原作者と同梱する依存コンポーネントの表示は以下を参照してください。 [Apache-2.0](../LICENSE) · [原作者の表示](../NOTICE) · [サードパーティーの表示](THIRD_PARTY_NOTICES.ja.md)
