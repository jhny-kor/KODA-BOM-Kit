<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <a href="README.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="README.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="README.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <strong>한국어</strong>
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
  <a href="support-matrix.ko.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## 수집 품질과 범위 · 0.2.6

기본 분리 BOM 수집과 `ai-bom` / `domain-bom` 실행은 `collection-quality.json`과 `collection-quality.html`을 생성합니다. 단독 병합과 SPDX 전용 출력에는 생성하지 않습니다. HTML은 서버 없이 로컬에서 열 수 있습니다. 수치는 발견한 후보와 기록된 실패를 나타냅니다. 독립된 기준 목록이 없으면 전체 자산의 수집률은 측정 불가입니다.

Linux는 wheel 메타데이터와 버전이 선언된 복사형 Python 모듈도 식별합니다. 이것만으로 설치 여부를 입증하지 않습니다. SaaSBOM은 허용된 nginx·Apache include, OpenAPI JSON과 앱 URL 선언을 읽으며 실제 사용 여부는 입증하지 않습니다. MBOM은 검사 범위의 지원 제조 JSON과 in-toto 빌드 증빙을 자동 발견합니다. 빌드 증빙에는 일치하는 로컬 산출물이 필요하며 서명 진위는 검증되지 않습니다.

AI 탐색은 충분한 모델 근거가 있는 `settings.json`도 인식합니다. 모델 메타데이터 한도는 기본 32,768회이며 `--model-metadata-read-limit`로 최대 262,144회까지 지정할 수 있습니다. 하나의 로컬 `--model-dir`에서 단독 모델 파일 탐색을 이어가려면 상대 경로 `nextCursor`를 `ai-bom --model-start-after`에 전달합니다. 두 결과 폴더를 보존하고 진단을 확인하세요. 공유 탐색의 별도 시간·항목 제한은 유지됩니다.

HBOM은 제공 가능한 macOS·Windows 물리·논리 CPU 수를 기록합니다. Linux CBOM은 20개 초과 묶음과 허용된 신뢰 저장소의 공개 인증서를 읽고 파싱·권한·크기 제한을 진단합니다. Windows My 저장소의 공개 인증서도 읽습니다. 개인키는 내보내지 않으며 PFX/P12는 공개 인증서 내보내기가 필요합니다. Linux OBOM은 파일 제외를 유지하면서 `/run` 프로세스·소켓 메타데이터를 관측하고 소유자 미확인 소켓을 보고합니다.


<p align="center"><strong>Linux · macOS · Windows — 세 운영체제 모두 BOM 7종과 병합본을 생성합니다.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>v0.2.6 다운로드</b></a> ·
  원저자 <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">공식 저장소</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.ko.md)** — 수집 결과 비교, NVIDIA 관측, 오프라인 서명, 모델 가중치 해시 계산 재개 방법을 확인하세요.

## GitHub에서 설치

설치 스크립트가 사용자 `PATH`에 명령을 등록합니다. Bash, Zsh 또는 Windows PowerShell에서 아래 명령을 실행하세요. 업데이트와 삭제에 쓸 설치 스크립트는 보관하세요.

설치 전에 SHA-256을 확인합니다. 이미 설치했다면 최신 스크립트를 내려받아 설치 대신 업데이트 명령을 실행하세요.

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

업데이트 — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · 삭제 — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

업데이트 — `.\install.ps1 -Replace` · 삭제 — `.\install.ps1 -Uninstall`

삭제하면 설치 스크립트가 추가한 `PATH` 항목만 정리됩니다. 기존 경로와 수집 결과는 유지됩니다. 이미 열려 있던 다른 터미널은 다시 여세요.

### 설치 후 첫 실행

쓰기 권한이 있는 폴더에서 `koda-bom`만 입력하세요. 세 운영체제 모두 BOM 7종과 병합본을 생성합니다. 마지막 줄에 `./bom-output/` 아래의 새 결과 폴더가 표시됩니다. [운영체제별 수집 범위](support-matrix.ko.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Linux 호스트 수집 | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

상태와 누락 사유는 다음 파일에서 확인하세요 `collection.json` (`status`, `issues`). **0** — 완료 · **3** — 부분 수집 · **2** — 실패.

macOS와 Windows에서는 기본 수집 범위가 제한되어 `platform_scope`와 종료 코드 3이 표시됩니다. 다른 누락 사유도 함께 확인하세요.

macOS와 Windows에서도 `koda-bom`만 실행하면 LM Studio·Ollama·Hugging Face 모델 저장소를 자동 탐색합니다. `--model-dir`을 지정하면 해당 경로만 검사합니다. 자동 탐색을 끄려면 `--skip-model-discovery`를 사용하세요. 모델 파일만으로는 실제 추론 중인지 알 수 없습니다.

Linux에서는 `koda-bom`과 `koda-bom ai-bom`이 현재 보이는 마운트된 공유 스토리지에서 모델 메타데이터를 자동으로 탐색합니다. NFS, CIFS/SMB, CephFS 등을 지원합니다. macOS와 Windows는 알려진 로컬 모델 저장소를 계속 검사합니다. 자동 공유 탐색을 끄려면 `--skip-shared-model-discovery`, 특정 공유 디렉터리를 선택하려면 `--shared-model-dir /mnt/models`를 사용하세요.

공유 스토리지 자동 탐색은 시간과 항목 수를 제한한 별도 프로세스에서 실행합니다. 현재 계정의 읽기 권한으로 메타데이터를 검사하며 가중치 파일 전체 해시는 계산하지 않습니다. 동일한 마운트는 중복 검사하지 않습니다. 저장소를 새로 마운트하거나 인증 정보를 요청하지 않습니다. 권한 부족, 시간 초과, 탐색 한도는 `collection.json`의 `modelDiscovery` 또는 단독 실행의 `model-discovery.json`에서 확인하세요. 프로세스 실행 옵션만으로 실제 추론 여부를 판단할 수 없습니다.

자동 공유 탐색은 기본 Linux 호스트 수집과 경로 없는 AI-BOM 수집에 적용됩니다. 명시한 로컬 대상, 제외 경로, 이미지 검사 및 입력 파일만 사용하는 실행은 기존 범위를 유지합니다. Docker 볼륨과 Kubernetes PVC도 수집기의 마운트 네임스페이스에서 지원하는 파일시스템으로 보일 때만 대상이 됩니다. 마운트되지 않았거나 접근할 수 없는 저장소는 수집할 수 없습니다.

## 폐쇄망 설치 · Linux amd64

Linux amd64용 압축파일과 이름이 일치하는 SHA-256 파일을 내려받아 대상 서버의 빈 디렉터리로 옮긴 뒤 아래 명령을 실행하세요. 대상 서버에 Go나 취약점 데이터베이스를 설치하거나 패키지를 내려받을 필요가 없습니다.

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

## 수집 결과 · Linux / macOS / Windows

마지막 줄에 `bom-output/` 아래에 생성된 디렉터리 경로가 표시됩니다. 병합본은 `bom.cdx.json`, 개별 BOM 7종은 `boms/`에 있습니다.

| 파일 | 기록 내용 |
|---|---|
| `boms/sbom.cdx.json` | 설치된 패키지·라이브러리·애플리케이션 |
| `boms/hbom.cdx.json` | 장치·펌웨어·드라이버 |
| `boms/cbom.cdx.json` | 인증서·알고리즘 등 암호 자산 |
| `boms/obom.cdx.json` | 서비스·프로세스·소켓·패키지 사이에서 관측된 관계 |
| `boms/aibom.cdx.json` | 로컬 모델 파일·가중치와 제공된 모델 메타데이터 |
| `boms/saasbom.cdx.json` | OpenAPI 문서나 서비스 명세에 정의된 서비스와 프록시 설정에 선언된 백엔드 |
| `boms/mbom.cdx.json` | 은 검사 범위의 지원 제조 JSON과 in-toto 빌드 증빙을 자동 발견합니다. 빌드 증빙에는 일치하는 로컬 산출물이 필요하며 서명 진위는 검증되지 않습니다. |

해당 호스트에서 증거를 찾지 못한 BOM은 항목이 비어 있을 수 있습니다. 개별 BOM의 증거 상태와 `collection.json`에서 사유를 확인하세요. Tracker에는 최상위의 `sbom.cdx.json`(권장) 또는 `sbom.spdx.json` 하나를 제출합니다. 크기·구성요소 한도는 [Tracker 등록 한도](collector-guide.ko.md#tracker-등록-한도)를 확인하세요. 기본 출력 형식은 CycloneDX 1.6과 SPDX 2.3입니다. `--cyclonedx-17`을 추가하면 CycloneDX 1.7도 함께 생성합니다.

재병합하려면 매니페스트·관계·체크섬을 포함한 `boms/` 디렉터리 전체를 복사하세요. 아래 `run_dir`에는 수집기가 마지막에 출력한 경로를 넣습니다.

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## 문서

- [폐쇄망 반입·실행 및 결과 확인](air-gapped.ko.md)
- [수집 명령과 출력 파일](collector-guide.ko.md)
- [하드웨어·암호·운영 증적](asset-inventory.ko.md)
- [서비스·AI 모델·제조 공정 명세](additional-bom.ko.md)
- [지원 범위와 수집 한계](support-matrix.ko.md)
- [빌드와 검증 절차](verification.ko.md)
- [검증 결과와 시험 범위](검증결과.ko.md)

### 소스 및 시험 환경

- [외부 자산 반입](internal/assetimport/README.ko.md)
- [플랫폼 인벤토리](internal/platforminventory/README.ko.md)
- [제품 식별](internal/products/README.ko.md)
- [Oracle Linux VM](tests/oracle-vm/README.ko.md)
- [Ubuntu VM](tests/ubuntu-vm/README.ko.md)

## 라이선스와 저작자 표시

KODA BOM Kit의 라이선스는 Apache-2.0입니다. 원저자와 배포본에 포함된 외부 구성요소의 라이선스는 아래 문서에서 확인할 수 있습니다. [Apache-2.0](../LICENSE) · [원저자 고지](../NOTICE) · [외부 구성요소 고지](THIRD_PARTY_NOTICES.ko.md)
