<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <a href="README.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="README.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="README.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="README.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="README.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="README.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <strong>Tiếng Việt</strong>
  <a href="README.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="README.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="README.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.vi.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## Chất lượng và phạm vi thu thập · 0.2.6

Quét mặc định với BOM riêng và `ai-bom` / `domain-bom` tạo `collection-quality.json` và `collection-quality.html`. Hợp nhất riêng và đầu ra chỉ SPDX không tạo báo cáo này. Mở HTML trực tiếp trên máy. Số liệu mô tả ứng viên đã thấy và lỗi đã ghi nhận. Chưa thể xác định độ bao phủ toàn bộ khi không có danh mục độc lập.

Linux nhận diện siêu dữ liệu wheel và mô-đun Python được sao chép có khai báo phiên bản. Điều này không chứng minh đã cài đặt. SaaSBOM đọc include nginx/Apache trong phạm vi cho phép, OpenAPI JSON và URL ứng dụng khai báo, không chứng minh đang sử dụng. MBOM phát hiện JSON sản xuất được hỗ trợ và bằng chứng in-toto trong phạm vi quét. Bằng chứng xây dựng cần sản phẩm cục bộ khớp, chữ ký vẫn chưa được xác minh.

AI hỗ trợ `settings.json` có đủ bằng chứng mô hình. Giới hạn mặc định là 32.768 lần đọc, tối đa 262.144 qua `--model-metadata-read-limit`. Để tiếp tục tệp mô hình độc lập trong một `--model-dir` cục bộ, truyền `nextCursor` tương đối vào `ai-bom --model-start-after`. Giữ cả hai kết quả và xem chẩn đoán. Vùng chia sẻ vẫn có giới hạn thời gian và số mục riêng.

HBOM ghi số lõi CPU vật lý và logic trên macOS, Windows khi có dữ liệu. CBOM Linux đọc bó hơn 20 chứng chỉ và kho tin cậy được phép, báo lỗi phân tích, quyền và kích thước. Windows cũng đọc chứng chỉ công khai trong My. Không xuất khóa riêng, PFX/P12 cần bản xuất chứng chỉ công khai. OBOM Linux quan sát tiến trình và socket trong `/run`, giữ loại trừ tệp và báo socket chưa rõ chủ sở hữu.


<p align="center"><strong>Linux · macOS · Windows — Cả ba hệ điều hành đều tạo bảy BOM và một bản hợp nhất.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>Tải v0.2.6</b></a> ·
  Tác giả gốc <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Kho mã chính thức</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.vi.md)** — So sánh kết quả, ghi nhận dữ liệu NVIDIA, ký ngoại tuyến và tiếp tục tính hàm băm trọng số mô hình.

## Cài đặt từ GitHub

Trình cài đặt thêm lệnh vào `PATH` của người dùng. Hãy dùng Bash, Zsh hoặc Windows PowerShell và giữ tập lệnh để cập nhật hoặc gỡ cài đặt.

Trình cài đặt kiểm tra SHA-256. Nếu đã cài đặt, hãy tải tập lệnh mới nhất và dùng lệnh cập nhật.

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

Cập nhật — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · Gỡ cài đặt — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

Cập nhật — `.\install.ps1 -Replace` · Gỡ cài đặt — `.\install.ps1 -Uninstall`

Khi gỡ cài đặt, chỉ mục `PATH` do trình cài đặt thêm bị xóa. Các đường dẫn có sẵn và báo cáo được giữ lại. Hãy mở lại các cửa sổ dòng lệnh khác.

### Lần chạy đầu tiên

Chạy `koda-bom` trong thư mục có quyền ghi. Cả ba hệ điều hành đều tạo bảy BOM và một bản hợp nhất. Dòng cuối hiển thị thư mục kết quả mới trong `./bom-output/`. [Phạm vi theo hệ điều hành](support-matrix.vi.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Quét máy Linux | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

Xem trạng thái và lý do thiếu dữ liệu trong `collection.json` (`status`, `issues`). **0** — hoàn tất · **3** — một phần · **2** — thất bại.

Trên macOS và Windows, mã 3 kèm `platform_scope` cho biết phạm vi thu thập có giới hạn. Hãy kiểm tra cả các vấn đề khác.

Trên macOS và Windows, `koda-bom` tự động tìm mô hình trong kho LM Studio, Ollama và Hugging Face. Dùng `--model-dir` để chọn thư mục khác hoặc `--skip-model-discovery` để tắt tìm kiếm tự động. Tệp mô hình không chứng minh mô hình đang chạy.

Trên Linux, `koda-bom` và `koda-bom ai-bom` tự động tìm siêu dữ liệu mô hình trên vùng chia sẻ được hỗ trợ, đã gắn kết và đang hiển thị, gồm NFS, CIFS/SMB và CephFS. macOS và Windows tiếp tục kiểm tra các kho mô hình cục bộ đã biết. Dùng `--skip-shared-model-discovery` để tắt tự động tìm trên vùng chia sẻ hoặc `--shared-model-dir /mnt/models` để chọn thư mục chia sẻ.

Quét tự động vùng chia sẻ chạy trong tiến trình riêng với giới hạn thời gian và số mục. Chỉ đọc siêu dữ liệu bằng quyền của tài khoản hiện tại, không băm toàn bộ tệp trọng số. Các điểm gắn kết tương đương được loại trùng. Bộ thu thập không gắn kết kho lưu trữ hay yêu cầu thông tin xác thực. Xem lỗi quyền truy cập, hết thời gian và giới hạn trong `modelDiscovery` của `collection.json` hoặc `model-discovery.json` khi chạy AI-BOM riêng. Tham số khởi động không chứng minh mô hình đang suy luận.

Tự động tìm trên vùng chia sẻ áp dụng cho quét máy chủ Linux mặc định và AI-BOM không chỉ định đường dẫn. Đích cục bộ được chỉ định, đường dẫn loại trừ, quét ảnh và chạy chỉ với tệp đầu vào giữ nguyên phạm vi. Volume Docker và PVC Kubernetes chỉ được quét khi hệ thống tệp được hỗ trợ hiển thị trong không gian tên gắn kết của bộ thu thập. Kho chưa gắn kết hoặc không thể truy cập nằm ngoài phạm vi.

## Cài đặt ngoại tuyến · Linux amd64

Tải gói nén Linux amd64 cùng tệp SHA-256 tương ứng. Chép cả hai vào một thư mục trống trên máy chủ đích rồi chạy các lệnh sau tại đó. Máy chủ đích không cần cài Go, tải gói phần mềm hay cài cơ sở dữ liệu lỗ hổng.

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

## Các tệp kết quả · Linux / macOS / Windows

Dòng cuối hiển thị đường dẫn đến thư mục vừa tạo trong `bom-output/`. Mở `bom.cdx.json` để xem bảng kê hợp nhất. Bảy bảng kê riêng nằm trong `boms/`.

| Tệp | Nội dung |
|---|---|
| `boms/sbom.cdx.json` | Gói phần mềm, thư viện và ứng dụng đã cài |
| `boms/hbom.cdx.json` | Thiết bị, phần sụn và trình điều khiển |
| `boms/cbom.cdx.json` | Tài sản mật mã như chứng thư và thuật toán |
| `boms/obom.cdx.json` | Quan hệ quan sát được giữa dịch vụ, tiến trình, socket và gói phần mềm |
| `boms/aibom.cdx.json` | Tệp mô hình cục bộ, trọng số và siêu dữ liệu được cung cấp |
| `boms/saasbom.cdx.json` | Dịch vụ được mô tả trong tài liệu OpenAPI hoặc bản kê dịch vụ, và backend khai báo trong cấu hình proxy |
| `boms/mbom.cdx.json` | phát hiện JSON sản xuất được hỗ trợ và bằng chứng in-toto trong phạm vi quét. Bằng chứng xây dựng cần sản phẩm cục bộ khớp, chữ ký vẫn chưa được xác minh. |

Một bảng kê có thể trống nếu máy chủ không có bằng chứng tương ứng. Xem trạng thái bằng chứng và `collection.json` để biết lý do. Gửi một tệp `sbom.cdx.json` (khuyến nghị) hoặc `sbom.spdx.json` ở cấp cao nhất tới Tracker; xem [giới hạn đăng ký vào Tracker](collector-guide.vi.md#đăng-ký-vào-tracker). Định dạng mặc định là CycloneDX 1.6 và SPDX 2.3. Thêm `--cyclonedx-17` để tạo cả CycloneDX 1.7.

Để hợp nhất lại, hãy sao chép toàn bộ thư mục `boms/`, gồm bản kê, dữ liệu quan hệ và các giá trị kiểm tra. Đặt `run_dir` thành đường dẫn mà công cụ vừa in ra.

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## Tài liệu

- [Cài đặt ngoại tuyến và kiểm tra kết quả](air-gapped.vi.md)
- [Lệnh thu thập và các tệp kết quả](collector-guide.vi.md)
- [Bằng chứng phần cứng, mật mã và vận hành](asset-inventory.vi.md)
- [Bản kê dịch vụ, mô hình AI và quy trình sản xuất](additional-bom.vi.md)
- [Nền tảng hỗ trợ và giới hạn thu thập](support-matrix.vi.md)
- [Quy trình biên dịch và kiểm chứng](verification.vi.md)
- [Kết quả và phạm vi thử nghiệm](verification-results.vi.md)

### Hướng dẫn mã nguồn và kiểm thử

- [Nhập tài sản từ bên ngoài](internal/assetimport/README.vi.md)
- [Kiểm kê theo nền tảng](internal/platforminventory/README.vi.md)
- [Nhận diện sản phẩm](internal/products/README.vi.md)
- [Oracle Linux VM](tests/oracle-vm/README.vi.md)
- [Ubuntu VM](tests/ubuntu-vm/README.vi.md)

## Giấy phép và ghi công

KODA BOM Kit được phân phối theo giấy phép Apache-2.0. Các thông báo bên dưới ghi rõ tác giả gốc và giấy phép của những thành phần đi kèm. [Apache-2.0](../LICENSE) · [Thông báo tác giả](../NOTICE) · [Thông báo của bên thứ ba](THIRD_PARTY_NOTICES.vi.md)
