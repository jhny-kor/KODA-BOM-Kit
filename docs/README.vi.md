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
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.0"><img src="badges/release.svg" alt="v0.2.0"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.vi.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

<p align="center"><strong>Thu thập thông tin phần mềm, phần cứng và bằng chứng vận hành của máy Linux bằng một tệp thực thi ngoại tuyến. KODA BOM Kit tạo bảy bảng kê thành phần CycloneDX, một bảng kê hợp nhất và một danh mục phần mềm theo định dạng SPDX.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.0"><b>Tải v0.2.0</b></a> ·
  Tác giả gốc <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Kho mã chính thức</a>
</p>

> **[KODA BOM Kit 0.2.0](collector-guide.vi.md)** — So sánh kết quả, ghi nhận dữ liệu NVIDIA, ký ngoại tuyến và tiếp tục tính hàm băm trọng số mô hình.

## Cài đặt từ GitHub

Tập lệnh kiểm tra SHA-256 và cài bản mới nhất cho tài khoản hiện tại. Dùng lệnh theo hệ điều hành. Linux hỗ trợ quét toàn bộ. macOS và Windows thu thập thông tin cơ bản về hệ thống và ứng dụng.

**Linux · macOS** (x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh && bash install.sh
"$HOME/.local/bin/koda-bom" version
```

Cập nhật — `bash install.sh --replace` · Gỡ cài đặt — `bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
& "$env:LOCALAPPDATA\Programs\KODA-BOM-Kit\bin\koda-bom.exe" version
```

Cập nhật — `.\install.ps1 -Replace` · Gỡ cài đặt — `.\install.ps1 -Uninstall`

### Lần chạy đầu tiên

Trình cài đặt hiển thị đường dẫn tệp thực thi và giữ nguyên `PATH`. Bạn có thể dùng ngay đường dẫn đầy đủ hoặc thiết lập như sau trong mỗi cửa sổ dòng lệnh mới để dùng lệnh ngắn. Không cần cài Go hay khởi động lại.

Chỉ chạy lệnh cho hệ điều hành của bạn trong thư mục có quyền ghi. Dòng cuối hiển thị thư mục kết quả mới.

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
| Quét máy Linux | `bom.cdx.json` · `boms/` · `collection.json` |
| macOS / Windows | `assets.json` · `sbom.cdx.json` · `collection.json` |

Xem trạng thái và lý do thiếu dữ liệu trong `collection.json` (`status`, `issues`). **0** — hoàn tất · **3** — một phần · **2** — thất bại.

Trên macOS và Windows, mã 3 kèm `platform_scope` cho biết phạm vi thu thập có giới hạn. Hãy kiểm tra cả các vấn đề khác.

## Cài đặt ngoại tuyến · Linux amd64

Tải gói nén Linux amd64 cùng tệp SHA-256 tương ứng. Chép cả hai vào một thư mục trống trên máy chủ đích rồi chạy các lệnh sau tại đó. Máy chủ đích không cần cài Go, tải gói phần mềm hay cài cơ sở dữ liệu lỗ hổng.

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

## Các tệp kết quả · Linux

Dòng cuối hiển thị đường dẫn đến thư mục vừa tạo trong `bom-output/`. Mở `bom.cdx.json` để xem bảng kê hợp nhất. Bảy bảng kê riêng nằm trong `boms/`.

| Tệp | Nội dung |
|---|---|
| `boms/sbom.cdx.json` | Gói phần mềm, thư viện và ứng dụng đã cài |
| `boms/hbom.cdx.json` | Thiết bị, phần sụn và trình điều khiển |
| `boms/cbom.cdx.json` | Tài sản mật mã như chứng thư và thuật toán |
| `boms/obom.cdx.json` | Quan hệ quan sát được giữa dịch vụ, tiến trình, socket và gói phần mềm |
| `boms/aibom.cdx.json` | Tệp mô hình cục bộ, trọng số và siêu dữ liệu được cung cấp |
| `boms/saasbom.cdx.json` | Dịch vụ được mô tả trong tài liệu OpenAPI hoặc bản kê dịch vụ, và backend khai báo trong cấu hình proxy |
| `boms/mbom.cdx.json` | Quy trình sản xuất và biên dịch có bằng chứng đi kèm |

Một bảng kê có thể trống nếu máy chủ không có bằng chứng tương ứng. Xem trạng thái bằng chứng và `collection.json` để biết lý do. Gửi một tệp `sbom.cdx.json` (khuyến nghị) hoặc `sbom.spdx.json` ở cấp cao nhất tới Tracker; xem [giới hạn đăng ký vào Tracker](collector-guide.vi.md#đăng-ký-vào-tracker). Định dạng mặc định là CycloneDX 1.6 và SPDX 2.3. Thêm `--cyclonedx-17` để tạo cả CycloneDX 1.7.

Để hợp nhất lại, hãy sao chép toàn bộ thư mục `boms/`, gồm bản kê, dữ liệu quan hệ và các giá trị kiểm tra. Đặt `run_dir` thành đường dẫn mà công cụ vừa in ra.

```sh
(
  cd koda-bom-linux-amd64-0.2.0-*/ || exit 1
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
