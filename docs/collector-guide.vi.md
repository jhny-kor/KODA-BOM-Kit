# KODA BOM Kit — Lệnh thu thập và các tệp kết quả

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="collector-guide.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="collector-guide.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="collector-guide.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="collector-guide.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="collector-guide.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <strong>Tiếng Việt</strong>
  <a href="collector-guide.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="collector-guide.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="collector-guide.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## Chất lượng và phạm vi thu thập · 0.2.6

Quét mặc định với BOM riêng và `ai-bom` / `domain-bom` tạo `collection-quality.json` và `collection-quality.html`. Hợp nhất riêng và đầu ra chỉ SPDX không tạo báo cáo này. Mở HTML trực tiếp trên máy. Số liệu mô tả ứng viên đã thấy và lỗi đã ghi nhận. Chưa thể xác định độ bao phủ toàn bộ khi không có danh mục độc lập.

Linux nhận diện siêu dữ liệu wheel và mô-đun Python được sao chép có khai báo phiên bản. Điều này không chứng minh đã cài đặt. SaaSBOM đọc include nginx/Apache trong phạm vi cho phép, OpenAPI JSON và URL ứng dụng khai báo, không chứng minh đang sử dụng. MBOM phát hiện JSON sản xuất được hỗ trợ và bằng chứng in-toto trong phạm vi quét. Bằng chứng xây dựng cần sản phẩm cục bộ khớp, chữ ký vẫn chưa được xác minh.

AI hỗ trợ `settings.json` có đủ bằng chứng mô hình. Giới hạn mặc định là 32.768 lần đọc, tối đa 262.144 qua `--model-metadata-read-limit`. Để tiếp tục tệp mô hình độc lập trong một `--model-dir` cục bộ, truyền `nextCursor` tương đối vào `ai-bom --model-start-after`. Giữ cả hai kết quả và xem chẩn đoán. Vùng chia sẻ vẫn có giới hạn thời gian và số mục riêng.

HBOM ghi số lõi CPU vật lý và logic trên macOS, Windows khi có dữ liệu. CBOM Linux đọc bó hơn 20 chứng chỉ và kho tin cậy được phép, báo lỗi phân tích, quyền và kích thước. Windows cũng đọc chứng chỉ công khai trong My. Không xuất khóa riêng, PFX/P12 cần bản xuất chứng chỉ công khai. OBOM Linux quan sát tiến trình và socket trong `/run`, giữ loại trừ tệp và báo socket chưa rõ chủ sở hữu.


## Lần chạy đầu tiên

[Cài đặt và chạy lần đầu](README.vi.md)

Trình cài đặt thêm lệnh vào `PATH` của người dùng. Hãy dùng Bash, Zsh hoặc Windows PowerShell và giữ tập lệnh để cập nhật hoặc gỡ cài đặt.

Chạy `koda-bom` trong thư mục có quyền ghi. Cả ba hệ điều hành đều tạo bảy BOM và một bản hợp nhất. Dòng cuối hiển thị thư mục kết quả mới trong `./bom-output/`.

```sh
koda-bom
```

Khi gỡ cài đặt, chỉ mục `PATH` do trình cài đặt thêm bị xóa. Các đường dẫn có sẵn và báo cáo được giữ lại. Hãy mở lại các cửa sổ dòng lệnh khác.

Sau khi cài đặt, dùng `koda-bom` thay cho `./koda-bom` trong các ví dụ. Gói ngoại tuyến có các tập lệnh hỗ trợ.

Xem trạng thái và lý do thiếu dữ liệu trong `collection.json` (`status`, `issues`). **0** — hoàn tất · **3** — một phần · **2** — thất bại.

Trên macOS và Windows, mã 3 kèm `platform_scope` cho biết phạm vi thu thập có giới hạn. Hãy kiểm tra cả các vấn đề khác.

Trên macOS và Windows, `koda-bom` tự động tìm mô hình trong kho LM Studio, Ollama và Hugging Face. Dùng `--model-dir` để chọn thư mục khác hoặc `--skip-model-discovery` để tắt tìm kiếm tự động. Tệp mô hình không chứng minh mô hình đang chạy.

Trên Linux, `koda-bom` và `koda-bom ai-bom` tự động tìm siêu dữ liệu mô hình trên vùng chia sẻ được hỗ trợ, đã gắn kết và đang hiển thị, gồm NFS, CIFS/SMB và CephFS. macOS và Windows tiếp tục kiểm tra các kho mô hình cục bộ đã biết. Dùng `--skip-shared-model-discovery` để tắt tự động tìm trên vùng chia sẻ hoặc `--shared-model-dir /mnt/models` để chọn thư mục chia sẻ.

Quét tự động vùng chia sẻ chạy trong tiến trình riêng với giới hạn thời gian và số mục. Chỉ đọc siêu dữ liệu bằng quyền của tài khoản hiện tại, không băm toàn bộ tệp trọng số. Các điểm gắn kết tương đương được loại trùng. Bộ thu thập không gắn kết kho lưu trữ hay yêu cầu thông tin xác thực. Xem lỗi quyền truy cập, hết thời gian và giới hạn trong `modelDiscovery` của `collection.json` hoặc `model-discovery.json` khi chạy AI-BOM riêng. Tham số khởi động không chứng minh mô hình đang suy luận.

Tự động tìm trên vùng chia sẻ áp dụng cho quét máy chủ Linux mặc định và AI-BOM không chỉ định đường dẫn. Đích cục bộ được chỉ định, đường dẫn loại trừ, quét ảnh và chạy chỉ với tệp đầu vào giữ nguyên phạm vi. Volume Docker và PVC Kubernetes chỉ được quét khi hệ thống tệp được hỗ trợ hiển thị trong không gian tên gắn kết của bộ thu thập. Kho chưa gắn kết hoặc không thể truy cập nằm ngoài phạm vi.

## 0.1.17 · Hàm băm trọng số

Thêm các tùy chọn sau trên Linux. Chỉ dùng lại bản ghi đã ký của tệp hoàn tất và không đổi trong cùng lần khởi động. Tệp gián đoạn sẽ được đọc lại từ đầu. Đặt khóa ngoài phạm vi quét. `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

Trên ext4, XFS, Btrfs và tmpfs, bộ nhớ đệm có hiệu lực mặc định 24 giờ. Các giới hạn chỉ áp dụng cho tác vụ băm theo tỷ lệ hoạt động (%), bộ đệm (MiB) và tốc độ đọc (MiB/s).

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · Chữ ký ngoại tuyến

Giữ khóa riêng Ed25519 (PKCS#8 PEM) ngoài thư mục kết quả. Xác minh bằng khóa công khai (SPKI PEM) được tin cậy độc lập. `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · Bằng chứng về tiến trình và chứng chỉ

Đối chiếu định danh tiến trình với thư viện đã nạp. Đường dẫn trong cấu hình không xác nhận chứng chỉ mà máy khách đã nhận.

## 0.1.14 · Quan sát NVIDIA

Thu thập trên cùng máy Linux ngay sau khi ghi bằng nvidia-smi. Tham số khởi chạy chưa xác nhận độ dài ngữ cảnh thực tế. `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · So sánh kết quả

Chọn hai thư mục kết quả và đường dẫn đầu ra mới. Khi phạm vi chưa rõ, `not_observed` không xác nhận việc xóa. `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · Độ bao phủ thu thập

Trong `collection.json`, `completeness` thống kê giấy phép, gói sở hữu tệp thực thi, phần sụn và mô hình quan sát được. Trong `integrity.packages`, chia `checkedFiles` cho `targetFiles`. Tệp không khớp vẫn được tính là đã kiểm tra. Xem thêm `modifiedFiles`, `missingFiles`, `skipReasons`. Tệp dùng chung tính một lần trong tổng số và một lần cho mỗi gói sở hữu. Với nhiều đích, xem `targets[].integrity`.

## Chọn phạm vi

Chạy trên máy đang hoạt động để kiểm kê hệ điều hành, gói phần mềm, container và phần cứng có quyền đọc. Quét thư mục chỉ khảo sát cây thư mục đó. Quét ảnh đọc tệp Docker hoặc OCI đã xuất. Mỗi lần chạy chọn một loại đầu vào. Giới hạn mặc định là một triệu tệp thông thường và 30 phút. `--max-files 0 --timeout 0` bỏ hai giới hạn này. Quyền truy cập, ranh giới hệ thống tệp và giới hạn phân tích tệp nén vẫn áp dụng.

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## Quét một hoặc nhiều thư mục

Script nhận thư mục đích và có thể nhận thêm thư mục cha để lưu kết quả. Script dùng `--no-context` và từ chối mục tiêu `/`. Đặt đường dẫn có khoảng trắng trong dấu nháy. Dùng `--exclude-dir` để loại thư mục và `--exclude` để loại theo mẫu. Khi quét nhiều đích, các cây thư mục phải tách biệt và thư mục bị loại cần có đường dẫn tuyệt đối. Kết quả hợp nhất vẫn giữ `target-1`, `target-2` cùng vị trí phát hiện.

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## Đọc bằng chứng vá nóng

Khi quét máy, công cụ đọc trạng thái vá nóng của nhân từ sysfs. Script tùy chọn truy vấn các trình khách Canonical Livepatch, Ksplice hoặc Uptrack đã cài và lọc đầu ra. Báo cáo nhập vào chỉ được coi là hiện hành khi khớp lần khởi động và nhân đang chạy, đồng thời không quá 24 giờ. Thiếu bản ghi không cho biết một CVE đã được vá hay chưa.

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## Dựng lại đồ thị vận hành hoặc hợp nhất bộ kết quả

OBOM liên kết socket đang lắng nghe, tiến trình và gói đã cài. Địa chỉ gắn cục bộ chưa đủ để kết luận khả năng truy cập từ bên ngoài. Thêm quan sát đã xuất qua `--kubernetes-evidence` hoặc `--network-evidence`. Đặt `set_dir` thành thư mục chứa `bom-set.json` do lệnh tách tạo ra. Giữ nguyên các tệp quan hệ và giá trị kiểm tra. Bộ cũ dùng tên `mlbom.cdx.json` vẫn có thể hợp nhất. Thành phần tiến trình được đặt tên theo tệp thực thi và giữ PID trong `koda:obom:pid`.

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## Cung cấp bằng chứng cho các bảng kê khác

Trỏ công cụ thu thập AI đến thư mục chứa mô hình đã cài. Với SaaS hoặc sản xuất, cung cấp bản kê dịch vụ hoặc quy trình. Dùng `--asset-evidence` cho thiết bị Redfish, phần sụn hoặc bằng chứng mật mã đã xuất. Bảng kê lúc biên dịch chỉ liên kết với sản phẩm được quét khi SHA-256 khớp. Các hướng dẫn cuối trang mô tả định dạng đầu vào.

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## Nhập hồ sơ IBM AIX và Oracle

Chạy script trên AIX, sau đó chạy lệnh nhập trên máy Linux dùng để phân tích. Cung cấp đầu ra OPatch do chủ sở hữu Oracle Home lưu lại và lịch sử bản vá SQL do DBA xuất nếu có. Hỗ trợ tối đa tám Home khác nhau. Phiên bản Listener cần bằng chứng cùng Home. Đối chiếu mã bản vá với thông báo tương ứng của nhà cung cấp.

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## Nhận diện các thành phần phụ thuộc đã triển khai

Với npm và pnpm, quan hệ dựa trên vị trí cài đặt, cách phân giải peer và phiên bản. Việc nhận diện JavaScript tĩnh hỗ trợ jQuery, jQuery UI và Fancytree. Go cần thông tin biên dịch nhúng và Rust ELF cần dữ liệu cargo-auditable. Với .NET, đối chiếu .deps.json cùng các DLL được quản lý đã triển khai. Ruby sử dụng gemspec đã cài. Java giữ đường dẫn bên trong WAR, EAR và Spring Boot. Các JAR trong `WEB-INF/lib` đã giải nén được liên kết qua POM nhúng giống như bên trong WAR. Khai báo có tọa độ và phiên bản khớp chính xác với JAR đã triển khai sẽ được liên kết kể cả khi JAR đó không có siêu dữ liệu Maven, như Spring 5. Tọa độ chưa xác định được giữ ở trạng thái chưa phân giải.

## So sánh bản triển khai với bảng kê của nhà cung cấp

Cung cấp một tệp WAR hoặc EAR và tài liệu CycloneDX 1.4–1.7 hoặc SPDX 2.3 chứa SHA-256 của chính tệp đó. Xem `common`, `observedOnly`, `supplierOnly` và `unresolved` trong `reconcile.json`. Gửi bảng kê quan sát được tới Tracker. Giới hạn là 512 MiB cho bản triển khai và 32 MiB cho bảng kê nhà cung cấp.

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## Kiểm tra độ bao phủ

Trên máy biên dịch hoặc kiểm thử, so sánh cùng một bản triển khai không thay đổi bằng KODA, Syft và Trivy. Script cần Python 3.11 trở lên. Dùng `--expected` cho các thành phần và quan hệ đã xác nhận hoặc `--baseline` để kiểm tra hồi quy. Phép thử Tracker tùy chọn sẽ tải dữ liệu lên dịch vụ thử nghiệm được chỉ định. Để kiểm tra đồ thị đã lưu, cung cấp `--normalized-bom-command`.

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## Đăng ký vào Tracker

KODA SBOM Tracker nhận một tệp SBOM cho mỗi lần đăng ký. Các giới hạn dưới đây là giá trị mặc định của Tracker.

- Chỉ tải lên **một** tệp SBOM. Tệp nén chứa toàn bộ thư mục kết quả sẽ bị từ chối; tệp nén chỉ được chứa đúng tệp đó (ZIP, TAR, TAR.GZ hoặc 7Z). Không hỗ trợ tệp chỉ nén bằng gzip như `sbom.cdx.json.gz`.
- **Nên dùng CycloneDX.** Tracker chuyển SPDX sang CycloneDX; các mục tệp của SPDX, chú thích `koda:host:*`/`koda:container:*` và quan hệ phần cứng `CONTAINS` chỉ còn trong thuộc tính của tài liệu gốc đã lưu.
- Mỗi lần đăng ký chứa tối đa 50.000 thành phần (`TRACKER_MAX_SBOM_COMPONENTS`). JSON CycloneDX 1.6/1.7 lớn hơn 128 MiB được xử lý theo luồng tài liệu lớn.
- SPDX bị giới hạn ở 128 MiB sau khi bỏ khoảng trắng, 4 triệu mục JSON (`TRACKER_MAX_SBOM_JSON_ITEMS`) và 50.000 gói. Kết quả thu thập toàn máy chủ có nhiều mục tệp có thể vượt các giới hạn này dù tệp nhỏ. SPDX lớn hơn 128 MiB không được chấp nhận, vì vậy hãy đăng ký máy chủ lớn bằng CycloneDX.
- Kết quả CycloneDX của máy chủ lớn được đăng ký trong một lần khi quản trị viên Tracker nâng giới hạn thành phần, quan hệ phụ thuộc và số tham chiếu trong **설정 > 처리 한도** (Cài đặt > Giới hạn xử lý) hoặc trong `.env` của máy chủ (`TRACKER_MAX_SBOM_*`). Màn hình cũng hiển thị giá trị tối đa khuyến nghị tính từ bộ nhớ máy chủ; các thiết lập và ví dụ nằm trong mục SBOM lớn của tài liệu khắc phục sự cố Tracker. Nếu không thể nâng giới hạn, hãy đăng ký riêng SBOM của từng container trong `containers/<tên>/` hoặc thu thập riêng theo thư mục ứng dụng.
- Giữ `inventory.syft.json`, `assets.json`, `collection.json`, `context.json` và `SHA256SUMS` làm bằng chứng; bản tóm tắt thu thập đi kèm trong SBOM dưới dạng thuộc tính.

## Đọc kết quả

Đặt `run_dir` thành đường dẫn công cụ vừa in ra. Mã thoát 0 là hoàn tất, 3 là kết quả một phần và 2 là thất bại. Đọc `collection.json` để xem giới hạn, phần thiếu và lỗi, `context.json` để xem quan hệ lúc chạy, `assets.json` để xem bằng chứng về thiết bị hoặc chứng thư. Mỗi thư mục container hoặc ảnh có bộ giá trị kiểm tra riêng. Chỉ dựa vào phiên bản và ngày tháng thì chưa thể kết luận về lỗ hổng.

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` ghi tổ chức đã chạy công cụ thu thập làm tác giả SBOM, trong `metadata.authors` và làm người tạo `Organization:` của SPDX, ở mọi tài liệu của lần chạy. `scan`, `aix-import`, `asset-import`, `platform-inventory`, `obom`, `domain-bom` và `ai-bom` đều nhận tùy chọn này. Nếu không có, không ghi tác giả và `metadata.tools` chỉ nêu koda-bom. `metadata.lifecycles` là `operations` với máy chủ đang chạy, các container của nó và hồ sơ máy chủ được nhập, và là `post-build` với thư mục, ảnh và `domain-bom` chạy riêng. Các script khởi chạy `scan-directory.sh` và `collect-livepatch-status.sh` cũng chuyển tiếp `--author`. `sbom.cdx.json` và tệp 1.7 của nó dùng chung một `serialNumber`.

Tổ chức được ghi nhận, chẳng hạn nhà cung cấp RPM, trở thành `supplier` của thành phần. Mỗi thành phần phần mềm nêu điều công cụ không xác định được trong `koda:component:unknown` và điều đã biết nhưng không đưa ra trong `koda:component:withheld`, dưới dạng danh sách phân tách bằng dấu phẩy gồm `producer`, `version`, `identifier`, `hash` và `license`. Người bảo trì hoặc tác giả được ghi trong gói bị giữ lại vì là thông tin liên hệ cá nhân. Cơ sở dữ liệu gói không lưu hash của chính gói đã cài. Vì vậy, mỗi tệp thực thi và thư viện dùng chung mà RPM, dpkg hoặc apk ghi nhận sẽ được đọc, rồi SHA-256 và đường dẫn của nó được ghi vào gói dưới dạng thuộc tính `koda:integrity:sha256` (chú thích trong SPDX), theo định dạng mà `sha256sum -c` đọc được; `hash` chỉ còn là unknown với gói không có tệp như vậy. Mục tiêu được quét phụ thuộc vào mọi thành phần mà không thành phần nào khác phụ thuộc vào, và `compositions` nêu mục tiêu mà khẳng định `incomplete` bao trùm.

Công cụ không ký kết quả đầu ra. Để có chữ ký tác giả, hãy ký `SHA256SUMS` bằng khóa của tổ chức, ví dụ `gpg --detach-sign SHA256SUMS`, rồi giao chữ ký cùng bộ kết quả.

## Biên dịch trên máy riêng

Máy biên dịch cần Go và Python 3. Phiên bản này được biên dịch bằng Go 1.26.11. Nếu dùng tệp Go khác, hãy cung cấp đường dẫn và SHA-256 đã xác minh. Biên dịch ngoại tuyến yêu cầu bộ đệm mô-đun đã nạp sẵn. Gói phát hành dành cho Linux amd64, còn mã nguồn cũng biên dịch được cho Linux ARM64. Nguồn gốc bản dựng được ghi vào `release.json`.

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## Tài liệu

- [Cài đặt ngoại tuyến và kiểm tra kết quả](air-gapped.vi.md)
- [Bằng chứng phần cứng, mật mã và vận hành](asset-inventory.vi.md)
- [Bản kê dịch vụ, mô hình AI và quy trình sản xuất](additional-bom.vi.md)
- [Nền tảng hỗ trợ và giới hạn thu thập](support-matrix.vi.md)
- [Quy trình biên dịch và kiểm chứng](verification.vi.md)
- [Kết quả và phạm vi thử nghiệm](verification-results.vi.md)
