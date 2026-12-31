# KODA BOM Kit — คำสั่งเก็บข้อมูลและไฟล์ผลลัพธ์

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="collector-guide.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="collector-guide.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="collector-guide.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="collector-guide.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="collector-guide.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="collector-guide.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="collector-guide.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <strong>ไทย</strong>
  <a href="collector-guide.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.5"><img src="badges/release.svg" alt="v0.2.5"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## การเรียกใช้ครั้งแรก

[การติดตั้งและเรียกใช้ครั้งแรก](README.th.md)

ตัวติดตั้งจะเพิ่มคำสั่งใน `PATH` ของผู้ใช้ ใช้ Bash, Zsh หรือ Windows PowerShell และเก็บสคริปต์ไว้สำหรับอัปเดตและถอนการติดตั้ง

เรียกใช้ `koda-bom` ในโฟลเดอร์ที่เขียนได้ ทั้งสามระบบสร้าง BOM เจ็ดประเภทและฉบับรวม บรรทัดสุดท้ายจะแสดงโฟลเดอร์ผลลัพธ์ใหม่ใน `./bom-output/`

```sh
koda-bom
```

การถอนการติดตั้งจะลบเฉพาะรายการ `PATH` ที่ตัวติดตั้งเพิ่มไว้ พาธเดิมและรายงานจะยังอยู่ ให้เปิดเทอร์มินัลอื่นที่ค้างไว้ใหม่

หลังติดตั้งให้ใช้ `koda-bom` แทน `./koda-bom` ในตัวอย่าง สคริปต์เสริมอยู่ในแพ็กเกจออฟไลน์

ตรวจสอบสถานะและสาเหตุที่ข้อมูลขาดใน `collection.json` (`status`, `issues`). **0** — สำเร็จ · **3** — ได้ผลบางส่วน · **2** — ล้มเหลว.

บน macOS และ Windows รหัส 3 พร้อม `platform_scope` หมายถึงขอบเขตการเก็บข้อมูลจำกัด โปรดตรวจสอบปัญหาอื่นด้วย

บน macOS และ Windows คำสั่ง `koda-bom` จะค้นหาโมเดลใน LM Studio, Ollama และ Hugging Face โดยอัตโนมัติ ใช้ `--model-dir` เพื่อเลือกโฟลเดอร์อื่น หรือ `--skip-model-discovery` เพื่อปิดการค้นหาอัตโนมัติ ไฟล์โมเดลเพียงอย่างเดียวไม่ยืนยันว่าโมเดลกำลังทำงาน

บน Linux คำสั่ง `koda-bom` และ `koda-bom ai-bom` จะค้นหาเมทาดาทาของโมเดลโดยอัตโนมัติในพื้นที่แชร์ที่รองรับ มองเห็นได้ และเมานต์อยู่แล้ว เช่น NFS, CIFS/SMB และ CephFS ส่วน macOS และ Windows ยังคงตรวจคลังโมเดลในเครื่องที่รู้จัก ใช้ `--skip-shared-model-discovery` เพื่อปิดการค้นหาพื้นที่แชร์อัตโนมัติ หรือ `--shared-model-dir /mnt/models` เพื่อเลือกไดเรกทอรีแชร์

การสแกนพื้นที่แชร์อัตโนมัติใช้กระบวนการแยกที่จำกัดเวลาและจำนวนรายการ อ่านเฉพาะเมทาดาทาตามสิทธิ์ของบัญชีปัจจุบัน โดยไม่แฮชไฟล์น้ำหนักทั้งหมด และตัดการเมานต์ที่ซ้ำกัน ตัวเก็บข้อมูลจะไม่เมานต์พื้นที่จัดเก็บหรือขอข้อมูลยืนยันตัวตน ตรวจข้อผิดพลาดด้านสิทธิ์ การหมดเวลา และขีดจำกัดได้ที่ `modelDiscovery` ใน `collection.json` หรือ `model-discovery.json` เมื่อเรียก AI-BOM แยก คำสั่งเริ่มระบบเพียงอย่างเดียวไม่ยืนยันว่ามีการอนุมาน

การค้นหาพื้นที่แชร์อัตโนมัติใช้กับการสแกนโฮสต์ Linux ตามค่าเริ่มต้นและ AI-BOM ที่ไม่ระบุพาธ เป้าหมายในเครื่องที่ระบุ พาธที่ยกเว้น การสแกนอิมเมจ และการทำงานที่ใช้เฉพาะไฟล์อินพุตจะคงขอบเขตเดิม โวลุ่ม Docker และ PVC ของ Kubernetes จะถูกตรวจเมื่อระบบไฟล์ที่รองรับมองเห็นได้ในเนมสเปซการเมานต์ของตัวเก็บข้อมูลเท่านั้น พื้นที่ที่ยังไม่เมานต์หรือเข้าถึงไม่ได้อยู่นอกขอบเขต

## 0.1.17 · แฮชน้ำหนักโมเดล

เพิ่มตัวเลือกเหล่านี้ใน Linux ใช้ซ้ำเฉพาะบันทึกที่ลงนามของไฟล์ที่อ่านเสร็จและไม่เปลี่ยนแปลงในการบูตครั้งเดียวกัน ไฟล์ที่ถูกขัดจังหวะจะเริ่มอ่านใหม่ เก็บกุญแจนอกขอบเขตการสแกน `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

แคชบน ext4, XFS, Btrfs และ tmpfs มีอายุเริ่มต้น 24 ชั่วโมง ค่าต่อไปนี้ควบคุมเฉพาะการแฮช โดยกำหนดสัดส่วนเวลาทำงาน (%) บัฟเฟอร์ (MiB) และความเร็วในการอ่าน (MiB/s)

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · ลายเซ็นออฟไลน์

เก็บกุญแจส่วนตัว Ed25519 (PKCS#8 PEM) นอกโฟลเดอร์ผลลัพธ์ ตรวจสอบด้วยกุญแจสาธารณะ (SPKI PEM) ที่ยืนยันความน่าเชื่อถือแยกต่างหาก `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · หลักฐานของกระบวนการและใบรับรอง

ตรวจสอบตัวระบุกระบวนการและไลบรารีที่โหลด เส้นทางใบรับรองในไฟล์ตั้งค่าไม่ยืนยันว่าไคลเอนต์ได้รับใบรับรองใด

## 0.1.14 · การสังเกต NVIDIA

เก็บข้อมูลบนเครื่อง Linux เดิมทันทีหลังบันทึกด้วย nvidia-smi ตัวเลือกตอนเริ่มทำงานไม่ยืนยันความยาวบริบทที่ใช้จริง `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · เปรียบเทียบผลการเก็บข้อมูล

ระบุโฟลเดอร์ผลลัพธ์สองชุดและตำแหน่งเอาต์พุตใหม่ หากขอบเขตไม่ชัดเจน `not_observed` ไม่ได้ยืนยันว่ามีการลบ `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · ความครอบคลุมของการเก็บข้อมูล

`completeness` ใน `collection.json` นับหลักฐานใบอนุญาต แพ็กเกจเจ้าของไฟล์ปฏิบัติการ เฟิร์มแวร์ และโมเดล ใน `integrity.packages` ให้หาร `checkedFiles` ด้วย `targetFiles` ซึ่งรวมไฟล์ที่ตรวจแล้วพบว่าไม่ตรงกัน ตรวจ `modifiedFiles`, `missingFiles` และ `skipReasons` ด้วย ไฟล์ที่ใช้ร่วมกันนับครั้งเดียวในภาพรวมและหนึ่งครั้งต่อเจ้าของ กรณีหลายเป้าหมายดู `targets[].integrity`

## เลือกขอบเขต

การเรียกใช้บนเครื่องที่กำลังทำงานจะเก็บข้อมูลระบบปฏิบัติการ แพ็กเกจ คอนเทนเนอร์ และฮาร์ดแวร์ที่อ่านได้ การสแกนไดเรกทอรีตรวจเฉพาะภายในต้นไม้นั้น ส่วนการสแกนอิมเมจจะอ่านไฟล์ Docker หรือ OCI ที่ส่งออกมา เลือกอินพุตหนึ่งประเภทต่อรอบ ค่าเริ่มต้นจำกัดที่ไฟล์ปกติหนึ่งล้านไฟล์และ 30 นาที ใช้ `--max-files 0 --timeout 0` เพื่อยกเลิกสองค่านี้ ข้อจำกัดด้านสิทธิ์ ระบบไฟล์ และการอ่านไฟล์บีบอัดยังมีผล

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## สแกนหนึ่งไดเรกทอรีหรือหลายไดเรกทอรี

สคริปต์รับไดเรกทอรีเป้าหมายและไดเรกทอรีแม่สำหรับเก็บผลลัพธ์ซึ่งระบุหรือไม่ก็ได้ สคริปต์ใช้ `--no-context` และไม่รับ `/` เป็นเป้าหมาย ครอบพาธที่มีช่องว่างด้วยเครื่องหมายคำพูด ใช้ `--exclude-dir` เพื่อยกเว้นไดเรกทอรีและ `--exclude` เพื่อยกเว้นตามรูปแบบ เมื่อมีหลายเป้าหมายให้เลือกไดเรกทอรีที่ไม่ซ้อนกันและใช้พาธสัมบูรณ์สำหรับไดเรกทอรีที่ยกเว้น หลังรวมผลยังคงมี `target-1` และ `target-2` ระบุตำแหน่งที่พบ

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## อ่านหลักฐานการแพตช์ขณะทำงาน

การสแกนโฮสต์จะอ่านสถานะการแพตช์เคอร์เนลจาก sysfs สคริปต์เสริมสอบถามไคลเอนต์ Canonical Livepatch, Ksplice หรือ Uptrack ที่ติดตั้งไว้และกรองผลลัพธ์ รายงานนำเข้าต้องตรงกับการบูตและเคอร์เนลปัจจุบัน และต้องมีอายุไม่เกิน 24 ชั่วโมง จึงจะใช้เป็นสถานะปัจจุบันได้ การไม่มีรายการไม่เพียงพอที่จะสรุปว่าแก้ไข CVE นั้นแล้ว

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## สร้างกราฟการทำงานหรือรวมชุดข้อมูลอีกครั้ง

OBOM เชื่อมโยงซ็อกเก็ตที่รอรับการเชื่อมต่อ โปรเซส และแพ็กเกจที่ติดตั้ง ที่อยู่ที่ผูกไว้ภายในเครื่องเพียงอย่างเดียวไม่ยืนยันว่าจะเข้าถึงจากภายนอกได้ เพิ่มข้อมูลที่ส่งออกมาด้วย `--kubernetes-evidence` หรือ `--network-evidence` กำหนด `set_dir` เป็นไดเรกทอรีที่มี `bom-set.json` หลังแยกชุด เก็บไฟล์ความสัมพันธ์และผลรวมตรวจสอบไว้ด้วยกัน ชุดเก่าที่ใช้ชื่อ `mlbom.cdx.json` ยังรวมได้ ส่วนประกอบโปรเซสตั้งชื่อตามไฟล์ปฏิบัติการของโปรเซส และเก็บ PID ไว้ใน `koda:obom:pid`

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## ให้หลักฐานสำหรับรายการประเภทอื่น

ระบุไดเรกทอรีของโมเดลที่ติดตั้งให้ตัวเก็บข้อมูล AI สำหรับ SaaS หรือการผลิตให้ระบุไฟล์รายการบริการหรือกระบวนการ ใช้ `--asset-evidence` เพื่อนำเข้าหลักฐานเกี่ยวกับอุปกรณ์ Redfish เฟิร์มแวร์ หรือการเข้ารหัส รายการขณะบิลด์จะเชื่อมโยงกับไฟล์ที่สแกนเมื่อ SHA-256 ตรงกัน ดูรูปแบบข้อมูลในคู่มือท้ายหน้า

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## นำเข้าข้อมูล IBM AIX และ Oracle

เรียกใช้สคริปต์บน AIX แล้วเรียกใช้ตัวนำเข้าบนเครื่อง Linux ที่ใช้วิเคราะห์ ระบุผล OPatch ที่เจ้าของ Oracle Home บันทึกไว้ และประวัติแพตช์ SQL จาก DBA หากมี รองรับ Home ต่างกันได้ไม่เกินแปดแห่ง การระบุเวอร์ชัน Listener ต้องใช้หลักฐานจาก Home เดียวกัน เทียบรหัสแพตช์กับประกาศที่เกี่ยวข้องของผู้ผลิต

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## ระบุส่วนประกอบที่ใช้งานจริง

npm และ pnpm ตรวจตำแหน่งติดตั้ง การแก้ความสัมพันธ์แบบ peer และเวอร์ชัน การตรวจ JavaScript แบบสแตติกรองรับ jQuery, jQuery UI และ Fancytree ไบนารี Go ต้องมีข้อมูลการบิลด์ฝังอยู่ ส่วน Rust ELF ต้องมีข้อมูล cargo-auditable สำหรับ .NET จะเทียบ .deps.json กับ managed DLL ที่ติดตั้ง ส่วน Ruby ใช้ gemspec ที่ติดตั้งแล้ว การสแกน Java รักษาพาธของไลบรารีภายใน WAR, EAR และ Spring Boot JAR ใน `WEB-INF/lib` ที่แตกไฟล์แล้วจะเชื่อมความสัมพันธ์ด้วย POM ที่ฝังอยู่เหมือนภายใน WAR หากพิกัดและเวอร์ชันที่ประกาศตรงกับ JAR ที่ติดตั้งทุกประการ จะเชื่อมแม้ JAR นั้นไม่มีข้อมูล Maven เช่น Spring 5 หากยังระบุพิกัดไม่ได้ รายการจะคงสถานะนั้นไว้

## เปรียบเทียบไฟล์ที่นำไปใช้กับรายการของผู้จัดหา

ระบุ WAR หรือ EAR หนึ่งไฟล์ และเอกสาร CycloneDX 1.4–1.7 หรือ SPDX 2.3 ที่มี SHA-256 ของไฟล์นั้นโดยตรง ตรวจ `common`, `observedOnly`, `supplierOnly` และ `unresolved` ใน `reconcile.json` แล้วส่ง SBOM ที่ตรวจพบจริงไปยัง Tracker ขนาดสูงสุดคือ 512 MiB สำหรับไฟล์ที่นำไปใช้และ 32 MiB สำหรับรายการของผู้จัดหา

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## ตรวจสอบความครอบคลุม

ใช้ KODA, Syft และ Trivy เปรียบเทียบชุดไฟล์เดียวกันที่ไม่มีการแก้ไขบนเครื่องบิลด์หรือเครื่องทดสอบ สคริปต์ต้องใช้ Python 3.11 ขึ้นไป ระบุส่วนประกอบและความสัมพันธ์ที่ยืนยันแล้วด้วย `--expected` หรือตรวจการถดถอยด้วย `--baseline` การทดสอบ Tracker แบบเสริมจะอัปโหลดไปยังบริการทดสอบที่ระบุ การตรวจกราฟที่จัดเก็บแล้วใช้ `--normalized-bom-command`

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## ลงทะเบียนใน Tracker

KODA SBOM Tracker รับไฟล์ SBOM หนึ่งไฟล์ต่อการลงทะเบียนหนึ่งครั้ง ขีดจำกัดด้านล่างเป็นค่าเริ่มต้นของ Tracker

- อัปโหลดไฟล์ SBOM **เพียงไฟล์เดียว** ไฟล์บีบอัดที่รวมไดเรกทอรีผลลัพธ์ทั้งหมดจะถูกปฏิเสธ หากต้องการบีบอัด ให้ใส่เฉพาะไฟล์ SBOM นั้นใน ZIP, TAR, TAR.GZ หรือ 7Z ไม่รองรับไฟล์ที่บีบอัดด้วย gzip อย่างเดียว เช่น `sbom.cdx.json.gz`
- **แนะนำให้ใช้ CycloneDX** Tracker แปลง SPDX เป็น CycloneDX รายการไฟล์ของ SPDX คำอธิบายประกอบ `koda:host:*`/`koda:container:*` และความสัมพันธ์ฮาร์ดแวร์ `CONTAINS` จะคงอยู่เฉพาะในคุณสมบัติของเอกสารต้นฉบับที่จัดเก็บไว้
- การลงทะเบียนหนึ่งครั้งรับส่วนประกอบได้สูงสุด 50,000 รายการ (`TRACKER_MAX_SBOM_COMPONENTS`) CycloneDX 1.6/1.7 JSON ที่ใหญ่กว่า 128 MiB จะประมวลผลผ่านเส้นทางเอกสารขนาดใหญ่
- SPDX จำกัดที่ 128 MiB หลังตัดช่องว่าง, รายการ JSON 4 ล้านรายการ (`TRACKER_MAX_SBOM_JSON_ITEMS`) และแพ็กเกจ 50,000 รายการ ผลการเก็บข้อมูลทั้งโฮสต์ที่มีรายการไฟล์จำนวนมากอาจเกินขีดจำกัดนี้แม้ไฟล์จะมีขนาดเล็ก ระบบไม่รับ SPDX ที่ใหญ่กว่า 128 MiB จึงควรลงทะเบียนโฮสต์ขนาดใหญ่ด้วย CycloneDX
- CycloneDX ของโฮสต์ขนาดใหญ่จะลงทะเบียนได้ในครั้งเดียวเมื่อผู้ดูแล Tracker เพิ่มขีดจำกัดจำนวนส่วนประกอบ ความสัมพันธ์การพึ่งพา และการอ้างอิง ในหน้า **설정 > 처리 한도** (การตั้งค่า > ขีดจำกัดการประมวลผล) หรือใน `.env` ของเซิร์ฟเวอร์ (`TRACKER_MAX_SBOM_*`) หน้าจอยังแสดงค่าสูงสุดที่แนะนำซึ่งคำนวณจากหน่วยความจำของเซิร์ฟเวอร์ ค่าตั้งและตัวอย่างอยู่ในหัวข้อ SBOM ขนาดใหญ่ของเอกสารแก้ปัญหาของ Tracker หากเพิ่มขีดจำกัดไม่ได้ ให้ลงทะเบียน SBOM ของแต่ละคอนเทนเนอร์ใน `containers/<ชื่อ>/` แยกกัน หรือเก็บข้อมูลแยกตามไดเรกทอรีของแอปพลิเคชัน
- เก็บ `inventory.syft.json`, `assets.json`, `collection.json`, `context.json` และ `SHA256SUMS` ไว้เป็นหลักฐาน สรุปการเก็บข้อมูลจะส่งไปพร้อมกับ SBOM ในรูปคุณสมบัติ

## อ่านผลการเก็บข้อมูล

กำหนด `run_dir` ให้เป็นพาธที่โปรแกรมพิมพ์ออกมา รหัสออก 0 หมายถึงเสร็จสมบูรณ์ 3 หมายถึงได้ผลบางส่วน และ 2 หมายถึงล้มเหลว ดูข้อจำกัด รายการที่ขาด และข้อผิดพลาดใน `collection.json` ดูความสัมพันธ์ขณะทำงานใน `context.json` และหลักฐานอุปกรณ์หรือใบรับรองใน `assets.json` แต่ละไดเรกทอรีคอนเทนเนอร์หรืออิมเมจมีผลรวมตรวจสอบของตนเอง เวอร์ชันกับวันที่เพียงอย่างเดียวยังใช้ตัดสินสถานะช่องโหว่ไม่ได้

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` บันทึกองค์กรที่รันตัวเก็บข้อมูลเป็นผู้เขียน SBOM ใน `metadata.authors` และเป็นผู้สร้าง `Organization:` ของ SPDX ในทุกเอกสารของการรันนั้น การสแกน `aix-import` `asset-import` `platform-inventory` `obom` `domain-bom` และ `ai-bom` รับตัวเลือกนี้ หากไม่ระบุจะไม่เขียนผู้เขียน และ `metadata.tools` ระบุเฉพาะ koda-bom ค่า `metadata.lifecycles` เป็น `operations` สำหรับโฮสต์ที่ทำงานอยู่ คอนเทนเนอร์ของโฮสต์ และระเบียนโฮสต์ที่นำเข้า และเป็น `post-build` สำหรับไดเรกทอรี อิมเมจ หรือ `domain-bom` แบบเดี่ยว สคริปต์ `scan-directory.sh` และ `collect-livepatch-status.sh` ส่งต่อ `--author` ให้ด้วย `sbom.cdx.json` และไฟล์ 1.7 ของมันใช้ `serialNumber` เดียวกัน

องค์กรที่บันทึกไว้ เช่น ผู้จำหน่าย RPM จะกลายเป็น `supplier` ของส่วนประกอบ ส่วนประกอบซอฟต์แวร์แต่ละรายการระบุสิ่งที่ตัวเก็บข้อมูลหาไม่ได้ใน `koda:component:unknown` และสิ่งที่ทราบแต่ระงับไว้ใน `koda:component:withheld` เป็นรายการคั่นด้วยจุลภาคของ `producer`, `version`, `identifier`, `hash` และ `license` ผู้ดูแลหรือผู้เขียนที่บันทึกไว้ในแพ็กเกจจะถูกระงับไว้ เพราะเป็นข้อมูลติดต่อส่วนบุคคล ฐานข้อมูลแพ็กเกจไม่มีแฮชของตัวแพ็กเกจที่ติดตั้ง ตัวเก็บข้อมูลจึงอ่านไฟล์ปฏิบัติการและไลบรารีที่ใช้ร่วมกันซึ่ง RPM, dpkg หรือ apk บันทึกไว้ แล้วบันทึก SHA-256 และพาธของไฟล์ไว้ที่แพ็กเกจนั้นเป็นคุณสมบัติ `koda:integrity:sha256` (เป็นคำอธิบายประกอบใน SPDX) ในรูปแบบที่ `sha256sum -c` อ่านได้ `hash` จะยังเป็น unknown เฉพาะแพ็กเกจที่ไม่มีไฟล์ดังกล่าว เป้าหมายที่สแกนขึ้นกับทุกส่วนประกอบที่ไม่มีส่วนประกอบอื่นขึ้นกับ และ `compositions` ระบุเป้าหมายที่คำประกาศ `incomplete` ครอบคลุม

ตัวเก็บข้อมูลไม่ลงลายเซ็นกับผลลัพธ์ของตัวเอง หากต้องการลายเซ็นของผู้เขียน ให้ลงลายเซ็น `SHA256SUMS` ด้วยกุญแจขององค์กร เช่น `gpg --detach-sign SHA256SUMS` แล้วส่งมอบลายเซ็นพร้อมกับชุดข้อมูลที่เก็บ

## บิลด์บนเครื่องแยก

เครื่องบิลด์ต้องมี Go และ Python 3 รุ่นนี้บิลด์ด้วย Go 1.26.11 หากใช้ไฟล์ปฏิบัติการ Go อื่น ให้ระบุพาธและค่า SHA-256 ที่ตรวจสอบแล้ว การบิลด์แบบออฟไลน์ต้องมีแคชโมดูลพร้อมใช้ ไฟล์เผยแพร่จัดทำสำหรับ Linux amd64 และซอร์สโค้ดยังบิลด์สำหรับ Linux ARM64 ได้ ข้อมูลที่มาของการบิลด์อยู่ใน `release.json`

```sh
VERSION=0.2.5 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## เอกสาร

- [การติดตั้งแบบออฟไลน์และการตรวจผล](air-gapped.th.md)
- [หลักฐานด้านฮาร์ดแวร์ การเข้ารหัส และการทำงาน](asset-inventory.th.md)
- [รายการบริการ โมเดล AI และกระบวนการผลิต](additional-bom.th.md)
- [แพลตฟอร์มที่รองรับและขีดจำกัดการเก็บข้อมูล](support-matrix.th.md)
- [ขั้นตอนการบิลด์และการตรวจสอบ](verification.th.md)
- [ผลและขอบเขตการทดสอบ](verification-results.th.md)
