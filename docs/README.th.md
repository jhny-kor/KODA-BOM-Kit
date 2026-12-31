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
  <a href="README.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="README.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <strong>ไทย</strong>
  <a href="README.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.0"><img src="badges/release.svg" alt="v0.2.0"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.th.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

<p align="center"><strong>เก็บข้อมูลซอฟต์แวร์ ฮาร์ดแวร์ และหลักฐานการทำงานของเครื่อง Linux ด้วยไฟล์ปฏิบัติการเพียงไฟล์เดียวแบบออฟไลน์ KODA BOM Kit สร้างบัญชีรายการส่วนประกอบ CycloneDX เจ็ดประเภท รายการรวม และบัญชีซอฟต์แวร์ในรูปแบบ SPDX</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.0"><b>ดาวน์โหลด v0.2.0</b></a> ·
  ผู้เขียนต้นฉบับ <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">คลังโค้ดทางการ</a>
</p>

> **[KODA BOM Kit 0.2.0](collector-guide.th.md)** — เปรียบเทียบผลการเก็บข้อมูล บันทึกข้อมูล NVIDIA ลงนามแบบออฟไลน์ และแฮชน้ำหนักโมเดลต่อจากเดิม

## ติดตั้งจาก GitHub

สคริปต์ตรวจสอบ SHA-256 และติดตั้งรุ่นล่าสุดสำหรับบัญชีของคุณ ใช้คำสั่งตามระบบปฏิบัติการ Linux รองรับการสแกนเต็มรูปแบบ ส่วน macOS และ Windows เก็บข้อมูลระบบและแอปพื้นฐาน

**Linux · macOS** (x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh && bash install.sh
"$HOME/.local/bin/koda-bom" version
```

อัปเดต — `bash install.sh --replace` · ถอนการติดตั้ง — `bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
& "$env:LOCALAPPDATA\Programs\KODA-BOM-Kit\bin\koda-bom.exe" version
```

อัปเดต — `.\install.ps1 -Replace` · ถอนการติดตั้ง — `.\install.ps1 -Uninstall`

### การเรียกใช้ครั้งแรก

ตัวติดตั้งจะแสดงพาธของไฟล์และไม่เปลี่ยน `PATH` ใช้พาธเต็มได้ทันที หรือตั้งค่าต่อไปนี้ทุกครั้งที่เปิดเทอร์มินัลใหม่เพื่อใช้คำสั่งสั้น ๆ ไม่ต้องติดตั้ง Go หรือรีสตาร์ต

เรียกใช้เฉพาะคำสั่งสำหรับระบบของคุณในโฟลเดอร์ที่เขียนได้ บรรทัดสุดท้ายแสดงโฟลเดอร์ผลลัพธ์ใหม่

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
| การสแกนโฮสต์ Linux | `bom.cdx.json` · `boms/` · `collection.json` |
| macOS / Windows | `assets.json` · `sbom.cdx.json` · `collection.json` |

ตรวจสอบสถานะและสาเหตุที่ข้อมูลขาดใน `collection.json` (`status`, `issues`). **0** — สำเร็จ · **3** — ได้ผลบางส่วน · **2** — ล้มเหลว.

บน macOS และ Windows รหัส 3 พร้อม `platform_scope` หมายถึงขอบเขตการเก็บข้อมูลจำกัด โปรดตรวจสอบปัญหาอื่นด้วย

## ติดตั้งแบบออฟไลน์ · Linux amd64

ดาวน์โหลดไฟล์บีบอัดสำหรับ Linux amd64 และไฟล์ SHA-256 ที่ตรงกัน คัดลอกทั้งสองไฟล์ไปยังไดเรกทอรีว่างบนเซิร์ฟเวอร์เป้าหมาย แล้วเรียกใช้คำสั่งด้านล่าง เซิร์ฟเวอร์ไม่จำเป็นต้องติดตั้ง Go ดาวน์โหลดแพ็กเกจ หรือติดตั้งฐานข้อมูลช่องโหว่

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

## ไฟล์ผลลัพธ์ · Linux

บรรทัดสุดท้ายจะแสดงพาธของไดเรกทอรีที่สร้างขึ้นใน `bom-output/` เปิด `bom.cdx.json` เพื่อดูรายการรวม ส่วนรายการทั้งเจ็ดประเภทอยู่ใน `boms/`

| ไฟล์ | ข้อมูลที่บันทึก |
|---|---|
| `boms/sbom.cdx.json` | แพ็กเกจ ไลบรารี และแอปพลิเคชันที่ติดตั้ง |
| `boms/hbom.cdx.json` | อุปกรณ์ เฟิร์มแวร์ และไดรเวอร์ |
| `boms/cbom.cdx.json` | สินทรัพย์ด้านการเข้ารหัส เช่น ใบรับรองและอัลกอริทึม |
| `boms/obom.cdx.json` | ความสัมพันธ์ที่ตรวจพบระหว่างบริการ โปรเซส ซ็อกเก็ต และแพ็กเกจ |
| `boms/aibom.cdx.json` | ไฟล์โมเดลในเครื่อง ค่าน้ำหนัก และข้อมูลกำกับที่ผู้ใช้ส่งให้ |
| `boms/saasbom.cdx.json` | บริการที่ระบุในเอกสาร OpenAPI หรือรายการบริการ และ backend ที่ประกาศในการตั้งค่า proxy |
| `boms/mbom.cdx.json` | กระบวนการผลิตและการบิลด์ตามหลักฐานที่ให้มา |

หากไม่พบหลักฐานที่เกี่ยวข้อง รายการบางประเภทอาจว่างเปล่า ตรวจสอบสถานะหลักฐานและ `collection.json` เพื่อดูสาเหตุ ส่ง `sbom.cdx.json` (แนะนำ) หรือ `sbom.spdx.json` จากไดเรกทอรีหลักเพียงไฟล์เดียวไปยัง Tracker ดู[ขีดจำกัดการลงทะเบียนใน Tracker](collector-guide.th.md#ลงทะเบียนใน-tracker) รูปแบบเริ่มต้นคือ CycloneDX 1.6 และ SPDX 2.3 เพิ่ม `--cyclonedx-17` เพื่อสร้าง CycloneDX 1.7 พร้อมกัน

เมื่อต้องการรวมรายการอีกครั้ง ให้คัดลอกไดเรกทอรี `boms/` ทั้งหมด รวมถึงไฟล์กำกับ ความสัมพันธ์ และผลรวมตรวจสอบ กำหนด `run_dir` ให้เป็นพาธที่เครื่องมือแสดงเมื่อเก็บข้อมูลเสร็จ

```sh
(
  cd koda-bom-linux-amd64-0.2.0-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## เอกสาร

- [การติดตั้งแบบออฟไลน์และการตรวจผล](air-gapped.th.md)
- [คำสั่งเก็บข้อมูลและไฟล์ผลลัพธ์](collector-guide.th.md)
- [หลักฐานด้านฮาร์ดแวร์ การเข้ารหัส และการทำงาน](asset-inventory.th.md)
- [รายการบริการ โมเดล AI และกระบวนการผลิต](additional-bom.th.md)
- [แพลตฟอร์มที่รองรับและขีดจำกัดการเก็บข้อมูล](support-matrix.th.md)
- [ขั้นตอนการบิลด์และการตรวจสอบ](verification.th.md)
- [ผลและขอบเขตการทดสอบ](verification-results.th.md)

### คู่มือซอร์สโค้ดและการทดสอบ

- [การนำเข้าข้อมูลสินทรัพย์ภายนอก](internal/assetimport/README.th.md)
- [บัญชีรายการตามแพลตฟอร์ม](internal/platforminventory/README.th.md)
- [การระบุผลิตภัณฑ์](internal/products/README.th.md)
- [Oracle Linux VM](tests/oracle-vm/README.th.md)
- [Ubuntu VM](tests/ubuntu-vm/README.th.md)

## สัญญาอนุญาตและการระบุผู้เขียน

KODA BOM Kit เผยแพร่ภายใต้สัญญาอนุญาต Apache-2.0 เอกสารด้านล่างระบุผู้เขียนต้นฉบับและสัญญาอนุญาตของส่วนประกอบที่รวมอยู่ในชุดเผยแพร่ [Apache-2.0](../LICENSE) · [ประกาศของผู้เขียน](../NOTICE) · [ประกาศของบุคคลที่สาม](THIRD_PARTY_NOTICES.th.md)
