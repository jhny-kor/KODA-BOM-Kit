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
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.th.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## คุณภาพและขอบเขตการเก็บข้อมูล · 0.2.6

การสแกนเริ่มต้นที่สร้าง BOM แยกและ `ai-bom` / `domain-bom` สร้าง `collection-quality.json` และ `collection-quality.html` การรวมแยกและผลลัพธ์เฉพาะ SPDX ไม่สร้างรายงานนี้ เปิด HTML ในเครื่องได้ ตัวเลขแสดงรายการที่พบและข้อผิดพลาดที่บันทึก หากไม่มีบัญชีทรัพย์สินอิสระ จะยังไม่ทราบอัตราครอบคลุมทั้งหมด

Linux ตรวจพบเมทาดาทา wheel และโมดูล Python ที่คัดลอกและประกาศเวอร์ชัน แต่ไม่ได้ยืนยันการติดตั้ง SaaSBOM อ่าน include ของ nginx/Apache ที่อนุญาต รวมถึง OpenAPI JSON และ URL ที่แอปประกาศ โดยไม่ยืนยันการใช้งาน MBOM ตรวจพบ JSON การผลิตที่รองรับและหลักฐาน in-toto ในขอบเขต หลักฐานการสร้างต้องตรงกับไฟล์ผลิตภัณฑ์ในเครื่อง และยังไม่ตรวจสอบลายเซ็น

AI รองรับ `settings.json` ที่มีหลักฐานโมเดลเพียงพอ ขีดจำกัดเริ่มต้นคืออ่านเมทาดาทา 32,768 ครั้ง สูงสุด 262,144 ผ่าน `--model-metadata-read-limit` หากต้องการทำต่อสำหรับไฟล์โมเดลอิสระใน `--model-dir` เดียวในเครื่อง ให้ส่ง `nextCursor` แบบสัมพัทธ์ไปยัง `ai-bom --model-start-after` เก็บผลลัพธ์ทั้งสองชุดและตรวจข้อความวินิจฉัย พื้นที่แชร์ยังมีข้อจำกัดเวลาและจำนวนรายการแยกต่างหาก

HBOM บันทึกจำนวนคอร์จริงและคอร์ตรรกะของ macOS และ Windows เมื่อมีข้อมูล CBOM Linux อ่านชุดใบรับรองมากกว่า 20 รายการและคลังที่เชื่อถือได้ที่อนุญาต พร้อมรายงานปัญหาการอ่าน สิทธิ์ และขนาด Windows อ่านใบรับรองสาธารณะจาก My เพิ่มเติม ไม่ส่งออกกุญแจส่วนตัว และ PFX/P12 ต้องส่งออกใบรับรองสาธารณะ OBOM Linux อ่านเมทาดาทาโปรเซสและซ็อกเก็ตใต้ `/run` โดยคงการยกเว้นไฟล์และรายงานเจ้าของที่ไม่ทราบ


<p align="center"><strong>Linux · macOS · Windows — ทั้งสามระบบสร้าง BOM เจ็ดประเภทและฉบับรวม</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>ดาวน์โหลด v0.2.6</b></a> ·
  ผู้เขียนต้นฉบับ <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">คลังโค้ดทางการ</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.th.md)** — เปรียบเทียบผลการเก็บข้อมูล บันทึกข้อมูล NVIDIA ลงนามแบบออฟไลน์ และแฮชน้ำหนักโมเดลต่อจากเดิม

## ติดตั้งจาก GitHub

ตัวติดตั้งจะเพิ่มคำสั่งใน `PATH` ของผู้ใช้ ใช้ Bash, Zsh หรือ Windows PowerShell และเก็บสคริปต์ไว้สำหรับอัปเดตและถอนการติดตั้ง

ตัวติดตั้งจะตรวจสอบ SHA-256 ก่อนติดตั้ง หากติดตั้งแล้วให้ดาวน์โหลดสคริปต์ล่าสุดและใช้คำสั่งอัปเดตแทน

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

อัปเดต — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · ถอนการติดตั้ง — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

อัปเดต — `.\install.ps1 -Replace` · ถอนการติดตั้ง — `.\install.ps1 -Uninstall`

การถอนการติดตั้งจะลบเฉพาะรายการ `PATH` ที่ตัวติดตั้งเพิ่มไว้ พาธเดิมและรายงานจะยังอยู่ ให้เปิดเทอร์มินัลอื่นที่ค้างไว้ใหม่

### การเรียกใช้ครั้งแรก

เรียกใช้ `koda-bom` ในโฟลเดอร์ที่เขียนได้ ทั้งสามระบบสร้าง BOM เจ็ดประเภทและฉบับรวม บรรทัดสุดท้ายจะแสดงโฟลเดอร์ผลลัพธ์ใหม่ใน `./bom-output/` [ขอบเขตตามระบบปฏิบัติการ](support-matrix.th.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| การสแกนโฮสต์ Linux | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

ตรวจสอบสถานะและสาเหตุที่ข้อมูลขาดใน `collection.json` (`status`, `issues`). **0** — สำเร็จ · **3** — ได้ผลบางส่วน · **2** — ล้มเหลว.

บน macOS และ Windows รหัส 3 พร้อม `platform_scope` หมายถึงขอบเขตการเก็บข้อมูลจำกัด โปรดตรวจสอบปัญหาอื่นด้วย

บน macOS และ Windows คำสั่ง `koda-bom` จะค้นหาโมเดลใน LM Studio, Ollama และ Hugging Face โดยอัตโนมัติ ใช้ `--model-dir` เพื่อเลือกโฟลเดอร์อื่น หรือ `--skip-model-discovery` เพื่อปิดการค้นหาอัตโนมัติ ไฟล์โมเดลเพียงอย่างเดียวไม่ยืนยันว่าโมเดลกำลังทำงาน

บน Linux คำสั่ง `koda-bom` และ `koda-bom ai-bom` จะค้นหาเมทาดาทาของโมเดลโดยอัตโนมัติในพื้นที่แชร์ที่รองรับ มองเห็นได้ และเมานต์อยู่แล้ว เช่น NFS, CIFS/SMB และ CephFS ส่วน macOS และ Windows ยังคงตรวจคลังโมเดลในเครื่องที่รู้จัก ใช้ `--skip-shared-model-discovery` เพื่อปิดการค้นหาพื้นที่แชร์อัตโนมัติ หรือ `--shared-model-dir /mnt/models` เพื่อเลือกไดเรกทอรีแชร์

การสแกนพื้นที่แชร์อัตโนมัติใช้กระบวนการแยกที่จำกัดเวลาและจำนวนรายการ อ่านเฉพาะเมทาดาทาตามสิทธิ์ของบัญชีปัจจุบัน โดยไม่แฮชไฟล์น้ำหนักทั้งหมด และตัดการเมานต์ที่ซ้ำกัน ตัวเก็บข้อมูลจะไม่เมานต์พื้นที่จัดเก็บหรือขอข้อมูลยืนยันตัวตน ตรวจข้อผิดพลาดด้านสิทธิ์ การหมดเวลา และขีดจำกัดได้ที่ `modelDiscovery` ใน `collection.json` หรือ `model-discovery.json` เมื่อเรียก AI-BOM แยก คำสั่งเริ่มระบบเพียงอย่างเดียวไม่ยืนยันว่ามีการอนุมาน

การค้นหาพื้นที่แชร์อัตโนมัติใช้กับการสแกนโฮสต์ Linux ตามค่าเริ่มต้นและ AI-BOM ที่ไม่ระบุพาธ เป้าหมายในเครื่องที่ระบุ พาธที่ยกเว้น การสแกนอิมเมจ และการทำงานที่ใช้เฉพาะไฟล์อินพุตจะคงขอบเขตเดิม โวลุ่ม Docker และ PVC ของ Kubernetes จะถูกตรวจเมื่อระบบไฟล์ที่รองรับมองเห็นได้ในเนมสเปซการเมานต์ของตัวเก็บข้อมูลเท่านั้น พื้นที่ที่ยังไม่เมานต์หรือเข้าถึงไม่ได้อยู่นอกขอบเขต

## ติดตั้งแบบออฟไลน์ · Linux amd64

ดาวน์โหลดไฟล์บีบอัดสำหรับ Linux amd64 และไฟล์ SHA-256 ที่ตรงกัน คัดลอกทั้งสองไฟล์ไปยังไดเรกทอรีว่างบนเซิร์ฟเวอร์เป้าหมาย แล้วเรียกใช้คำสั่งด้านล่าง เซิร์ฟเวอร์ไม่จำเป็นต้องติดตั้ง Go ดาวน์โหลดแพ็กเกจ หรือติดตั้งฐานข้อมูลช่องโหว่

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

## ไฟล์ผลลัพธ์ · Linux / macOS / Windows

บรรทัดสุดท้ายจะแสดงพาธของไดเรกทอรีที่สร้างขึ้นใน `bom-output/` เปิด `bom.cdx.json` เพื่อดูรายการรวม ส่วนรายการทั้งเจ็ดประเภทอยู่ใน `boms/`

| ไฟล์ | ข้อมูลที่บันทึก |
|---|---|
| `boms/sbom.cdx.json` | แพ็กเกจ ไลบรารี และแอปพลิเคชันที่ติดตั้ง |
| `boms/hbom.cdx.json` | อุปกรณ์ เฟิร์มแวร์ และไดรเวอร์ |
| `boms/cbom.cdx.json` | สินทรัพย์ด้านการเข้ารหัส เช่น ใบรับรองและอัลกอริทึม |
| `boms/obom.cdx.json` | ความสัมพันธ์ที่ตรวจพบระหว่างบริการ โปรเซส ซ็อกเก็ต และแพ็กเกจ |
| `boms/aibom.cdx.json` | ไฟล์โมเดลในเครื่อง ค่าน้ำหนัก และข้อมูลกำกับที่ผู้ใช้ส่งให้ |
| `boms/saasbom.cdx.json` | บริการที่ระบุในเอกสาร OpenAPI หรือรายการบริการ และ backend ที่ประกาศในการตั้งค่า proxy |
| `boms/mbom.cdx.json` | ตรวจพบ JSON การผลิตที่รองรับและหลักฐาน in-toto ในขอบเขต หลักฐานการสร้างต้องตรงกับไฟล์ผลิตภัณฑ์ในเครื่อง และยังไม่ตรวจสอบลายเซ็น |

หากไม่พบหลักฐานที่เกี่ยวข้อง รายการบางประเภทอาจว่างเปล่า ตรวจสอบสถานะหลักฐานและ `collection.json` เพื่อดูสาเหตุ ส่ง `sbom.cdx.json` (แนะนำ) หรือ `sbom.spdx.json` จากไดเรกทอรีหลักเพียงไฟล์เดียวไปยัง Tracker ดู[ขีดจำกัดการลงทะเบียนใน Tracker](collector-guide.th.md#ลงทะเบียนใน-tracker) รูปแบบเริ่มต้นคือ CycloneDX 1.6 และ SPDX 2.3 เพิ่ม `--cyclonedx-17` เพื่อสร้าง CycloneDX 1.7 พร้อมกัน

เมื่อต้องการรวมรายการอีกครั้ง ให้คัดลอกไดเรกทอรี `boms/` ทั้งหมด รวมถึงไฟล์กำกับ ความสัมพันธ์ และผลรวมตรวจสอบ กำหนด `run_dir` ให้เป็นพาธที่เครื่องมือแสดงเมื่อเก็บข้อมูลเสร็จ

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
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
