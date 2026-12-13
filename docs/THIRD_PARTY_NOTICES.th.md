# ประกาศของบุคคลที่สาม

<!-- koda-doc-nav -->
<p align="center">
  <a href="THIRD_PARTY_NOTICES.md"><img src="badges/en.svg" alt="English"></a>
  <a href="THIRD_PARTY_NOTICES.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="THIRD_PARTY_NOTICES.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="THIRD_PARTY_NOTICES.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="THIRD_PARTY_NOTICES.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="THIRD_PARTY_NOTICES.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="THIRD_PARTY_NOTICES.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="THIRD_PARTY_NOTICES.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="THIRD_PARTY_NOTICES.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <strong>ไทย</strong>
  <a href="THIRD_PARTY_NOTICES.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.1.10"><img src="badges/release.svg" alt="v0.1.10"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

ซอร์สโค้ด KODA BOM Kit เผยแพร่ภายใต้ Apache-2.0 ดู [LICENSE](../LICENSE) และ[ประกาศภาษาอังกฤษ](THIRD_PARTY_NOTICES.md)

ไฟล์ปฏิบัติการนี้ฝัง Anchore Syft v1.57.1 และส่วนพึ่งพา Go ทางอ้อม ส่วนประกอบเหล่านี้คงใบอนุญาตของตนเองไว้ รุ่นเผยแพร่มี `licenses/inventory.json` ซึ่งแสดงโมดูลที่ลิงก์จริงสำหรับ Linux amd64 พร้อมสำเนาข้อความใบอนุญาตและประกาศ หากขาดใบอนุญาตจะรายงานและหยุดขั้นตอนแพ็กเกจแบบเข้มงวด ใบอนุญาตไลบรารีมาตรฐาน Go อยู่ใน `licenses/GO-LICENSE` เอกสารนี้ไม่ได้เปลี่ยนใบอนุญาตของส่วนประกอบเหล่านั้นหรือระบุว่าส่วนพึ่งพาทั้งหมดใช้ Apache-2.0

fixture สคีมาที่ใช้เฉพาะทดสอบบนเครื่องบิลด์คัดลอกจากข้อกำหนด CycloneDX 1.6, 1.7 และ SPDX 2.3 ข้อความใบอนุญาตต้นฉบับ URL แหล่งที่มา และค่า SHA-256 เก็บไว้ใน `tests/schemas/` เซิร์ฟเวอร์เป้าหมายไม่จำเป็นต้องมี fixture เหล่านี้

ไฟล์ปฏิบัติการยังฝังฐานข้อมูลของ PCI ID Project (`pci.ids` รุ่น 2026.12.12) เพื่อระบุชื่อผู้ผลิตและอุปกรณ์ PCI โดยใช้ภายใต้สัญญาอนุญาต BSD แบบ 3 ข้อ และรุ่นที่เผยแพร่มีข้อความสัญญาอนุญาตอยู่ที่ `licenses/PCI-IDS-LICENSE`

- [Anchore Syft v1.57.1](https://github.com/anchore/syft/tree/v1.57.1)
- [CycloneDX 1.6](https://github.com/CycloneDX/specification/tree/1.6)
- [CycloneDX 1.7](https://github.com/CycloneDX/specification/tree/1.7.1)
- [SPDX 2.3](https://github.com/spdx/spdx-spec/tree/v2.3)
- [PCI ID database 2026.12.12](https://pci-ids.ucw.cz/)
