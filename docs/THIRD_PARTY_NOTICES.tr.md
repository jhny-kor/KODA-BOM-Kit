# Üçüncü taraf bildirimleri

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
  <a href="THIRD_PARTY_NOTICES.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <strong>Türkçe</strong>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.1.11"><img src="badges/release.svg" alt="v0.1.11"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

KODA BOM Kit kaynak kodu Apache-2.0 kapsamında sağlanır. [LICENSE](../LICENSE) ve [İngilizce bildirimlere](THIRD_PARTY_NOTICES.md) bakın.

Bu yürütülebilir dosya Anchore Syft v1.57.1 ve geçişli Go bağımlılıklarını içerir. Bileşenler kendi lisanslarını korur. Sürüm paketi, Linux amd64 için gerçekten bağlanan modülleri listeleyen `licenses/inventory.json` ile lisans ve bildirim metinlerinin kopyalarını içerir. Eksik lisans raporlanır ve sıkı sürüm paketleme adımı durur. Go standart kitaplığının lisansı `licenses/GO-LICENSE` içinde bulunur. Bu dosya bileşenleri yeniden lisanslamaz veya tüm bağımlılıkların Apache-2.0 olduğunu ileri sürmez.

Yalnızca derleme makinesi testlerinde kullanılan şema fixture’ları CycloneDX 1.6 ve 1.7 ile SPDX 2.3 belirtimlerinden kopyalanmıştır. Üst proje lisans metinleri, kaynak URL’leri ve SHA-256 değerleri `tests/schemas/` altında korunur. Hedef sunucuda bu fixture’lar gerekmez.

Çalıştırılabilir dosya, PCI üretici ve aygıt adlarını vermek için PCI ID Project veritabanını da (`pci.ids`, sürüm 2026.12.12) içerir. Veritabanı 3 maddeli BSD Lisansı altında kullanılır; her sürüm lisans metnini `licenses/PCI-IDS-LICENSE` olarak içerir.

- [Anchore Syft v1.57.1](https://github.com/anchore/syft/tree/v1.57.1)
- [CycloneDX 1.6](https://github.com/CycloneDX/specification/tree/1.6)
- [CycloneDX 1.7](https://github.com/CycloneDX/specification/tree/1.7.1)
- [SPDX 2.3](https://github.com/spdx/spdx-spec/tree/v2.3)
- [PCI ID database 2026.12.12](https://pci-ids.ucw.cz/)
