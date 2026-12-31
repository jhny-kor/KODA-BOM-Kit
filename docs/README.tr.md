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
  <a href="README.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <strong>Türkçe</strong>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.tr.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## Toplama kalitesi ve kapsam · 0.2.6

Ayrı BOM üreten varsayılan taramalar ile `ai-bom` / `domain-bom`, `collection-quality.json` ve `collection-quality.html` üretir. Bağımsız birleştirme ve yalnızca SPDX çıktısı bunları üretmez. HTML yerel olarak açılabilir. Sayılar gözlenen adayları ve kaydedilen hataları gösterir. Bağımsız envanter olmadan genel kapsama oranı bilinmez.

Linux wheel üst verilerini ve sürüm bildiren kopyalanmış Python modüllerini tanır. Bu, kurulum kanıtı değildir. SaaSBOM izin verilen nginx/Apache include dosyalarını, OpenAPI JSON ve uygulama URL beyanlarını okur, kullanımı kanıtlamaz. MBOM tarama kapsamındaki desteklenen üretim JSON ve in-toto kanıtlarını bulur. Derleme kanıtı eşleşen yerel ürün gerektirir ve imzalar doğrulanmamıştır.

AI yeterli model kanıtı içeren `settings.json` dosyalarını kabul eder. Varsayılan üst veri bütçesi 32.768 okuma olup `--model-metadata-read-limit` ile en fazla 262.144 olabilir. Tek bir yerel `--model-dir` içinde bağımsız model dosyalarına devam etmek için göreli `nextCursor` değerini `ai-bom --model-start-after` seçeneğine verin. Her iki sonucu saklayıp tanılamayı inceleyin. Paylaşımların ayrı süre ve girdi sınırları korunur.

HBOM mevcut macOS ve Windows fiziksel/mantıksal CPU çekirdek sayılarını kaydeder. Linux CBOM 20’den fazla sertifikalı paketleri ve izin verilen güven depolarını okur, ayrıştırma, izin ve boyut sorunlarını bildirir. Windows My depolarındaki açık sertifikaları da okur. Özel anahtarlar dışa aktarılmaz, PFX/P12 için açık sertifika dışa aktarımı gerekir. Linux OBOM dosya dışlamalarını koruyarak `/run` süreç ve soket üst verilerini gözler, sahibi bilinmeyen soketleri bildirir.


<p align="center"><strong>Linux · macOS · Windows — Üç sistem de yedi BOM ve bir birleşik BOM üretir.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>v0.2.6 sürümünü indir</b></a> ·
  İlk yazar <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Resmî depo</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.tr.md)** — Taramaları karşılaştırın, NVIDIA verilerini kaydedin, sonuçları çevrimdışı imzalayın ve model ağırlıklarının özetini hesaplamaya devam edin.

## GitHub üzerinden kurulum

Kurucu komutu kullanıcı `PATH` değişkenine ekler. Bash, Zsh veya Windows PowerShell kullanın. Güncelleme ve kaldırma için betiği saklayın.

Kurulumdan önce SHA-256 doğrulanır. Daha önce kurduysanız güncel betiği indirip güncelleme komutunu kullanın.

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

Güncelle — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · Kaldır — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

Güncelle — `.\install.ps1 -Replace` · Kaldır — `.\install.ps1 -Uninstall`

Kaldırma işlemi yalnızca kurucunun eklediği `PATH` girdisini siler. Önceki yollar ve raporlar korunur. Diğer terminalleri yeniden açın.

### İlk çalıştırma

Yazma izniniz olan bir dizinde `koda-bom` çalıştırın. Üç sistem de yedi BOM ve bir birleşik BOM üretir. Son satır `./bom-output/` altındaki yeni sonuç dizinini gösterir. [İşletim sistemine göre kapsam](support-matrix.tr.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Linux ana makine taraması | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

Durum ve eksiklerin nedeni için şu dosyaya bakın `collection.json` (`status`, `issues`). **0** — tamamlandı · **3** — kısmi sonuç · **2** — başarısız.

macOS ve Windows üzerinde `platform_scope` ile birlikte görülen 3 kodu kapsamın sınırlı olduğunu gösterir. Diğer sorunları da inceleyin.

macOS ve Windows üzerinde `koda-bom` LM Studio, Ollama ve Hugging Face model dizinlerini otomatik olarak tarar. Başka bir dizin için `--model-dir`, otomatik taramayı kapatmak için `--skip-model-discovery` kullanın. Dosyalar modelin çalıştığını kanıtlamaz.

Linux üzerinde `koda-bom` ve `koda-bom ai-bom`, NFS, CIFS/SMB ve CephFS dahil görünür, önceden bağlanmış ve desteklenen paylaşımlardaki model üst verilerini otomatik bulur. macOS ve Windows bilinen yerel model depolarını taramaya devam eder. Otomatik paylaşım keşfini kapatmak için `--skip-shared-model-discovery`, bir paylaşım dizini seçmek için `--shared-model-dir /mnt/models` kullanın.

Otomatik paylaşım taramaları süre ve girdi sınırları olan ayrı süreçlerde çalışır. Mevcut hesabın okuma izinleriyle üst verileri inceler, ağırlık dosyalarının tamamının özetini hesaplamaz. Eşdeğer bağlamalar tekilleştirilir. Toplayıcı depolama bağlamaz veya kimlik bilgisi istemez. İzin hataları, zaman aşımları ve sınırlar için `collection.json` içindeki `modelDiscovery` alanına veya tek başına AI-BOM çalıştırıldığında `model-discovery.json` dosyasına bakın. Başlatma seçenekleri çıkarım yapıldığını kanıtlamaz.

Otomatik paylaşım keşfi varsayılan Linux ana makine taramasında ve yol belirtilmeyen AI-BOM çalıştırmasında kullanılır. Açık yerel hedefler, hariç tutulan yollar, imaj taramaları ve yalnız girdi dosyalarıyla çalışan işlemler kapsamını korur. Docker birimleri ve Kubernetes PVC’leri yalnız desteklenen dosya sistemi toplayıcının bağlama ad alanında görünürse taranır. Bağlanmamış veya erişilemeyen depolama kapsam dışındadır.

## Çevrimdışı kurulum · Linux amd64

Linux amd64 arşivini ve ona karşılık gelen SHA-256 dosyasını indirin. Her ikisini hedef sunucuda boş bir dizine kopyalayıp aşağıdaki komutları orada çalıştırın. Hedef sunucuda Go kurmanız, paket indirmeniz veya güvenlik açığı veritabanı bulundurmanız gerekmez.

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

## Çıktı dosyaları · Linux / macOS / Windows

Son satırda `bom-output/` altında oluşturulan dizin gösterilir. Birleşik envanteri görmek için `bom.cdx.json` dosyasını açın. Yedi ayrı liste `boms/` dizinindedir.

| Dosya | İçerik |
|---|---|
| `boms/sbom.cdx.json` | Kurulu paketler, kütüphaneler ve uygulamalar |
| `boms/hbom.cdx.json` | Aygıtlar, sistem yazılımları ve sürücüler |
| `boms/cbom.cdx.json` | Sertifikalar ve algoritmalar gibi kriptografik varlıklar |
| `boms/obom.cdx.json` | Hizmetler, süreçler, soketler ve paketler arasında gözlenen ilişkiler |
| `boms/aibom.cdx.json` | Yerel model dosyaları, ağırlıklar ve sağlanan model üst verileri |
| `boms/saasbom.cdx.json` | OpenAPI belgesinde veya hizmet bildiriminde tanımlanan hizmetler ile vekil yapılandırmasında beyan edilen arka uçlar |
| `boms/mbom.cdx.json` | tarama kapsamındaki desteklenen üretim JSON ve in-toto kanıtlarını bulur. Derleme kanıtı eşleşen yerel ürün gerektirir ve imzalar doğrulanmamıştır. |

İlgili kanıt bulunmadığında bir liste boş kalabilir. Nedeni için listenin kanıt durumuna ve `collection.json` dosyasına bakın. Tracker'a üst dizindeki tek bir `sbom.cdx.json` (önerilir) veya `sbom.spdx.json` dosyasını gönderin; bkz. [Tracker kayıt sınırları](collector-guide.tr.md#trackera-kaydetme). Varsayılan biçimler CycloneDX 1.6 ve SPDX 2.3’tür. CycloneDX 1.7 çıktısını da almak için `--cyclonedx-17` ekleyin.

Listeleri yeniden birleştirmek için bildirim, ilişki ve sağlama toplamı dosyalarıyla birlikte `boms/` dizininin tamamını kopyalayın. `run_dir` değerini toplayıcının gösterdiği dizin yoluna ayarlayın.

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## Belgeler

- [Çevrimdışı kurulum ve sonuçları denetleme](air-gapped.tr.md)
- [Toplama komutları ve çıktı dosyaları](collector-guide.tr.md)
- [Donanım, kriptografi ve çalışma zamanı kanıtları](asset-inventory.tr.md)
- [Hizmet, yapay zekâ modeli ve üretim bildirimleri](additional-bom.tr.md)
- [Desteklenen platformlar ve toplama sınırları](support-matrix.tr.md)
- [Derleme ve doğrulama adımları](verification.tr.md)
- [Test sonuçları ve kapsamı](verification-results.tr.md)

### Kaynak kod ve test kılavuzları

- [Dış varlıkları içe aktarma](internal/assetimport/README.tr.md)
- [Platform envanteri](internal/platforminventory/README.tr.md)
- [Ürün tanımlama](internal/products/README.tr.md)
- [Oracle Linux VM](tests/oracle-vm/README.tr.md)
- [Ubuntu VM](tests/ubuntu-vm/README.tr.md)

## Lisans ve atıf

KODA BOM Kit, Apache-2.0 lisansıyla dağıtılır. İlk yazar ve pakete dahil edilen bağımlılıkların lisansları aşağıdaki bildirimlerde belirtilmiştir. [Apache-2.0](../LICENSE) · [Yazar bildirimi](../NOTICE) · [Üçüncü taraf bildirimleri](THIRD_PARTY_NOTICES.tr.md)
