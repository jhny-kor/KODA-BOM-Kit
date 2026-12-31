# SaaSBOM, AI-BOM ve MBOM için ek kanıtlar

<!-- koda-doc-nav -->
<p align="center">
  <a href="additional-bom.md"><img src="badges/en.svg" alt="English"></a>
  <a href="additional-bom.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="additional-bom.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="additional-bom.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="additional-bom.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="additional-bom.es.md"><img src="badges/es.svg" alt="Español"></a>
  <a href="additional-bom.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="additional-bom.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="additional-bom.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="additional-bom.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <strong>Türkçe</strong>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## Toplama kalitesi ve kapsam · 0.2.6

Ayrı BOM üreten varsayılan taramalar ile `ai-bom` / `domain-bom`, `collection-quality.json` ve `collection-quality.html` üretir. Bağımsız birleştirme ve yalnızca SPDX çıktısı bunları üretmez. HTML yerel olarak açılabilir. Sayılar gözlenen adayları ve kaydedilen hataları gösterir. Bağımsız envanter olmadan genel kapsama oranı bilinmez.

Linux wheel üst verilerini ve sürüm bildiren kopyalanmış Python modüllerini tanır. Bu, kurulum kanıtı değildir. SaaSBOM izin verilen nginx/Apache include dosyalarını, OpenAPI JSON ve uygulama URL beyanlarını okur, kullanımı kanıtlamaz. MBOM tarama kapsamındaki desteklenen üretim JSON ve in-toto kanıtlarını bulur. Derleme kanıtı eşleşen yerel ürün gerektirir ve imzalar doğrulanmamıştır.

AI yeterli model kanıtı içeren `settings.json` dosyalarını kabul eder. Varsayılan üst veri bütçesi 32.768 okuma olup `--model-metadata-read-limit` ile en fazla 262.144 olabilir. Tek bir yerel `--model-dir` içinde bağımsız model dosyalarına devam etmek için göreli `nextCursor` değerini `ai-bom --model-start-after` seçeneğine verin. Her iki sonucu saklayıp tanılamayı inceleyin. Paylaşımların ayrı süre ve girdi sınırları korunur.

HBOM mevcut macOS ve Windows fiziksel/mantıksal CPU çekirdek sayılarını kaydeder. Linux CBOM 20’den fazla sertifikalı paketleri ve izin verilen güven depolarını okur, ayrıştırma, izin ve boyut sorunlarını bildirir. Windows My depolarındaki açık sertifikaları da okur. Özel anahtarlar dışa aktarılmaz, PFX/P12 için açık sertifika dışa aktarımı gerekir. Linux OBOM dosya dışlamalarını koruyarak `/run` süreç ve soket üst verilerini gözler, sahibi bilinmeyen soketleri bildirir.



`domain-bom`, yerel kanıtları ve çıktıları okuyarak `saasbom.cdx.json`, `aibom.cdx.json`, `mbom.cdx.json` oluşturur. `--cyclonedx-17`, 1.7 dosyalarını ekler. `scan` aynı kanıt seçeneklerini kabul eder. Varsayılan ana makine toplaması yedi ayrı BOM'u `boms/` altına, birleşik belgeyi `bom.cdx.json` dosyasına yazar.

```sh
./koda-bom domain-bom --output-dir ./results --cyclonedx-17 \
  --saas-evidence ./services.json \
  --model-evidence ./model.json --model-artifact ./model.safetensors \
  --provenance ./provenance.json --provenance-artifact ./product.bin
```

SHA-256, gözlem kapsamı ve bilginin beyan mı rapor mu olduğu kaydedilir. İmza doğruluğu `koda:domain:authenticity` içinde doğrulanmamış olarak kalır. Sağlanan kanıtlarda `compositions.aggregate=incomplete` kullanılır. Beyan ve çıktı hash'i eşleştiğinde `artifact-binding=sha256-matched` yazılır. Tam ana makine taramasında kanıtı olmayan alan `no-evidence` ve bilinmeyen kapsamla işaretlenir.

Üç alan toplam 12 girdi kabul eder. Her JSON en fazla 16 MiB, her liste 10.000 öğedir. Yinelenen JSON anahtarları, URL kullanıcı bilgileri/sorguları/parçaları ve çözümlenmemiş sunucu şablonları reddedilir. Çıktıların hash'i akış halinde hesaplanır. Model ağırlıkları ve çalıştırılabilir dosyalar çalıştırılmaz.

## SaaSBOM

`--saas-evidence`, OpenAPI 3.x JSON veya `koda-services-1` kabul eder. OpenAPI başlık, sürüm, kök/yol/işlem düzeyindeki açık mutlak sunucu adreslerini ve kimlik doğrulama beyanlarını sağlar. Göreli sunucuların dağıtım konumu bilinmez. Açık anonim işlem varsa `authenticated=false`, incelenen tüm işlemler kimlik doğrulama gerektiriyorsa `true` kaydedilir. Yetersiz beyanda alan atlanır. Gövde örnekleri, güvenlik şeması içerikleri, açıklamalar ve sırlar dışarıda bırakılır. [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.1.html)

OpenAPI YAML da olabilir. YAML tek belge içermelidir; yinelenen anahtarlar reddedilir ve sayılar yazıldığı gibi korunur, yani `version: 1.0` `1.0` olarak kalır.

Host toplaması ters vekil ve yük dengeleyici yapılandırmasını da okur: nginx `upstream`, `proxy_pass` ve `grpc_pass`, Apache `ProxyPass` ve `BalancerMember`, HAProxy `backend` içindeki `server` satırları. Her arka uç, `observation=declared-proxy-backend` ve onu beyan eden dosya ile satırla birlikte hizmet olarak kaydedilir. Yalnızca şema, host ve port tutulur; yol, sorgu ve kimlik bilgileri atılır, değişken kullanan hedefler çözümlenmemiş olarak bildirilir. Bir arka ucun erişilebilir olup olmadığını bu beyan değil, OBOM'daki giden bağlantılar gösterir. Debian `*-available` dosyaları yalnızca `*-enabled` bağlantıları üzerinden geçerli sayılır; CBOM TLS beyanları için de aynı kural uygulanır. Dizin taraması bu bağlantıları izleyemezse dosyalar yine okunur ve etkinlik durumunun çözümlenemediği bir sorun olarak kaydedilir.

Sağlayıcı, güven sınırı, veri sınıflandırması ve hizmet bağımlılıkları için bu biçimi kullanın.

```json
{
  "schema": "koda-services-1",
  "services": [
    {
      "id": "app",
      "name": "Application",
      "provider": "Example",
      "endpoints": ["https://app.example.invalid/api"],
      "authenticated": true,
      "trustBoundary": true,
      "trustZone": "production",
      "data": [{"flow": "outbound", "classification": "personal-data", "name": "customer-record"}],
      "dependsOn": ["database"]
    },
    {
      "id": "database",
      "name": "Database service",
      "endpoints": ["https://database.example.invalid"],
      "authenticated": true
    }
  ]
}
```

`id` ve `name` zorunludur. Diğer örnek alanlar ve `version` isteğe bağlıdır. `dependsOn` aynı dosyadaki hizmet kimliğine başvurur. `flow`, hizmet açısından `inbound`, `outbound`, `bi-directional` veya `unknown` olur. Kimlik doğrulama, güven ve çağrı ilişkileri verilen beyanlara dayanır.

## AI-BOM

Linux üzerinde `koda-bom` ve `koda-bom ai-bom`, NFS, CIFS/SMB ve CephFS dahil görünür, önceden bağlanmış ve desteklenen paylaşımlardaki model üst verilerini otomatik bulur. macOS ve Windows bilinen yerel model depolarını taramaya devam eder. Otomatik paylaşım keşfini kapatmak için `--skip-shared-model-discovery`, bir paylaşım dizini seçmek için `--shared-model-dir /mnt/models` kullanın.

Otomatik paylaşım taramaları süre ve girdi sınırları olan ayrı süreçlerde çalışır. Mevcut hesabın okuma izinleriyle üst verileri inceler, ağırlık dosyalarının tamamının özetini hesaplamaz. Eşdeğer bağlamalar tekilleştirilir. Toplayıcı depolama bağlamaz veya kimlik bilgisi istemez. İzin hataları, zaman aşımları ve sınırlar için `collection.json` içindeki `modelDiscovery` alanına veya tek başına AI-BOM çalıştırıldığında `model-discovery.json` dosyasına bakın. Başlatma seçenekleri çıkarım yapıldığını kanıtlamaz.

Otomatik paylaşım keşfi varsayılan Linux ana makine taramasında ve yol belirtilmeyen AI-BOM çalıştırmasında kullanılır. Açık yerel hedefler, hariç tutulan yollar, imaj taramaları ve yalnız girdi dosyalarıyla çalışan işlemler kapsamını korur. Docker birimleri ve Kubernetes PVC’leri yalnız desteklenen dosya sistemi toplayıcının bağlama ad alanında görünürse taranır. Bağlanmamış veya erişilemeyen depolama kapsam dışındadır.

```sh
koda-bom ai-bom
koda-bom --skip-shared-model-discovery
# Linux
koda-bom ai-bom --shared-model-dir /mnt/models --output-dir ./shared-results
```

Hedef sunucudaki model dizinini belirtin. Ana makine toplaması izin verilen yollara aynı incelemeyi uygular.

```sh
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./ai-results
```

- Hugging Face `config.json` mimari, katman sayısı, dikkat başlıkları, en büyük bağlam ve nicemleme ayarlarını sağlar. Ağırlık indeksleri beyan edilen tensör sayısını ve parça listesini verir.
- safetensors/GGUF başlıkları biçim, tensör ve kullanılabilir metaveriyi sağlar. Model ve dosyalar bağımlılıklarla bağlanır. Büyük ağırlıklarda da sınırlı başlık alanı okunur. Yapılandırma/indeks/başlık hash'leri tüm dosya hash'inden ayrı tanımlanır.
- Ollama manifestleri model katmanlarını okunabilen yerel blob başlıklarına bağlar. Sunucunun güncel yükleme durumu çalışma zamanı kanıtı gerektirir.
- `config.json` yanındaki Hugging Face `README.md` model kartı lisans, `base_model`, `datasets`, `pipeline_tag`, dil ve kütüphane bilgisini verir. Temel modeller ve veri kümeleri modele bağlı beyan edilmiş bileşenler olur. Hugging Face önbelleğinde anlık görüntüyü gösteren `refs/main` ve diğer ref'ler `cache-ref` olarak kaydedilir. Model kartı alanları yayıncı beyanı olarak kalır.
- ONNX dosyaları IR sürümünü, üreticiyi, model sürümünü ve operatör kümelerini bildirir. `ai.onnx` ve `ai.onnx.ml` dışındaki operatör alanları yerel bir özel operatör kütüphanesi gerektirdiğinden `onnx:custom-operator-domain` olarak listelenir.
- PyTorch kontrol noktaları (`pytorch_model*.bin`, `.pt`, `.pth`, `.ckpt`, zip veya eski biçim), yüklenirken içe aktardıkları fonksiyonları çalıştıran pickle dosyalarıdır. KODA pickle opcode'larını çalıştırmadan gezer ve `pickle:safety` değerini `allowlisted-imports-only`, `unknown-imports` veya `dangerous-imports` olarak, `os.system` gibi her `pickle:dangerous-import` ile birlikte kaydeder. Sonuna kadar gezilemeyen dosya `pickle:inspection=incomplete` ile bildirilir ve asla yalnızca izinli sayılmaz; hatadan önce bulunan içe aktarmalar korunur. Protokol 0/1 pickle dosyaları ve eski `torch.save` dosyasının beş akışı da denetlenir. Yalnızca izinli olmayan her dosya için safetensors tercih edin. Bir Hugging Face model klasöründeki `pytorch_model.bin`, `training_args.bin` veya `optimizer.pt` gibi pickle ve ONNX dosyaları o modele bağlanır; model en az güvenli sonucu `artifact-pickle-safety` olarak bildirir. İncelenemeyen bir dosya modeli en az `unknown-imports` düzeyine çıkarır ve `artifact-inspection-status=incomplete` kaydedilir.
- Çalışan bir host'ta model yolu veya depo kimliğiyle başlatılmış vLLM, TGI, llama.cpp, SGLang, Triton ya da LMDeploy süreci, eşleşen modele `runtime-state=referenced-by-running-process` ve `serving-process` yazdırır; OBOM'daki süreç `model-reference` taşır. Bu başlangıç argümanlarını yansıtır; modeli her istekte seçen Ollama eşleştirilmez.

### NVIDIA GPU bulunan Linux sunucusunda Qwen

```sh
sudo ./koda-bom --output-dir ./koda-results

./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./qwen-results
```

`/srv/models/Qwen` yerine gerçek yolu kullanın. `snapshots/<revision>/`, `blobs/` dizinine bağlanıyorsa ikisini kapsayan `models--organization--model` dizinini seçin. Konteyner bind mount için ana makineden görünen depolama yolunu kullanın.

| Kanıt | Çıktı |
|---|---|
| Mimari, bağlam, hassasiyet, nicemleme, parçalar, tensörler | Biçim ve mevcut alanlara göre `boms/aibom.cdx.json` bileşenleri ve bağımlılıkları |
| H100 modeli, PCI kimlikleri, sürücü, donanım yazılımı | Linux PCI sysfs ve NVIDIA sürücü bilgilerinden `boms/hbom.cdx.json` |
| PyTorch, Transformers, vLLM, CUDA sürümleri | Kurulum metaverisi okunabiliyorsa ana makine/konteyner SBOM'u |
| Sunum süreci ve dinleme soketleri | Süreç ve çalıştırılabilir dosya gözlemlenirse `boms/obom.cdx.json` |

Model kartında bulunmayan eğitim/değerlendirme verisi ve soy bilgisi kaynak beyanı gerektirir. Güncel GPU/VRAM kullanımı, MIG ataması ve sunulan gerçek bağlam için çalışma zamanı gözlemleri gerekir.

Tek başına ağırlık çıktısı, tam SHA-256 ve safetensors veya GGUF v2/v3 başlıklarını `artifact-binding=sha256-calculated` ile kaydeder. safetensors dtype ve veri aralıklarını, GGUF mevcutsa `general.name`, `general.architecture`, `general.file_type` alanlarını sağlar. Tensör verisi ve model hesaplamaları ayrıca doğrulanmalıdır. [safetensors biçimi](https://github.com/safetensors/safetensors#format)

```sh
./koda-bom domain-bom --output-dir ./results \
  --model-artifact ./model.safetensors
```

Kimlik, revizyon, lisans, kaynak, temel modeller ve veri kümelerini `koda-model-1` ile bildirin. Örnek `sha256` yerine gerçek 64 karakterlik hash'i yazın. Her beyanı sırasıyla bir `--model-artifact` ile eşleştirin. Eşleşen beyan başka model biçimlerini de bağlayabilir.

```json
{
  "schema": "koda-model-1",
  "name": "example-model",
  "version": "revision-2",
  "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "license": "Apache-2.0",
  "source": "https://models.example.invalid/example-model",
  "task": "classification",
  "architecture": "transformer",
  "purl": "pkg:huggingface/example/example-model",
  "supplier": "Example Labs",
  "description": "Ticket classifier fine-tuned from base-model",
  "documentation": "https://models.example.invalid/example-model/card",
  "trainingApproach": "supervised",
  "useCases": ["support ticket triage"],
  "limitations": ["English text only"],
  "baseModels": [{"name": "base-model", "version": "revision-1"}],
  "datasets": [{"name": "training-data", "version": "v1", "source": "https://data.example.invalid/training", "classification": "internal", "sensitiveData": ["PII"]}]
}
```

Modeller `machine-learning-model`, veri kümeleri `data` türündedir. Bağımlılıklar ve `modelCard.modelParameters.datasets` başvuruları korunur. Her temel model/veri kümesi `name` gerektirir, `version`, `sha256`, `source`, `license` kabul eder. Bu metaveri sağlayıcı beyanıdır. Ayrıca sağlanan ana çıktının hash'i doğrudan doğrulanır.

G7 SBOM for AI model öğeleri için isteğe bağlı alanlar: `purl`, `supplier`, `description`, `documentation`, `trainingApproach`, `useCases`, `limitations`. `purl` model tanımlayıcısı, `supplier` üretici, `documentation` ise model kartı veya eğitim belgesi URL'sidir. `trainingApproach` şu değerleri kabul eder: `supervised`, `unsupervised`, `reinforcement-learning`, `semi-supervised`, `self-supervised`. Bunlar bileşene, `externalReferences` ve `modelCard` (`approach`, `considerations`) alanlarına yazılır. Veri kümeleri ayrıca `description`, `classification`, `sensitiveData` kabul eder (örneğin `PII` veya `copyright`); bunlar `data` girdisine yazılır. Hugging Face önbellek anlık görüntüsünde (`models--<owner>--<name>/snapshots/<revision>`) bulunan model `pkg:huggingface/<owner>/<name>@<revision>` alır; model kartında `<owner>/<name>` depo kimliğiyle adlandırılan temel model revizyonsuz aynı purl'ü alır. Her alan BOM'u oluşturma zamanını ve koda-bom sürümünü `metadata.timestamp`, `metadata.tools` alanlarına yazar; ana bilgisayar taraması tarama başlangıç zamanını kullanır. Ayrıca 1.6 ve 1.7 dosyalarının paylaştığı bir `serialNumber`, yaşam döngüsü aşamasını, verilmişse `--author` değerini ve listelenen bileşenleri ile hizmetleri adlandıran `compositions` içerir.

Tam olarak bir SPDX tanımlayıcısı olan `license`, `license.id` olarak, diğer her metin `license.name` olarak yazılır. Bildirdiğinizde kalan G7 öğelerini başka isteğe bağlı alanlar kaydeder: `inputs` ve `outputs` (`text` gibi biçimler) `modelCard.modelParameters` alanına, `metrics` (`type`, `value`, isteğe bağlı `slice`) `quantitativeAnalysis.performanceMetrics` alanına, `securityReferences` (`threat-model`, `risk-assessment` veya `security-contact` gibi `type` ve `url`) `externalReferences` alanına gider. `system` (`name`, isteğe bağlı `version`, `producer`, `description`) yapay zeka sistemini modele bağımlı bir `application` bileşeni olarak ekler. Veri kümeleri ayrıca `owner` ve bir `contents` URL'si kabul eder; bunlar `data.governance.owners` ve `data.contents.url` alanlarına yazılır. Her liste en fazla 64 girdi tutar.

```json
{
  "inputs": ["text"],
  "outputs": ["label"],
  "metrics": [{"type": "accuracy", "value": "0.91", "slice": "validation"}],
  "securityReferences": [{"type": "threat-model", "url": "https://models.example.invalid/example-model/threats"}],
  "system": {"name": "ticket-triage", "version": "1.0", "producer": "Example Labs"},
  "datasets": [{"name": "training-data", "owner": "Example Data Office", "contents": "https://data.example.invalid/training/files"}]
}
```

G7 listesi gönüllüdür; toplayıcı yalnızca gözlemlediğini veya sizin bildirdiğinizi kaydeder. Performansı ölçmez, güvenlik kontrollerini değerlendirmez ve veri kümelerinin kökenini izlemez. Altyapı öğeleri aynı ana bilgisayarın SBOM, HBOM ve OBOM dosyalarındadır.

## MBOM

### Yazılım derleme kaynağı

`--provenance`, SLSA provenance v1 içeren in-toto Statement v1 kabul eder. Gerçek ürünü `--provenance-artifact` ile verin. Tam olarak bir `subject` SHA-256 ile eşleşmelidir. Derleyici, derleme türü, girdiler, çalıştırma kimliği ve zamanlar `formulation.workflows` alanına yazılır. Ham iç/dış parametreler atlanır. `mbom.cdx.json` yazan bir taramada `sbom.cdx.json`, MBOM'un `urn:cdx:<serial>/1` BOM-Link değerini taşıyan `formulation` türünde bir `externalReferences` girdisiyle ona işaret eder. [SLSA provenance v1](https://slsa.dev/spec/v1.0/provenance)

Zorunlu alanlar `_type=https://in-toto.io/Statement/v1`, `predicateType=https://slsa.dev/provenance/v1`, `subject[].name`, `subject[].digest.sha256`, `predicate.buildDefinition.buildType`, `predicate.runDetails.builder.id` şeklindedir. `resolvedDependencies` ve `runDetails.metadata` içindeki `invocationId`, `startedOn`, `finishedOn` varsa kullanılır. DSSE zarflarını dışarıda doğrulayıp Statement JSON olarak çıkarın.

### Fiziksel üretim

`--provenance` ile `koda-manufacturing-1` kullanın. Ürün/parça kimlikleri ve parça numaraları fiziksel öğeleri tanımlar.

```sh
./koda-bom domain-bom --output-dir ./results \
  --provenance ./manufacturing.json
```

```json
{
  "schema": "koda-manufacturing-1",
  "observedAt": "2026-11-21T01:00:00Z",
  "observation": "reported",
  "product": {"id": "server", "name": "Server", "model": "R1", "partNumber": "SRV-R1", "manufacturer": "Example"},
  "parts": [{"id": "board", "name": "Mainboard", "partNumber": "MB-1"}],
  "steps": [
    {"name": "Install board", "action": "assembly", "inputIds": ["board"]},
    {"name": "Acceptance test", "action": "test", "inputIds": ["board"]}
  ]
}
```

Planlanan aşamalar için `observation=declared`, gerçekleştiği raporlananlar için `reported` kullanılır. `observedAt` kayıt alınma zamanıdır. İşlemler `assembly`, `inspection`, `test`, `packaging` olabilir. En fazla 1.000 aşama dizi sırasıyla bağlanır. `startedOn`/`finishedOn` isteğe bağlıdır. `inputIds`, `parts` kimliklerine başvurur. Ürün/parça `version` içerebilir.

## Çalıştırılabilir kaynak örnekleri

`internal/domainbom/testdata/` küçük sentetik hizmet/OpenAPI, model, SLSA ve üretim örnekleri içerir.

```sh
./koda-bom domain-bom --output-dir ./results --cyclonedx-17 \
  --saas-evidence ./internal/domainbom/testdata/services.json \
  --saas-evidence ./internal/domainbom/testdata/openapi.json \
  --model-evidence ./internal/domainbom/testdata/model.json \
  --model-artifact ./internal/domainbom/testdata/model.safetensors \
  --provenance ./internal/domainbom/testdata/provenance.json \
  --provenance-artifact ./internal/domainbom/testdata/product.bin

./koda-bom domain-bom --output-dir ./results --cyclonedx-17 \
  --provenance ./internal/domainbom/testdata/manufacturing.json
```

[Toplama kapsamı](support-matrix.tr.md) · [Varlık envanteri](asset-inventory.tr.md)
