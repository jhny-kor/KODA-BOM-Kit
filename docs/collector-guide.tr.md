# KODA BOM Kit — Toplama komutları ve çıktı dosyaları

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
  <a href="collector-guide.th.md"><img src="badges/th.svg" alt="ไทย"></a>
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


## İlk çalıştırma

[Kurulum ve ilk çalıştırma](README.tr.md)

Kurucu komutu kullanıcı `PATH` değişkenine ekler. Bash, Zsh veya Windows PowerShell kullanın. Güncelleme ve kaldırma için betiği saklayın.

Yazma izniniz olan bir dizinde `koda-bom` çalıştırın. Üç sistem de yedi BOM ve bir birleşik BOM üretir. Son satır `./bom-output/` altındaki yeni sonuç dizinini gösterir.

```sh
koda-bom
```

Kaldırma işlemi yalnızca kurucunun eklediği `PATH` girdisini siler. Önceki yollar ve raporlar korunur. Diğer terminalleri yeniden açın.

Kurulumdan sonra örneklerde `./koda-bom` yerine `koda-bom` kullanın. Yardımcı betikler çevrimdışı arşivde bulunur.

Durum ve eksiklerin nedeni için şu dosyaya bakın `collection.json` (`status`, `issues`). **0** — tamamlandı · **3** — kısmi sonuç · **2** — başarısız.

macOS ve Windows üzerinde `platform_scope` ile birlikte görülen 3 kodu kapsamın sınırlı olduğunu gösterir. Diğer sorunları da inceleyin.

macOS ve Windows üzerinde `koda-bom` LM Studio, Ollama ve Hugging Face model dizinlerini otomatik olarak tarar. Başka bir dizin için `--model-dir`, otomatik taramayı kapatmak için `--skip-model-discovery` kullanın. Dosyalar modelin çalıştığını kanıtlamaz.

Linux üzerinde `koda-bom` ve `koda-bom ai-bom`, NFS, CIFS/SMB ve CephFS dahil görünür, önceden bağlanmış ve desteklenen paylaşımlardaki model üst verilerini otomatik bulur. macOS ve Windows bilinen yerel model depolarını taramaya devam eder. Otomatik paylaşım keşfini kapatmak için `--skip-shared-model-discovery`, bir paylaşım dizini seçmek için `--shared-model-dir /mnt/models` kullanın.

Otomatik paylaşım taramaları süre ve girdi sınırları olan ayrı süreçlerde çalışır. Mevcut hesabın okuma izinleriyle üst verileri inceler, ağırlık dosyalarının tamamının özetini hesaplamaz. Eşdeğer bağlamalar tekilleştirilir. Toplayıcı depolama bağlamaz veya kimlik bilgisi istemez. İzin hataları, zaman aşımları ve sınırlar için `collection.json` içindeki `modelDiscovery` alanına veya tek başına AI-BOM çalıştırıldığında `model-discovery.json` dosyasına bakın. Başlatma seçenekleri çıkarım yapıldığını kanıtlamaz.

Otomatik paylaşım keşfi varsayılan Linux ana makine taramasında ve yol belirtilmeyen AI-BOM çalıştırmasında kullanılır. Açık yerel hedefler, hariç tutulan yollar, imaj taramaları ve yalnız girdi dosyalarıyla çalışan işlemler kapsamını korur. Docker birimleri ve Kubernetes PVC’leri yalnız desteklenen dosya sistemi toplayıcının bağlama ad alanında görünürse taranır. Bağlanmamış veya erişilemeyen depolama kapsam dışındadır.

## 0.1.17 · Model ağırlığı özetleri

Linux taramasına bu seçenekleri ekleyin. Yalnızca aynı açılışta tamamlanan ve değişmeyen dosyaların imzalı kayıtları kullanılır. Yarım kalan dosyalar baştan okunur. Anahtarları tarama alanının dışında tutun. `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

ext4, XFS, Btrfs ve tmpfs için varsayılan önbellek süresi 24 saattir. Ayarlar yalnızca özet işleminin etkin süresini (%), arabelleğini (MiB) ve okuma hızını (MiB/s) sınırlar.

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · Çevrimdışı imzalar

Ed25519 özel anahtarını (PKCS#8 PEM) sonuçların dışında tutun. Güvenilirliği ayrıca doğrulanmış açık anahtarla (SPKI PEM) doğrulayın. `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · Süreç ve sertifika kanıtı

Süreç kimliğini ve yüklenen kitaplıkları birlikte inceleyin. Yapılandırmadaki yol, istemcinin aldığı sertifikayı doğrulamaz.

## 0.1.14 · NVIDIA gözlemleri

nvidia-smi kaydından hemen sonra aynı Linux makinesinde tarama yapın. Başlatma seçenekleri gerçek bağlam uzunluğunu doğrulamaz. `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · Taramaları karşılaştırma

İki sonuç dizini ve yeni bir çıktı yolu belirtin. Kapsam belirsizse `not_observed` silinmeyi doğrulamaz. `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · Toplama kapsamı

`collection.json` içindeki `completeness` lisans, çalıştırılabilir dosyaların sahibi olan paketler, aygıt yazılımı ve model gözlemlerini sayar. `integrity.packages` içinde `checkedFiles` değerini `targetFiles` değerine bölün. Uyumsuzluklar da sayılır. `modifiedFiles`, `missingFiles` ve `skipReasons` alanlarını inceleyin. Paylaşılan dosyalar toplamda bir kez ve her sahip için bir kez sayılır. Birden çok hedef için `targets[].integrity` alanına bakın.

## Kapsamı seçme

Çalışan makinede işletim sistemini, paketleri, konteynerleri ve okunabilen donanımı envantere ekleyebilirsiniz. Dizin taraması o dizin ağacını kapsar. İmaj taraması dışa aktarılmış bir Docker veya OCI arşivini okur. Her çalıştırmada bir girdi türü seçin. Varsayılan sınırlar bir milyon normal dosya ve 30 dakikadır. `--max-files 0 --timeout 0` bu iki sınırı kaldırır. İzinler, dosya sistemi sınırları ve arşiv çözümleme sınırları geçerliliğini korur.

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## Bir veya daha fazla dizini tarama

Betik hedef dizini ve isteğe bağlı olarak sonuçların üst dizinini alır. `--no-context` kullanır ve `/` hedefini reddeder. Boşluk içeren yolları tırnak içine alın. Bir dizini dışlamak için `--exclude-dir`, bir deseni dışlamak için `--exclude` kullanın. Birden fazla hedefte çakışmayan dizinler seçin ve dışlanan dizinlerin mutlak yollarını verin. Birleştirmeden sonra bulguların konumları `target-1` ve `target-2` ile korunur.

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## Canlı yama kanıtlarını okuma

Makine taraması çekirdeğin canlı yama durumunu sysfs üzerinden okur. İsteğe bağlı betik kurulu Canonical Livepatch, Ksplice veya Uptrack istemcilerini sorgular ve çıktıyı süzer. Bir raporun güncel sayılması için aynı açılış ve çekirdekle eşleşmesi ve en fazla 24 saatlik olması gerekir. Bir kaydın bulunmaması belirli bir CVE’nin giderilip giderilmediğini göstermez.

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## Çalışma grafiğini yeniden oluşturma veya kümeyi birleştirme

Makinenin OBOM’u dinleyen soketleri, süreçleri ve kurulu paketleri ilişkilendirir. Yerel dinleme adresi tek başına dışarıdan erişimi göstermez. Dışa aktarılan gözlemleri `--kubernetes-evidence` veya `--network-evidence` ile ekleyin. `set_dir` değerini ayırma işleminin oluşturduğu `bom-set.json` dosyasını içeren dizine ayarlayın. İlişki ve sağlama toplamı dosyalarını birlikte saklayın. Eski `mlbom.cdx.json` adını kullanan kümeler de birleştirilebilir. Bir süreç bileşeni yürütülebilir dosyasının adını taşır ve PID değerini `koda:obom:pid` içinde tutar.

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## Diğer listeler için kanıt sağlama

Yapay zekâ toplayıcısına kurulu modelin dizinini verin. SaaS ve üretim kayıtları için hizmet veya süreç bildirimi sağlayın. Redfish aygıtları, sistem yazılımı veya kriptografik gözlemler için `--asset-evidence` kullanın. Derleme listesi taranan ürünle SHA-256 eşleştiğinde ilişkilendirilir. Girdi biçimleri sayfa sonundaki kılavuzlardadır.

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## IBM AIX ve Oracle kayıtlarını içe aktarma

Betiği AIX’te, içe aktarma komutunu Linux analiz makinesinde çalıştırın. Oracle Home sahibinin kaydettiği OPatch çıktısını ve gerekiyorsa DBA tarafından dışa aktarılan SQL yama geçmişini verin. En fazla sekiz ayrı Home desteklenir. Listener sürümü için aynı Home’dan gelen kanıt gerekir. Yama kimliklerini ilgili üretici duyurusuyla karşılaştırın.

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## Dağıtılmış bağımlılıkları belirleme

npm ve pnpm ilişkileri kurulu konumlara, eş bağımlılık çözümlemesine ve sürümlere dayanır. Statik JavaScript tanıma jQuery, jQuery UI ve Fancytree’yi kapsar. Go gömülü derleme bilgilerini, Rust ELF cargo-auditable verilerini kullanır. .NET için .deps.json dağıtılmış yönetilen DLL’lerle karşılaştırılır, Ruby için kurulu gemspec dosyaları kullanılır. Java taraması WAR, EAR ve Spring Boot içindeki arşiv yollarını korur. Açılmış bir `WEB-INF/lib` içindeki JAR’lar, WAR içinde olduğu gibi gömülü POM’larla ilişkilendirilir. Koordinatı ve sürümü dağıtılmış bir JAR ile tam eşleşen bildirim, Spring 5’te olduğu gibi Maven meta verisi olmayan JAR’a da bağlanır. Bilinmeyen koordinatlar çözümlenmeden kalır.

## Dağıtımı tedarikçi listesiyle karşılaştırma

Bir WAR veya EAR dosyasıyla bu arşivin SHA-256 değerini içeren bir CycloneDX 1.4–1.7 veya SPDX 2.3 belgesi verin. `reconcile.json` içindeki `common`, `observedOnly`, `supplierOnly` ve `unresolved` alanlarını inceleyin. Tracker’a gözlenen listeyi gönderin. Üst sınır dağıtım için 512 MiB, tedarikçi belgesi için 32 MiB’dir.

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## Kapsamı doğrulama

Derleme veya test makinesinde değişmeyen aynı dağıtımı KODA, Syft ve Trivy ile karşılaştırın. Betik Python 3.11 veya daha yeni bir sürüm gerektirir. Doğrulanmış bileşen ve ilişkiler için `--expected`, gerileme denetimi için `--baseline` kullanın. İsteğe bağlı Tracker testleri verileri belirtilen test hizmetine yükler. Saklanan grafiği denetlemek için `--normalized-bom-command` sağlayın.

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## Tracker'a kaydetme

KODA SBOM Tracker her kayıtta bir SBOM dosyası kabul eder. Aşağıdaki sınırlar Tracker varsayılanlarıdır.

- **Yalnızca bir** SBOM dosyası yükleyin. Sonuç dizininin tamamını içeren arşiv reddedilir; arşiv yalnızca o dosyayı içermelidir (ZIP, TAR, TAR.GZ veya 7Z). `sbom.cdx.json.gz` gibi yalnızca gzip ile sıkıştırılmış dosya desteklenmez.
- **CycloneDX'i tercih edin.** Tracker SPDX'i CycloneDX'e dönüştürür; SPDX dosya girdileri, `koda:host:*`/`koda:container:*` açıklamaları ve donanım `CONTAINS` ilişkileri yalnızca saklanan belgenin özelliklerinde kalır.
- Bir kayıt en fazla 50.000 bileşen içerir (`TRACKER_MAX_SBOM_COMPONENTS`). 128 MiB'ı aşan CycloneDX 1.6/1.7 JSON büyük belge yolundan işlenir.
- SPDX, boşluklar kaldırıldıktan sonra 128 MiB, 4 milyon JSON öğesi (`TRACKER_MAX_SBOM_JSON_ITEMS`) ve 50.000 paketle sınırlıdır. Çok sayıda dosya girdisi olan tüm ana makine sonucu, dosya küçük olsa bile bu sınırları aşabilir. 128 MiB'ı aşan SPDX kabul edilmez; büyük ana makineleri CycloneDX ile kaydedin.
- Büyük bir ana makinenin CycloneDX sonucu, Tracker yöneticisi bileşen, bağımlılık ve referans sınırlarını **설정 > 처리 한도** (Ayarlar > İşleme sınırları) ekranında veya sunucunun `.env` dosyasında (`TRACKER_MAX_SBOM_*`) yükselttiğinde tek kayıt olarak eklenir. Ekran, sunucu belleğinden hesaplanan önerilen üst değeri de gösterir; ayarlar ve bir örnek Tracker sorun giderme kılavuzunun büyük SBOM bölümündedir. Sınırlar yükseltilemiyorsa `containers/<ad>/` altındaki konteyner SBOM'larını ayrı ayrı kaydedin veya uygulama dizinlerini ayrı ayrı toplayın.
- `inventory.syft.json`, `assets.json`, `collection.json`, `context.json` ve `SHA256SUMS` dosyalarını kanıt olarak saklayın; toplama özeti SBOM içinde özellik olarak taşınır.

## Toplama sonuçlarını yorumlama

`run_dir` değerini toplayıcının yazdırdığı yola ayarlayın. Çıkış kodu 0 tamamlandı, 3 kısmi sonuç, 2 hata anlamına gelir. Sınırlar, eksikler ve hatalar için `collection.json`, çalışma zamanı ilişkileri için `context.json`, aygıt veya sertifika kanıtları için `assets.json` dosyasını inceleyin. Her konteyner veya imaj dizininin kendi sağlama toplamları vardır. Yalnızca sürüm ve tarihe bakarak güvenlik açığı durumu belirlenemez.

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'`, toplayıcıyı çalıştıran kuruluşu SBOM yazarı olarak `metadata.authors` alanına ve SPDX `Organization:` oluşturucusu olarak çalıştırmanın tüm belgelerine kaydeder. Tarama, `aix-import`, `asset-import`, `platform-inventory`, `obom`, `domain-bom` ve `ai-bom` bu seçeneği kabul eder. Seçenek yoksa yazar yazılmaz ve `metadata.tools` yalnızca koda-bom adını içerir. `metadata.lifecycles`, canlı ana bilgisayar, konteynerleri ve içe aktarılan ana bilgisayar kayıtları için `operations`, bir dizin, imaj veya bağımsız `domain-bom` için `post-build` olur. `scan-directory.sh` ve `collect-livepatch-status.sh` başlatıcıları da `--author` seçeneğini aynen iletir. `sbom.cdx.json` ile 1.7 dosyası aynı `serialNumber` değerini paylaşır.

Kayıtlı bir kuruluş, örneğin bir RPM üreticisi, bileşenin `supplier` değeri olur. Her yazılım bileşeni, toplayıcının belirleyemediğini `koda:component:unknown` içinde, bildiği ama dışarıda bıraktığını `koda:component:withheld` içinde `producer`, `version`, `identifier`, `hash` ve `license` değerlerinin virgülle ayrılmış listesi olarak belirtir. Bir pakette kayıtlı bakımcı veya yazar, kişisel iletişim bilgisi olduğu için dışarıda bırakılır. Paket veritabanlarında kurulu paketin kendi özeti bulunmaz. Bu nedenle RPM, dpkg veya apk tarafından kaydedilen her çalıştırılabilir dosya ve paylaşılan kitaplık okunur; SHA-256 değeri ve yolu, `sha256sum -c` komutunun okuduğu biçimde pakete `koda:integrity:sha256` özelliği olarak (SPDX'te açıklama olarak) yazılır; `hash` yalnızca böyle bir dosyası olmayan paketlerde bilinmez olarak kalır. Taranan hedef, başka hiçbir bileşenin bağımlı olmadığı her bileşene bağımlıdır ve `compositions`, `incomplete` ifadesinin kapsadığı hedefi adlandırır.

Toplayıcı çıktısını imzalamaz. Yazar imzası için `SHA256SUMS` dosyasını kuruluşunuzun anahtarıyla imzalayın, örneğin `gpg --detach-sign SHA256SUMS`, ve imzayı koleksiyonla birlikte teslim edin.

## Ayrı makinede derleme

Derleme makinesinde Go ve Python 3 kullanılır. Bu sürüm Go 1.26.11 ile derlenmiştir. Farklı bir Go kullanıyorsanız doğrulanmış çalıştırılabilir dosyanın yolunu ve SHA-256 değerini verin. Çevrimdışı derleme için önceden doldurulmuş bir modül önbelleği gerekir. Yayımlanan arşiv Linux amd64 içindir, kaynak kod Linux ARM64 için de derlenebilir. Derleme kökeni `release.json` dosyasına yazılır.

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## Belgeler

- [Çevrimdışı kurulum ve sonuçları denetleme](air-gapped.tr.md)
- [Donanım, kriptografi ve çalışma zamanı kanıtları](asset-inventory.tr.md)
- [Hizmet, yapay zekâ modeli ve üretim bildirimleri](additional-bom.tr.md)
- [Desteklenen platformlar ve toplama sınırları](support-matrix.tr.md)
- [Derleme ve doğrulama adımları](verification.tr.md)
- [Test sonuçları ve kapsamı](verification-results.tr.md)
