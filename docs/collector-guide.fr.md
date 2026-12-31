# KODA BOM Kit — Commandes de collecte et fichiers produits

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="collector-guide.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="collector-guide.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="collector-guide.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="collector-guide.es.md"><img src="badges/es.svg" alt="Español"></a>
  <strong>Français</strong>
  <a href="collector-guide.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="collector-guide.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="collector-guide.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="collector-guide.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## Qualité et périmètre de collecte · 0.2.6

Les analyses par défaut avec BOM séparés et `ai-bom` / `domain-bom` génèrent `collection-quality.json` et `collection-quality.html`. La fusion seule et la sortie SPDX seule ne les génèrent pas. Ouvrez le HTML localement. Les nombres décrivent les candidats observés et les échecs consignés. La couverture globale reste inconnue sans inventaire indépendant.

Linux identifie les métadonnées wheel et les modules Python copiés déclarant une version. Cela ne prouve pas leur installation. SaaSBOM lit les includes nginx/Apache autorisés, OpenAPI JSON et les URL déclarées dans les applications, sans prouver leur usage. MBOM découvre les JSON de fabrication pris en charge et les preuves in-toto dans le périmètre. Une preuve de compilation exige un produit local correspondant et les signatures restent non vérifiées.

AI accepte `settings.json` avec des preuves de modèle suffisantes. Le budget est de 32 768 lectures par défaut, jusqu’à 262 144 avec `--model-metadata-read-limit`. Pour poursuivre les fichiers de modèles autonomes dans un seul `--model-dir` local, transmettez le `nextCursor` relatif à `ai-bom --model-start-after`. Conservez les deux résultats et vérifiez les diagnostics. Les partages gardent leurs limites de durée et de nombre d’entrées.

HBOM relève les nombres de cœurs physiques et logiques macOS et Windows disponibles. CBOM Linux lit les lots de plus de 20 certificats et les magasins de confiance autorisés, avec diagnostics de lecture, droits et taille. Windows lit aussi les certificats publics My. Les clés privées ne sont jamais exportées et PFX/P12 exige un export public. OBOM Linux observe processus et sockets sous `/run` en conservant les exclusions de fichiers et signale les propriétaires inconnus.


## Première exécution

[Installation et première exécution](README.fr.md)

Le programme ajoute la commande au `PATH` de votre compte. Utilisez Bash, Zsh ou Windows PowerShell et conservez le script pour les mises à jour et la désinstallation.

Lancez `koda-bom` dans un dossier accessible en écriture. Les trois systèmes produisent sept BOM et une version fusionnée. La dernière ligne indique le nouveau dossier de résultats dans `./bom-output/`.

```sh
koda-bom
```

La désinstallation supprime uniquement l’entrée de `PATH` ajoutée par le script. Les autres chemins et les rapports sont conservés. Rouvrez les autres terminaux.

Après installation, remplacez `./koda-bom` par `koda-bom` dans les exemples. L’archive hors ligne contient les scripts auxiliaires.

Consultez l’état et les anomalies dans `collection.json` (`status`, `issues`). **0** — terminé · **3** — partiel · **2** — échec.

Sous macOS et Windows, le code 3 avec `platform_scope` indique une couverture limitée. Vérifiez aussi les autres anomalies.

Sur macOS et Windows, `koda-bom` recherche automatiquement les modèles de LM Studio, Ollama et Hugging Face. Utilisez `--model-dir` pour choisir un autre dossier ou `--skip-model-discovery` pour désactiver la recherche. Les fichiers seuls ne confirment pas une inférence en cours.

Sous Linux, `koda-bom` et `koda-bom ai-bom` détectent automatiquement les métadonnées des modèles sur les partages compatibles, visibles et déjà montés, dont NFS, CIFS/SMB et CephFS. macOS et Windows continuent à examiner les dépôts locaux connus. Utilisez `--skip-shared-model-discovery` pour désactiver cette détection ou `--shared-model-dir /mnt/models` pour choisir un répertoire partagé.

Les analyses automatiques des partages utilisent des processus isolés avec des limites de durée et de nombre d’entrées. Elles lisent les métadonnées avec les permissions du compte courant, sans hacher les fichiers de poids entiers. Les montages équivalents sont dédupliqués. Le collecteur ne monte pas de stockage et ne demande pas d’identifiants. Consultez les erreurs de permissions, délais dépassés et limites dans `modelDiscovery` de `collection.json` ou dans `model-discovery.json` pour AI-BOM seul. Les arguments de démarrage ne prouvent pas une inférence.

La détection automatique des partages accompagne la collecte Linux par défaut et AI-BOM sans chemin. Les cibles locales explicites, exclusions, analyses d’images et exécutions basées uniquement sur des fichiers d’entrée gardent leur périmètre. Les volumes Docker et PVC Kubernetes sont inclus uniquement si leur système de fichiers compatible est visible dans l’espace de noms de montage du collecteur. Le stockage non monté ou inaccessible reste hors couverture.

## 0.1.17 · Empreintes des poids

Ajoutez ces options sous Linux. Seuls les résultats signés de fichiers inchangés et terminés depuis le même démarrage sont réutilisés. Un fichier interrompu est relu en entier. Gardez les clés hors du périmètre. `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

Sur ext4, XFS, Btrfs et tmpfs, le cache expire par défaut après 24 heures. Ces limites concernent uniquement le hachage et règlent le temps actif (%), le tampon (MiB) et la lecture (MiB/s).

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · Signatures hors ligne

Conservez la clé privée Ed25519 (PKCS#8 PEM) hors des résultats. Vérifiez avec une clé publique (SPKI PEM) authentifiée séparément. `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · Preuves de processus et de certificats

Vérifiez le processus et les bibliothèques chargées. Le chemin déclaré dans la configuration ne confirme pas le certificat reçu par le client.

## 0.1.14 · Observations NVIDIA

Lancez la collecte sur le même hôte Linux juste après le relevé nvidia-smi. Les options de démarrage ne confirment pas la longueur réelle du contexte. `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · Comparer deux collectes

Indiquez deux dossiers de résultats et un nouveau chemin de sortie. Si le périmètre est incertain, `not_observed` ne confirme aucune suppression. `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · Couverture de la collecte

Dans `collection.json`, `completeness` recense les licences, paquets propriétaires des exécutables, micrologiciels et modèles observés. Dans `integrity.packages`, divisez `checkedFiles` par `targetFiles`. Les écarts sont inclus. Consultez aussi `modifiedFiles`, `missingFiles` et `skipReasons`. Un fichier partagé compte une fois au total et une fois par propriétaire. Pour plusieurs cibles, consultez `targets[].integrity`.

## Choisir le périmètre

Sur un hôte actif, le collecteur inventorie le système, les paquets, les conteneurs et le matériel accessible. L’analyse d’un répertoire couvre son arborescence. Celle d’une image lit une archive Docker ou OCI exportée. Choisissez un type d’entrée par exécution. Les limites par défaut sont d’un million de fichiers ordinaires et de 30 minutes. `--max-files 0 --timeout 0` lève ces deux limites. Les droits d’accès et les limites du système de fichiers et des archives continuent de s’appliquer.

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## Analyser un ou plusieurs répertoires

Le script prend un répertoire cible et, en option, le répertoire parent des résultats. Il utilise `--no-context` et refuse `/`. Placez les chemins contenant des espaces entre guillemets. Employez `--exclude-dir` pour un répertoire et `--exclude` pour un motif. Avec plusieurs cibles, choisissez des arborescences distinctes et des chemins absolus pour les exclusions de répertoires. Les emplacements restent identifiés par `target-1`, `target-2` après fusion.

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## Lire l’état des correctifs à chaud

L’analyse de l’hôte lit l’état du noyau dans sysfs. Le script facultatif interroge les clients Canonical Livepatch, Ksplice ou Uptrack installés et filtre leurs sorties. Un rapport importé compte comme actuel s’il correspond au même démarrage et au même noyau et date de 24 heures au plus. L’absence d’entrée ne permet pas de conclure sur la correction d’une CVE.

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## Recréer le graphe opérationnel ou fusionner un jeu de données

L’OBOM relie sockets en écoute, processus et paquets installés. L’adresse d’écoute locale ne suffit pas à établir la joignabilité depuis l’extérieur. Ajoutez des observations exportées avec `--kubernetes-evidence` ou `--network-evidence`. Affectez à `set_dir` le répertoire de découpage contenant `bom-set.json`. Conservez les relations et les sommes de contrôle. Les jeux archivés sous l’ancien nom `mlbom.cdx.json` restent utilisables. Un composant de processus porte le nom de son exécutable et conserve le PID dans `koda:obom:pid`.

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## Fournir des données aux autres nomenclatures

Indiquez le répertoire du modèle installé au collecteur d’IA. Fournissez un manifeste de service ou de processus pour les services SaaS ou la fabrication. `--asset-evidence` importe les données de périphériques Redfish, de micrologiciels ou de cryptographie. Une nomenclature de compilation est associée à l’artefact analysé quand le SHA-256 concorde. Les formats figurent dans les guides en fin de page.

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## Importer des relevés IBM AIX et Oracle

Exécutez le script sur AIX, puis l’importateur sur l’hôte d’analyse Linux. Fournissez la sortie OPatch conservée par le propriétaire de l’Oracle Home et, au besoin, l’historique des correctifs SQL exporté par l’administrateur. Huit Homes distincts sont admis. La version du Listener nécessite des éléments du même Home. Rapprochez les identifiants de correctifs de l’avis du fournisseur.

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## Identifier les dépendances déployées

Pour npm et pnpm, les liens dépendent des emplacements installés, de la résolution des pairs et des versions. La détection du JavaScript statique couvre jQuery, jQuery UI et Fancytree. Go utilise les données de compilation intégrées, Rust ELF les données cargo-auditable. Pour .NET, comparez .deps.json aux DLL managées déployées. Ruby utilise les gemspec installées. Java conserve les chemins des bibliothèques imbriquées dans WAR, EAR et Spring Boot. Les JAR d’un `WEB-INF/lib` décompressé sont reliés par leurs POM intégrés comme dans un WAR. Une déclaration dont les coordonnées et la version correspondent exactement à un JAR déployé est reliée même si ce JAR n’a pas de métadonnées Maven, comme Spring 5. Les coordonnées inconnues restent indéterminées.

## Comparer un déploiement à la nomenclature du fournisseur

Fournissez un WAR ou un EAR et un document CycloneDX 1.4–1.7 ou SPDX 2.3 portant le SHA-256 de cette archive. Examinez `common`, `observedOnly`, `supplierOnly` et `unresolved` dans `reconcile.json`. Transmettez à Tracker la nomenclature observée. La limite est de 512 Mio pour le déploiement et de 32 Mio pour la nomenclature du fournisseur.

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## Vérifier la couverture

Sur une machine de compilation ou de test, comparez la même copie immuable du déploiement avec KODA, Syft et Trivy. Le script nécessite Python 3.11 ou ultérieur. Utilisez `--expected` pour les composants et relations vérifiés ou `--baseline` pour les régressions. Les tests Tracker facultatifs envoient les données au service de test spécifié. Pour examiner le graphe enregistré, fournissez `--normalized-bom-command`.

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## Enregistrer dans Tracker

KODA SBOM Tracker accepte un fichier SBOM par exécution. Les limites ci-dessous sont les valeurs par défaut de Tracker.

- Envoyez **un seul** fichier SBOM. Une archive de tout le répertoire de résultats est refusée ; une archive ne doit contenir que ce fichier (ZIP, TAR, TAR.GZ ou 7Z). Un fichier uniquement compressé avec gzip, comme `sbom.cdx.json.gz`, n’est pas pris en charge.
- **Privilégiez CycloneDX.** Tracker convertit SPDX en CycloneDX ; les entrées de fichiers SPDX, les annotations `koda:host:*`/`koda:container:*` et les relations matérielles `CONTAINS` ne subsistent que dans les propriétés du document stocké.
- Une exécution contient au plus 50 000 composants (`TRACKER_MAX_SBOM_COMPONENTS`). Le JSON CycloneDX 1.6/1.7 de plus de 128 Mio passe par le traitement des documents volumineux.
- SPDX est limité à 128 Mio après suppression des espaces, 4 millions d’éléments JSON (`TRACKER_MAX_SBOM_JSON_ITEMS`) et 50 000 paquets. Le résultat d’un hôte complet comportant de nombreuses entrées de fichiers peut dépasser ces limites même si le fichier est petit. Le SPDX de plus de 128 Mio n’est pas accepté : enregistrez les gros hôtes en CycloneDX.
- Le résultat CycloneDX d’un gros hôte s’enregistre en une seule exécution dès que l’administrateur de Tracker relève les limites de composants, de dépendances et de références dans **설정 > 처리 한도** (Paramètres > Limites de traitement) ou dans le `.env` du serveur (`TRACKER_MAX_SBOM_*`). L’écran indique aussi un maximum recommandé calculé à partir de la mémoire du serveur ; les paramètres et un exemple figurent dans la section sur les SBOM volumineux du guide de dépannage de Tracker. Si les limites ne peuvent pas être relevées, enregistrez séparément les SBOM de chaque conteneur sous `containers/<nom>/` ou collectez les répertoires d’application séparément.
- Conservez `inventory.syft.json`, `assets.json`, `collection.json`, `context.json` et `SHA256SUMS` comme preuves ; le résumé de la collecte accompagne le SBOM sous forme de propriétés.

## Interpréter une collecte

Affectez à `run_dir` le chemin indiqué par le collecteur. Les codes de sortie sont 0 pour une collecte complète, 3 pour des résultats partiels et 2 pour un échec. Consultez `collection.json` pour les limites, omissions et erreurs, `context.json` pour les relations à l’exécution et `assets.json` pour les périphériques ou certificats. Chaque conteneur ou image dispose de ses propres sommes de contrôle. La version et la date seules ne permettent pas d’établir la présence d’une vulnérabilité.

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` enregistre l’organisation qui a exécuté le collecteur comme auteur du SBOM, dans `metadata.authors` et comme créateur `Organization:` SPDX, dans tous les documents de l’exécution. Une analyse, `aix-import`, `asset-import`, `platform-inventory`, `obom`, `domain-bom` et `ai-bom` l’acceptent. Sans cette option, aucun auteur n’est écrit et `metadata.tools` ne nomme que koda-bom. `metadata.lifecycles` vaut `operations` pour un hôte actif, ses conteneurs et les enregistrements d’hôte importés, et `post-build` pour un répertoire, une image ou un `domain-bom` autonome. Les lanceurs `scan-directory.sh` et `collect-livepatch-status.sh` transmettent aussi `--author`. `sbom.cdx.json` et son fichier 1.7 partagent le même `serialNumber`.

Une organisation enregistrée, comme le fournisseur d’un RPM, devient le `supplier` du composant. Chaque composant logiciel indique ce que le collecteur n’a pas pu déterminer dans `koda:component:unknown` et ce qu’il connaît mais omet dans `koda:component:withheld`, sous forme de liste séparée par des virgules de `producer`, `version`, `identifier`, `hash` et `license`. Le mainteneur ou l’auteur enregistré dans un paquet est omis, car il s’agit de coordonnées personnelles. Les bases de paquets ne contiennent aucun hachage du paquet installé lui-même. Chaque exécutable et bibliothèque partagée enregistré par RPM, dpkg ou apk est donc lu, et son SHA-256 ainsi que son chemin sont inscrits sur le paquet dans une propriété `koda:integrity:sha256` (une annotation en SPDX), au format lu par `sha256sum -c` ; `hash` ne reste inconnu que pour un paquet sans fichier de ce type. La cible analysée dépend de chaque composant dont aucun autre composant ne dépend, et `compositions` nomme la cible que couvre sa déclaration `incomplete`.

Le collecteur ne signe pas sa sortie. Pour une signature de l’auteur, signez `SHA256SUMS` avec la clé de votre organisation, par exemple `gpg --detach-sign SHA256SUMS`, et remettez la signature avec la collecte.

## Compiler sur une autre machine

La machine de compilation utilise Go et Python 3. Cette version a été compilée avec Go 1.26.11. Pour un autre exécutable Go, fournissez son chemin et son SHA-256 vérifié. La compilation hors ligne requiert un cache de modules préchargé. L’archive distribuée cible Linux amd64 et le code source se compile également pour Linux ARM64. La provenance est enregistrée dans `release.json`.

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## Documentation

- [Installation hors ligne et contrôle des résultats](air-gapped.fr.md)
- [Données matérielles, cryptographiques et opérationnelles](asset-inventory.fr.md)
- [Manifestes de services, de modèles d’IA et de fabrication](additional-bom.fr.md)
- [Plateformes prises en charge et limites de la collecte](support-matrix.fr.md)
- [Procédures de compilation et de vérification](verification.fr.md)
- [Résultats et périmètre des essais](verification-results.fr.md)
