<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <a href="README.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="README.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="README.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="README.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="README.es.md"><img src="badges/es.svg" alt="Español"></a>
  <strong>Français</strong>
  <a href="README.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="README.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="README.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="README.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.fr.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## Qualité et périmètre de collecte · 0.2.6

Les analyses par défaut avec BOM séparés et `ai-bom` / `domain-bom` génèrent `collection-quality.json` et `collection-quality.html`. La fusion seule et la sortie SPDX seule ne les génèrent pas. Ouvrez le HTML localement. Les nombres décrivent les candidats observés et les échecs consignés. La couverture globale reste inconnue sans inventaire indépendant.

Linux identifie les métadonnées wheel et les modules Python copiés déclarant une version. Cela ne prouve pas leur installation. SaaSBOM lit les includes nginx/Apache autorisés, OpenAPI JSON et les URL déclarées dans les applications, sans prouver leur usage. MBOM découvre les JSON de fabrication pris en charge et les preuves in-toto dans le périmètre. Une preuve de compilation exige un produit local correspondant et les signatures restent non vérifiées.

AI accepte `settings.json` avec des preuves de modèle suffisantes. Le budget est de 32 768 lectures par défaut, jusqu’à 262 144 avec `--model-metadata-read-limit`. Pour poursuivre les fichiers de modèles autonomes dans un seul `--model-dir` local, transmettez le `nextCursor` relatif à `ai-bom --model-start-after`. Conservez les deux résultats et vérifiez les diagnostics. Les partages gardent leurs limites de durée et de nombre d’entrées.

HBOM relève les nombres de cœurs physiques et logiques macOS et Windows disponibles. CBOM Linux lit les lots de plus de 20 certificats et les magasins de confiance autorisés, avec diagnostics de lecture, droits et taille. Windows lit aussi les certificats publics My. Les clés privées ne sont jamais exportées et PFX/P12 exige un export public. OBOM Linux observe processus et sockets sous `/run` en conservant les exclusions de fichiers et signale les propriétaires inconnus.


<p align="center"><strong>Linux · macOS · Windows — Les trois systèmes produisent sept BOM et une version fusionnée.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>Télécharger la v0.2.6</b></a> ·
  Auteur d’origine <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Dépôt officiel</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.fr.md)** — Comparez les collectes, relevez les données NVIDIA, signez les résultats hors ligne et reprenez le hachage des poids du modèle.

## Installation depuis GitHub

Le programme ajoute la commande au `PATH` de votre compte. Utilisez Bash, Zsh ou Windows PowerShell et conservez le script pour les mises à jour et la désinstallation.

Le script vérifie le SHA-256 avant l’installation. Si le logiciel est déjà installé, téléchargez le dernier script et utilisez la commande de mise à jour.

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

Mettre à jour — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · Désinstaller — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

Mettre à jour — `.\install.ps1 -Replace` · Désinstaller — `.\install.ps1 -Uninstall`

La désinstallation supprime uniquement l’entrée de `PATH` ajoutée par le script. Les autres chemins et les rapports sont conservés. Rouvrez les autres terminaux.

### Première exécution

Lancez `koda-bom` dans un dossier accessible en écriture. Les trois systèmes produisent sept BOM et une version fusionnée. La dernière ligne indique le nouveau dossier de résultats dans `./bom-output/`. [Couverture par système](support-matrix.fr.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Analyse de l’hôte Linux | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

Consultez l’état et les anomalies dans `collection.json` (`status`, `issues`). **0** — terminé · **3** — partiel · **2** — échec.

Sous macOS et Windows, le code 3 avec `platform_scope` indique une couverture limitée. Vérifiez aussi les autres anomalies.

Sur macOS et Windows, `koda-bom` recherche automatiquement les modèles de LM Studio, Ollama et Hugging Face. Utilisez `--model-dir` pour choisir un autre dossier ou `--skip-model-discovery` pour désactiver la recherche. Les fichiers seuls ne confirment pas une inférence en cours.

Sous Linux, `koda-bom` et `koda-bom ai-bom` détectent automatiquement les métadonnées des modèles sur les partages compatibles, visibles et déjà montés, dont NFS, CIFS/SMB et CephFS. macOS et Windows continuent à examiner les dépôts locaux connus. Utilisez `--skip-shared-model-discovery` pour désactiver cette détection ou `--shared-model-dir /mnt/models` pour choisir un répertoire partagé.

Les analyses automatiques des partages utilisent des processus isolés avec des limites de durée et de nombre d’entrées. Elles lisent les métadonnées avec les permissions du compte courant, sans hacher les fichiers de poids entiers. Les montages équivalents sont dédupliqués. Le collecteur ne monte pas de stockage et ne demande pas d’identifiants. Consultez les erreurs de permissions, délais dépassés et limites dans `modelDiscovery` de `collection.json` ou dans `model-discovery.json` pour AI-BOM seul. Les arguments de démarrage ne prouvent pas une inférence.

La détection automatique des partages accompagne la collecte Linux par défaut et AI-BOM sans chemin. Les cibles locales explicites, exclusions, analyses d’images et exécutions basées uniquement sur des fichiers d’entrée gardent leur périmètre. Les volumes Docker et PVC Kubernetes sont inclus uniquement si leur système de fichiers compatible est visible dans l’espace de noms de montage du collecteur. Le stockage non monté ou inaccessible reste hors couverture.

## Installation hors ligne · Linux amd64

Téléchargez l’archive Linux amd64 et son fichier SHA-256. Transférez les deux fichiers dans un répertoire vide du serveur cible, puis exécutez les commandes ci-dessous. Le serveur n’a besoin ni de Go, ni de télécharger des paquets, ni d’une base de vulnérabilités.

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

## Fichiers produits · Linux / macOS / Windows

La dernière ligne indique le répertoire créé dans `bom-output/`. Ouvrez `bom.cdx.json` pour consulter l’inventaire fusionné. Les sept nomenclatures individuelles se trouvent dans `boms/`.

| Fichier | Contenu |
|---|---|
| `boms/sbom.cdx.json` | Paquets, bibliothèques et applications installés |
| `boms/hbom.cdx.json` | Périphériques, micrologiciels et pilotes |
| `boms/cbom.cdx.json` | Actifs cryptographiques tels que certificats et algorithmes |
| `boms/obom.cdx.json` | Relations observées entre services, processus, sockets et paquets |
| `boms/aibom.cdx.json` | Fichiers de modèles locaux, poids et métadonnées fournis |
| `boms/saasbom.cdx.json` | Services décrits par un document OpenAPI ou un manifeste de service, et backends déclarés dans la configuration des proxys |
| `boms/mbom.cdx.json` | découvre les JSON de fabrication pris en charge et les preuves in-toto dans le périmètre. Une preuve de compilation exige un produit local correspondant et les signatures restent non vérifiées. |

Une nomenclature peut rester vide en l’absence d’éléments observables. Consultez son état et `collection.json` pour en connaître la raison. Envoyez à Tracker un seul `sbom.cdx.json` (recommandé) ou `sbom.spdx.json` à la racine du résultat ; voir les [limites d’enregistrement dans Tracker](collector-guide.fr.md#enregistrer-dans-tracker). Les formats par défaut sont CycloneDX 1.6 et SPDX 2.3. Ajoutez `--cyclonedx-17` pour produire également CycloneDX 1.7.

Pour relancer la fusion, copiez le répertoire `boms/` entier avec son manifeste, ses relations et ses sommes de contrôle. Affectez à `run_dir` le chemin affiché par le collecteur.

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## Documentation

- [Installation hors ligne et contrôle des résultats](air-gapped.fr.md)
- [Commandes du collecteur et fichiers produits](collector-guide.fr.md)
- [Données matérielles, cryptographiques et opérationnelles](asset-inventory.fr.md)
- [Manifestes de services, de modèles d’IA et de fabrication](additional-bom.fr.md)
- [Plateformes prises en charge et limites de la collecte](support-matrix.fr.md)
- [Procédures de compilation et de vérification](verification.fr.md)
- [Résultats et périmètre des essais](verification-results.fr.md)

### Code source et environnements de test

- [Import de données externes](internal/assetimport/README.fr.md)
- [Inventaire des plateformes](internal/platforminventory/README.fr.md)
- [Identification des produits](internal/products/README.fr.md)
- [Oracle Linux VM](tests/oracle-vm/README.fr.md)
- [Ubuntu VM](tests/ubuntu-vm/README.fr.md)

## Licence et attribution

KODA BOM Kit est distribué sous licence Apache-2.0. Les mentions ci-dessous identifient l’auteur d’origine et les licences des dépendances fournies. [Apache-2.0](../LICENSE) · [Mention de l’auteur](../NOTICE) · [Mentions relatives aux tiers](THIRD_PARTY_NOTICES.fr.md)
