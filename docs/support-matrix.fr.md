# Périmètre de collecte et limites

<!-- koda-doc-nav -->
<p align="center">
  <a href="support-matrix.md"><img src="badges/en.svg" alt="English"></a>
  <a href="support-matrix.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="support-matrix.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="support-matrix.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="support-matrix.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <a href="support-matrix.es.md"><img src="badges/es.svg" alt="Español"></a>
  <strong>Français</strong>
  <a href="support-matrix.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="support-matrix.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="support-matrix.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="support-matrix.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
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


[Installation et première exécution](README.fr.md)

Lancez `koda-bom` dans un dossier accessible en écriture. Les trois systèmes produisent sept BOM et une version fusionnée. La dernière ligne indique le nouveau dossier de résultats dans `./bom-output/`.

| OS | `bom-output/<run>/` |
|---|---|
| Analyse de l’hôte Linux | `bom.cdx.json` · `boms/` · `collection.json` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` |

Consultez l’état et les anomalies dans `collection.json` (`status`, `issues`). **0** — terminé · **3** — partiel · **2** — échec.

Sous macOS et Windows, le code 3 avec `platform_scope` indique une couverture limitée. Vérifiez aussi les autres anomalies.

Sur macOS et Windows, `koda-bom` recherche automatiquement les modèles de LM Studio, Ollama et Hugging Face. Utilisez `--model-dir` pour choisir un autre dossier ou `--skip-model-discovery` pour désactiver la recherche. Les fichiers seuls ne confirment pas une inférence en cours.

Sous Linux, `koda-bom` et `koda-bom ai-bom` détectent automatiquement les métadonnées des modèles sur les partages compatibles, visibles et déjà montés, dont NFS, CIFS/SMB et CephFS. macOS et Windows continuent à examiner les dépôts locaux connus. Utilisez `--skip-shared-model-discovery` pour désactiver cette détection ou `--shared-model-dir /mnt/models` pour choisir un répertoire partagé.

Les analyses automatiques des partages utilisent des processus isolés avec des limites de durée et de nombre d’entrées. Elles lisent les métadonnées avec les permissions du compte courant, sans hacher les fichiers de poids entiers. Les montages équivalents sont dédupliqués. Le collecteur ne monte pas de stockage et ne demande pas d’identifiants. Consultez les erreurs de permissions, délais dépassés et limites dans `modelDiscovery` de `collection.json` ou dans `model-discovery.json` pour AI-BOM seul. Les arguments de démarrage ne prouvent pas une inférence.

La détection automatique des partages accompagne la collecte Linux par défaut et AI-BOM sans chemin. Les cibles locales explicites, exclusions, analyses d’images et exécutions basées uniquement sur des fichiers d’entrée gardent leur périmètre. Les volumes Docker et PVC Kubernetes sont inclus uniquement si leur système de fichiers compatible est visible dans l’espace de noms de montage du collecteur. Le stockage non monté ou inaccessible reste hors couverture.

Cette matrice décrit les preuves identifiables. Consultez l'état et les motifs dans `collection.json`. L'exhaustivité dépend des métadonnées, formats et permissions. L'évaluation des vulnérabilités exige des avis concordants.

## Couverture par système

Une BOM vide indique un manque de preuves. L’actif peut exister. Sous macOS et Windows, les bibliothèques intégrées, les micrologiciels des périphériques et les propriétaires des sockets peuvent manquer. Les droits limitent la collecte.

| BOM | Linux | macOS | Windows |
|---|---|---|---|
| SBOM | Paquets et bibliothèques | Applications · system_profiler · Homebrew · pkg · package.json | Applications du registre et correctifs · Appx · EXE · package.json |
| HBOM | DMI · PCI · USB · NVMe | Système et micrologiciel · Apple / Boot ROM / OS Loader · GPU · RAM · NVMe · USB · PCI | Système et micrologiciel · CIM/BIOS · CPU · GPU · RAM · PnP · Win32_PnPSignedDriver |
| CBOM | X.509 · SSH · TLS · JKS | Certificats · System / System Roots | Certificats · LocalMachine (Root, CA, My) · CurrentUser (Root, CA, My) |
| OBOM | /proc · systemd · TCP/UDP | Processus et services · launchctl · PID · TCP/UDP | Processus et services · Windows Services · PID · TCP/UDP |
| AI-BOM | GGUF · safetensors · ONNX | LM Studio · Ollama · Hugging Face | LM Studio · Ollama · Hugging Face |
| SaaSBOM | nginx · Apache · HAProxy · OpenAPI | nginx · Apache · HAProxy | IIS Rewrite · nginx · Apache |
| MBOM | Linux · JSON / in-toto | Fichiers requis | Fichiers requis |

**macOS · Windows**

```sh
koda-bom
koda-bom --skip-model-discovery --skip-service-discovery
koda-bom --model-dir ./models
koda-bom --saas-evidence openapi.json
koda-bom --provenance provenance.json --provenance-artifact app.zip

koda-bom platform-inventory --output-dir ./bom-output --model-evidence model.json --model-artifact model.safetensors --saas-evidence openapi.json --provenance provenance.json --provenance-artifact app.zip
```

## Sept BOM CycloneDX

L'hôte `/` produit des documents dans `boms/` et la fusion `bom.cdx.json`. `--cyclonedx-17` ajoute 1.7. Les domaines sans preuve sont indiqués par `no-evidence` et couverture inconnue. [Catégories CycloneDX](https://github.com/CycloneDX/specification#readme)

| BOM | Preuves disponibles | Compléments |
|---|---|---|
| SBOM | Paquets système/langage, versions/PURL, licences/dépendances, JAR, modules et conteneurs | CycloneDX/SPDX fournisseur/CI lié au SHA-256 pour dépendances statiques/de compilation, dans `build-sbom.cdx.json` |
| HBOM | CPU/carte/périphériques/pilotes/firmware, DIMM EDAC, alimentation/ventilateurs, modules mémoire SMBIOS (fabricant, référence, vitesse), alimentations et emplacements | Redfish/registres pour pièces invisibles, références, fournisseurs et cycle de vie |
| CBOM | Certificats/clés/algorithmes publics, émetteurs vérifiés, TLS/SSH, JKS, clés publiques d'hôte SSH, politique cryptographique du système et déclarations OpenSSL de protocole/chiffrement/groupe | TLS mesuré, export public HSM/KMS/magasins protégés |
| OBOM | Hôte/conteneur/processus/fichier/paquet/socket et systemd, destinations TCP sortantes par processus, minuteurs systemd, tâches cron et règles de pare-feu déclarées | Kubernetes du même cluster, Pod/workload/Service/Ingress, labels et `--network-evidence` du même hôte |
| SaaSBOM | Spécifications/OpenAPI dans `saasbom.cdx.json`. Également OpenAPI YAML et backends déclarés dans la configuration nginx, Apache et HAProxy | Fournisseur/catalogue/API, dépendances externes, authentification, confiance, flux classifiés |
| AI-BOM | Configuration, quantification/contexte, index, en-têtes/tailles GGUF/safetensors, Ollama. SHA-256 complet des artefacts explicites. `aibom.cdx.json`. Également en-têtes ONNX, sûreté des imports pickle PyTorch, fiches de modèle et refs de cache Hugging Face, et modèle indiqué au démarrage d'un serveur de modèles | Identité/révision/poids, filiation, fiches/licences, sources entraînement/évaluation |
| MBOM | Linux · JSON / in-toto | Étapes/outils/entrées/sorties/exécutions CI ou historique de fabrication/inspection |

## Couches

| Couche | Preuves et limites |
|---|---|
| OS | os-release/vendor release et DB RPM/DEB/APK. Permissions, corruption, source package/module stream manquants peuvent limiter |
| Matériel/firmware | CPU/microcode/CPUID/topologie/ARM, DMI, BIOS/UEFI/ESRT, PCI, NVMe/SCSI, USB, TPM. RAID/HBA, RDMA, GPU VBIOS et NIC dépendent du pilote. megaraid_sas nécessite export, BMC root/IPMI et rapprochement des révisions. VM/conteneur peut refléter l'hôte physique |
| Externes | Redfish développé, fwupd/devlink/JSON commun. Versions/états rapportés préservés, actifs sans correspondance à revoir |
| Exécution | Exécutables/bibliothèques et paquet propriétaire dans le même périmètre. Remplacement justifie une revue de redémarrage |
| Identité | SHA-256 machine-id/UUID/séries et tag explicite sur hôte `/`. Permissions et valeurs génériques limitent. Pseudonymisation |
| Sockets | TCP LISTEN/UDP dans le même espace et FD. Bind seul ne détermine pas le pare-feu. Sans propriétaire `unattributedSockets` |
| Connexions sortantes | TCP établi dont le port local n'écoute pas, par processus et destination distante, jusqu'à 16 384 sockets. Un port local fixe vers un port éphémère du pair compte comme connexion acceptée. Seules les connexions ouvertes lors de la collecte sont vues. Processus de l'hôte uniquement. Une connexion vers un port sur lequel cet hôte écoute relie le processus client à ce socket et à son processus propriétaire |
| Tâches planifiées | `/etc/crontab`, `/etc/cron.d`, crontabs utilisateur et scripts `cron.{hourly,daily,weekly,monthly}`, ainsi que les minuteurs systemd activés avec leur calendrier `On*`. Seul le chemin absolu du programme est conservé ; les arguments sont supprimés |
| Pare-feu | Fichiers iptables-save (RHEL/Debian/ufw), zone par défaut de firewalld avec ses services et chaînes nftables à hook input avec includes littéraux. Ce sont des déclarations de fichiers ; le jeu de règles chargé dans le noyau n'est pas lu. Une chaîne de base sans politique accepte ; ufw avec `ENABLED=no` est enregistré comme `disabled`, et un framework dont l'unité systemd est installée mais ni activée ni en cours d'exécution, ou masquée, comme `not-enabled` ; aucun des deux n'est considéré comme actif. Les règles limitées au loopback, à l'état établi ou négatives ne comptent pas comme ports ouverts ; une acceptation TCP/UDP de tout le protocole ouvre tous ses ports. Les sockets en écoute hors loopback de l'espace de noms réseau de l'hôte reçoivent `firewall-declared` : `accept-declared`, `accept-declared-restricted`, `policy-accept-declared`, `no-accept-declared`, `undetermined` ou `none-observed` si aucune déclaration active n'a été lue. Les sockets des conteneurs ont leur propre espace de noms réseau et n'en reçoivent pas. Les ports que les conteneurs publient par NAT passent par les règles FORWARD, qui ne sont pas évaluées |
| Réglages/redémarrage | SELinux, AppArmor, lockdown, FIPS, démarrage autorisé, noyau `y`/`m`, reboot-required, modules/noyau plus récent de même famille. Absence de signal ne prouve pas l'inutilité d'un redémarrage |
| SSH | Déclarations globales, `Match` exclu, priorité effective d'`Include` non calculée |
| Taint/modules | `kernel.tainted`, `/proc/modules`, version/srcversion sysfs disponibles |
| Exécutables inconnus | Même root sans paquet/composant/produit. Autres espaces de montage exclus. Enquête complémentaire nécessaire |
| Origine | apt texte/gz/lz4 par nom, dnf/yumdb. Listes supprimées, dnf5/apk non pris en charge. URL/chemins omis |
| Services | systemd wants/requires, unités/drop-ins, cgroup v1/v2. Premier ExecStart, exécutable relatif sans paquet. Slice spécifique peut sembler arrêté. Pas de SysV. Les minuteurs activés enregistrent leur calendrier `On*` et le service qu'ils démarrent |
| CPE | Intel Xeon/Core, AMD EPYC/Ryzen, Dell PowerEdge matériel/BIOS, Lenovo ThinkSystem. Lacunes modèle/dictionnaire peuvent empêcher la concordance. Pas de HPE/BMC |
| Intégrité | Hashes exécutables/bibliothèques RPM/dpkg/apk. Config/ghost exclus. 8 GiB hôte, 1 GiB conteneur. prelink peut créer de faux écarts |
| CBOM | Certificats X.509 publics, lots de plus de 20 et magasins autorisés, entrées publiques JKS, clés publiques SSH et paramètres cryptographiques déclarés. Les limites de lecture, accès et taille sont signalées. Windows inclut Root, CA et My. Aucune clé privée exportée. PFX/P12 exige un export public. |
| Noyau | uname, images/modules installés, vermagic, RPM. Actif et installé distingués. Module absent peut correspondre à une fonction intégrée |
| Livepatch | sysfs, Oracle raw Ksplice et helper Ksplice/Uptrack/Canonical facultatif. Divergences boot/noyau/heure invalident la preuve d'application. CVE à analyser séparément |
| Java | JDK/JRE release, manifestes JAR/WAR/EAR, Maven. Métadonnées shaded modifiées/supprimées limitent |
| PHP | Paquet/interpréteur, Composer installé, PEAR. Exclut lock seul. Exploitabilité selon configuration |
| snap/flatpak/conda | snap current/DEB, flatpak active/AppStream, conda-meta. PURL generic snap/flatpak, version absente sans AppStream, nom de canal conda seul |
| Python | dist-info/egg-info, venv, métadonnées réelles `.pyz`/`.pex`. Absence/permissions limitent |
| Node/JS | node_modules/runtime, jQuery/jQuery UI/Fancytree dans fichiers et EAR/WAR/ZIP/JAR. Nom seul insuffisant. Structures prises en charge et limites d'inspection |
| Go/Rust | Build info Go, cargo-auditable ELF. Absence laisse dépendances inconnues, corruption/excès produit un résultat partiel |
| .NET | `.deps.json`, DLL gérées et ressources de version. DLL isolée sans NuGet PURL, single-file à vérifier |
| Ruby | specifications/gems installés et default. Gemfile.lock seul ou métadonnées supprimées insuffisants |
| Serveurs natifs | httpd/nginx/OpenSSL/OpenSSH/Redis/PostgreSQL/MySQL/MariaDB. Binaires personnalisés/strip/copies statiques peuvent rester inconnus |
| Serveurs Java | Tomcat ServerInfo/manifest/catalina.jar, WebLogic/JBoss/WildFly installation/correctifs. `.patch_storage` seul ne prouve pas l'activation. JEUS sans fixtures réelles non vérifié |
| Arrêtés/images | Docker overlay2, containerd overlayfs/k3s/RKE2, Podman/CRI-O rootful. Reconstruction temporaire limitée à 16 GiB/root et espace vérifié. Autres pilotes/rootless non pris en charge, pas de sockets |
| Conteneurs actifs | Roots procfs, métadonnées disque, `containers/<name>/`. Volumes/bind mounts et sandbox Kubernetes exclus. Root invisible expliqué. Sans API, sockets appartenant au conteneur seulement |
| Archives image | Docker/OCI tar Linux amd64 explicite, hash/digest vérifié. Contenu de l'image, noyau/exécution hôte observés séparément |
| AIX/Oracle | `aix-import` filesets, correctifs temporaires, OPatch par Home, SQL facultatif. Huit Homes maximum d'un serveur. Exécution nécessite une preuve |

Les installations manuelles conservent leur emplacement/instance. Un nom et une version identiques peuvent avoir des correctifs différents. CPE inconnu laissé vide. Utilisez les identifiants confirmés et leurs preuves pour la revue.

Formats par défaut CycloneDX 1.6/SPDX 2.3, avec 1.7 facultatif. [Inventaire et évaluation](asset-inventory.fr.md) détaille `assess`, OSV/CSAF exacts et schémas. [Preuves complémentaires](additional-bom.fr.md) couvre services, modèles et fabrication.

## Scénarios de régression

Les cas couvrent PHP/Composer, Node runtime/node_modules, builds JDK complets, installation/correctifs WebLogic, Tomcat manuel/AJP/HTTP2, versions httpd/mod_http2, origine/alias/rewrite nginx, copies OpenSSL CLI/libssl/libcrypto et noyaux UEK/RHCK actifs/installés. Ils vérifient les preuves d'identification. Une conclusion de vulnérabilité exige un rapprochement avec un avis.
