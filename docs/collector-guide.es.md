# KODA BOM Kit — Comandos de recopilación y archivos de salida

<!-- koda-doc-nav -->
<p align="center">
  <a href="collector-guide.md"><img src="badges/en.svg" alt="English"></a>
  <a href="collector-guide.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="collector-guide.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="collector-guide.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="collector-guide.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <strong>Español</strong>
  <a href="collector-guide.fr.md"><img src="badges/fr.svg" alt="Français"></a>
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

## Calidad y alcance de la recopilación · 0.2.6

Los escaneos predeterminados con BOM separados y `ai-bom` / `domain-bom` generan `collection-quality.json` y `collection-quality.html`. La fusión independiente y la salida solo SPDX no los generan. Abra el HTML localmente. Los recuentos describen candidatos observados y fallos registrados. La cobertura total sigue siendo desconocida sin un inventario independiente.

Linux identifica metadatos wheel y módulos Python copiados con una versión declarada. Esto no demuestra instalación. SaaSBOM lee includes nginx/Apache admitidos, OpenAPI JSON y declaraciones URL de aplicaciones, sin demostrar uso. MBOM descubre JSON de fabricación compatible y evidencia in-toto dentro del alcance. La evidencia de compilación requiere un producto local coincidente y las firmas siguen sin verificar.

AI admite `settings.json` con evidencia suficiente del modelo. El límite predeterminado es de 32.768 lecturas de metadatos, hasta 262.144 con `--model-metadata-read-limit`. Para continuar archivos de modelo independientes en un único `--model-dir` local, pase el `nextCursor` relativo a `ai-bom --model-start-after`. Conserve ambos resultados y revise los diagnósticos. Los recursos compartidos mantienen límites propios de tiempo y entradas.

HBOM registra núcleos físicos y lógicos de macOS y Windows cuando están disponibles. CBOM Linux lee paquetes de más de 20 certificados y almacenes de confianza admitidos, e informa errores de análisis, permisos y tamaño. Windows también lee certificados públicos de My. Nunca exporta claves privadas y PFX/P12 requiere una exportación pública. OBOM Linux observa procesos y sockets de `/run` conservando las exclusiones de archivos e informa propietarios desconocidos.


## Primera ejecución

[Instalación y primera ejecución](README.es.md)

El instalador añade el comando al `PATH` del usuario. Usa Bash, Zsh o Windows PowerShell y conserva el script para actualizar o desinstalar.

Ejecuta `koda-bom` en un directorio con permiso de escritura. Los tres sistemas generan siete BOM y una versión consolidada. La última línea indica la nueva carpeta de resultados en `./bom-output/`.

```sh
koda-bom
```

La desinstalación quita solo la entrada de `PATH` añadida por el instalador. Conserva las rutas anteriores y los informes. Vuelve a abrir las demás terminales.

Tras instalar, usa `koda-bom` en lugar de `./koda-bom` en los ejemplos. El paquete sin conexión incluye los scripts auxiliares.

Consulta el estado y las incidencias en `collection.json` (`status`, `issues`). **0** — completo · **3** — parcial · **2** — fallo.

En macOS y Windows, el código 3 con `platform_scope` indica una cobertura limitada. Revisa también las demás incidencias.

En macOS y Windows, `koda-bom` busca modelos de LM Studio, Ollama y Hugging Face automáticamente. Usa `--model-dir` para elegir otra carpeta o `--skip-model-discovery` para desactivar la búsqueda. Los archivos no confirman que el modelo esté en uso.

En Linux, `koda-bom` y `koda-bom ai-bom` detectan automáticamente metadatos de modelos en recursos compartidos compatibles, visibles y ya montados, como NFS, CIFS/SMB y CephFS. macOS y Windows siguen revisando los almacenes locales conocidos. Usa `--skip-shared-model-discovery` para desactivar la detección compartida automática o `--shared-model-dir /mnt/models` para elegir un directorio compartido.

Los escaneos automáticos de recursos compartidos se ejecutan en procesos aislados con límites de tiempo y entradas. Leen metadatos con los permisos de la cuenta actual, sin calcular el hash de archivos de pesos completos. Se eliminan montajes equivalentes duplicados. El recolector no monta almacenamiento ni solicita credenciales. Consulta errores de permisos, tiempos de espera y límites en `modelDiscovery` de `collection.json` o en `model-discovery.json` al ejecutar solo AI-BOM. Los argumentos de inicio no confirman inferencia.

La detección compartida automática acompaña al escaneo predeterminado del host Linux y a AI-BOM sin ruta. Los destinos locales explícitos, las exclusiones, los escaneos de imágenes y las ejecuciones basadas solo en archivos de entrada conservan su alcance. Los volúmenes Docker y PVC de Kubernetes se incluyen únicamente si el sistema de archivos compatible es visible en el espacio de nombres de montaje del recolector. El almacenamiento sin montar o inaccesible queda fuera de cobertura.

## 0.1.17 · Hashes de pesos

Añada estas opciones en Linux. Solo se reutilizan registros firmados de archivos completos sin cambios desde el mismo arranque. Los archivos interrumpidos se releen desde el inicio. Guarde las claves fuera del destino analizado. `--hash-model-weights --hash-cache DIR --hash-cache-private-key KEY --hash-cache-public-key PUB`

En ext4, XFS, Btrfs y tmpfs la caché dura 24 horas por defecto. Estos límites solo afectan al cálculo del hash y fijan el tiempo activo (%), el búfer (MiB) y la lectura (MiB/s).

`--hash-cpu-percent 50 --hash-buffer-mib 4 --hash-read-mib-per-sec 64`

## 0.1.16 · Firmas sin conexión

Guarde la clave privada Ed25519 (PKCS#8 PEM) fuera de los resultados. Verifique con una clave pública (SPKI PEM) de confianza independiente. `koda-bom sign --input DIR --private-key /keys/sign.pem && koda-bom verify --input DIR --public-key /trust/sign.pub`

## 0.1.15 · Evidencia de procesos y certificados

Revise la identidad del proceso y las bibliotecas cargadas. La ruta declarada en la configuración no confirma qué certificado recibió el cliente.

## 0.1.14 · Observaciones de NVIDIA

Ejecute el análisis en el mismo host Linux justo después de usar nvidia-smi. Las opciones de inicio no confirman la longitud de contexto efectiva. `./collect-nvidia-observation.sh --output gpu.json && ./koda-bom scan --nvidia-observation gpu.json`

## 0.1.13 · Comparar análisis

Indique dos directorios de resultados y una ruta de salida nueva. Si el alcance es incierto, `not_observed` no confirma una eliminación. `koda-bom diff --before DIR1 --after DIR2 --output-dir OUT`

## 0.1.12 · Cobertura de la recopilación

En `collection.json`, `completeness` cuenta licencias, paquetes propietarios de ejecutables, firmware y modelos observados. En `integrity.packages`, divide `checkedFiles` por `targetFiles`. Se incluyen las discrepancias. Revisa `modifiedFiles`, `missingFiles` y `skipReasons`. Cada archivo compartido cuenta una vez en total y una por propietario. Para varios destinos, consulta `targets[].integrity`.

## Elegir el alcance

En un equipo en ejecución, el recopilador registra el sistema operativo, los paquetes, los contenedores y el hardware accesible. El análisis de un directorio se limita a su árbol. El de una imagen lee un archivo Docker u OCI exportado. Elige un tipo de entrada por ejecución. Los límites iniciales son un millón de archivos regulares y 30 minutos. Con `--max-files 0 --timeout 0` se eliminan esos dos límites. Siguen vigentes los permisos y los límites del sistema de archivos y del análisis de archivos comprimidos.

```sh
sudo ./koda-bom --output-dir ./reports --cyclonedx-17
./koda-bom scan --image-archive ./application-image.tar --output-dir ./images
```

## Analizar uno o varios directorios

El script recibe el directorio de destino y, opcionalmente, el directorio padre de los resultados. Ejecuta `--no-context` y rechaza `/`. Pon entre comillas las rutas con espacios. Usa `--exclude-dir` para excluir un directorio y `--exclude` para un patrón. Con varios destinos, elige árboles disjuntos y usa rutas absolutas para los directorios excluidos. Las ubicaciones conservan `target-1`, `target-2` tras la fusión.

```sh
./scan-directory.sh "/opt/application" ./results --exclude-dir logs --exclude '**/*.bak'
./koda-bom scan --target /opt/application --target /opt/runtime \
  --exclude-dir /opt/application/cache --exclude-dir /opt/runtime/logs --output-dir ./results
```

## Leer el estado de los parches en caliente

El análisis del equipo lee el estado del núcleo desde sysfs. El script opcional consulta los clientes instalados de Canonical Livepatch, Ksplice o Uptrack y depura su salida. Para considerarse actual, un informe importado debe corresponder al mismo arranque y núcleo y tener como máximo 24 horas. La ausencia de una entrada no demuestra que se haya corregido un CVE.

```sh
sudo ./collect-livepatch-status.sh /var/tmp/koda-results --max-files 0 --timeout 0
sudo ./koda-bom scan --livepatch-evidence /path/to/canonical-livepatch.json --output-dir ./host
```

## Reconstruir el grafo operativo o fusionar un conjunto

El OBOM relaciona sockets en escucha, procesos y paquetes instalados. La dirección local de escucha por sí sola no demuestra que el puerto sea accesible desde el exterior. Añade observaciones exportadas con `--kubernetes-evidence` o `--network-evidence`. Asigna a `set_dir` el directorio con `bom-set.json` generado al separar el conjunto. Conserva los archivos de relaciones y las sumas de verificación. Los conjuntos anteriores con `mlbom.cdx.json` también se pueden fusionar. Un componente de proceso lleva el nombre de su ejecutable y conserva el PID en `koda:obom:pid`.

```sh
./koda-bom obom --collection ./previous-host-scan --output-dir ./replayed --cyclonedx-17
./koda-bom bom-split --collection ./previous-host-scan --output-dir ./separated
./koda-bom bom-merge --set "$set_dir" --output-dir ./merged
```

## Aportar evidencias para otras listas

Indica al recopilador de IA el directorio del modelo instalado. Para SaaS o fabricación, facilita un manifiesto de servicios o procesos. Usa `--asset-evidence` para importar dispositivos Redfish, firmware u observaciones criptográficas. La lista de compilación se vincula al artefacto analizado si coincide su SHA-256. Las guías al final del documento detallan los formatos.

```sh
./koda-bom ai-bom
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./models
./koda-bom scan --build-sbom ./supplier.json --build-artifact /opt/app/product.bin --output-dir ./reports
```

## Importar registros de IBM AIX y Oracle

Ejecuta el script en AIX y después el importador en el equipo Linux de análisis. Facilita la salida de OPatch guardada por el propietario del Oracle Home y, si procede, el historial SQL exportado por el DBA. Se admiten hasta ocho Homes distintos. La versión de Listener requiere evidencias del mismo Home. Contrasta los identificadores de parches con el boletín del proveedor.

```sh
./collect-aix-evidence.sh ./aix-evidence \
  --oracle-home /actual/db/home ./db-opatch.txt --sqlpatch ./db-sqlpatch.csv \
  --oracle-home /actual/grid/home ./grid-opatch.txt
./koda-bom aix-import --evidence ./aix-evidence --output-dir ./results
```

## Identificar dependencias desplegadas

Para npm y pnpm se comprueban las ubicaciones instaladas, la resolución de dependencias pares y las versiones. La identificación de JavaScript estático cubre jQuery, jQuery UI y Fancytree. Go necesita información de compilación integrada y Rust ELF necesita datos cargo-auditable. Para .NET se contrasta .deps.json con DLL administradas desplegadas y para Ruby se leen gemspecs instalados. Java conserva las rutas dentro de WAR, EAR y Spring Boot. Los JAR de un `WEB-INF/lib` desempaquetado se relacionan por sus POM integrados igual que dentro de un WAR. Una declaración cuyas coordenadas y versión coinciden exactamente con un JAR desplegado se relaciona aunque ese JAR no tenga metadatos Maven, como Spring 5. Las coordenadas desconocidas quedan sin resolver.

## Comparar un despliegue con la lista del proveedor

Proporciona un WAR o EAR y un documento CycloneDX 1.4–1.7 o SPDX 2.3 con el SHA-256 de ese mismo archivo. Consulta `common`, `observedOnly`, `supplierOnly` y `unresolved` en `reconcile.json`. Envía a Tracker la lista observada. El límite es de 512 MiB para el despliegue y de 32 MiB para el documento del proveedor.

```sh
./koda-bom reconcile --artifact /opt/app/app.war \
  --supplier-sbom /path/to/supplier.cdx.json --output-dir ./comparison
```

## Comprobar la cobertura

En un equipo de compilación o pruebas, compara la misma copia inmutable del despliegue con KODA, Syft y Trivy. El script requiere Python 3.11 o posterior. Usa `--expected` para componentes y relaciones confirmados o `--baseline` para detectar regresiones. Las pruebas opcionales con Tracker cargan los datos en el servicio de pruebas indicado. Para comprobar el grafo almacenado, proporciona `--normalized-bom-command`.

```sh
python3 scripts/compare-sbom-inventory.py \
  --deployment /data/deployment --output-dir /data/qa/inventory-01 \
  --koda /opt/qa/koda-bom --syft /opt/qa/syft --trivy /opt/qa/trivy \
  --expected /data/qa/expected.json --require-complete
```

## Registrar en Tracker

KODA SBOM Tracker acepta un archivo SBOM por ejecución. Los límites siguientes son los valores predeterminados de Tracker.

- Sube **un solo** archivo SBOM. Se rechaza un archivo comprimido con todo el directorio de resultados; el archivo comprimido debe contener solo ese archivo (ZIP, TAR, TAR.GZ o 7Z). No se admite un archivo comprimido solo con gzip, como `sbom.cdx.json.gz`.
- **Prefiere CycloneDX.** Tracker convierte SPDX a CycloneDX; las entradas de archivo de SPDX, las anotaciones `koda:host:*`/`koda:container:*` y las relaciones de hardware `CONTAINS` solo se conservan en las propiedades del documento almacenado.
- Una ejecución admite hasta 50.000 componentes (`TRACKER_MAX_SBOM_COMPONENTS`). El JSON CycloneDX 1.6/1.7 de más de 128 MiB usa la ruta de documentos grandes.
- SPDX se limita a 128 MiB tras eliminar los espacios en blanco, 4 millones de elementos JSON (`TRACKER_MAX_SBOM_JSON_ITEMS`) y 50.000 paquetes. El resultado de un host completo con muchas entradas de archivo puede superar estos límites aunque el archivo sea pequeño. No se acepta SPDX de más de 128 MiB, así que registra los hosts grandes en CycloneDX.
- El resultado CycloneDX de un host grande se registra como una sola ejecución cuando el administrador de Tracker sube los límites de componentes, dependencias y referencias en **설정 > 처리 한도** (Configuración > Límites de procesamiento) o en el `.env` del servidor (`TRACKER_MAX_SBOM_*`). La pantalla también muestra un máximo recomendado calculado a partir de la memoria del servidor; los ajustes y un ejemplo están en la sección de SBOM grandes de la guía de solución de problemas de Tracker. Si no se pueden subir los límites, registra por separado los SBOM de cada contenedor en `containers/<nombre>/` o recopila los directorios de aplicación por separado.
- Conserva `inventory.syft.json`, `assets.json`, `collection.json`, `context.json` y `SHA256SUMS` como evidencia; el resumen de la recopilación viaja dentro del SBOM como propiedades.

## Interpretar la recopilación

Asigna a `run_dir` la ruta que imprimió el recopilador. Los códigos de salida son 0 para una recopilación completa, 3 para resultados parciales y 2 para un fallo. Consulta límites, omisiones y errores en `collection.json`, relaciones en ejecución en `context.json` y evidencias de dispositivos o certificados en `assets.json`. Cada directorio de contenedor o imagen tiene sumas propias. La versión y la fecha no bastan para determinar si existe una vulnerabilidad.

```sh
(cd "$run_dir" && sha256sum -c SHA256SUMS)
```

`--author 'Example Agency'` registra la organización que ejecutó el recopilador como autora del SBOM, en `metadata.authors` y como creador `Organization:` de SPDX, en todos los documentos de la ejecución. Lo aceptan un escaneo, `aix-import`, `asset-import`, `platform-inventory`, `obom`, `domain-bom` y `ai-bom`. Sin él no se escribe ningún autor y `metadata.tools` nombra solo koda-bom. `metadata.lifecycles` es `operations` para un host activo, sus contenedores y los registros de host importados, y `post-build` para un directorio, una imagen o un `domain-bom` independiente. Los lanzadores `scan-directory.sh` y `collect-livepatch-status.sh` también transmiten `--author`. `sbom.cdx.json` y su archivo 1.7 comparten un mismo `serialNumber`.

Una organización registrada, como el proveedor de un RPM, pasa a ser el `supplier` del componente. Cada componente de software indica lo que el recopilador no pudo determinar en `koda:component:unknown` y lo que conoce pero omite en `koda:component:withheld`, como lista separada por comas de `producer`, `version`, `identifier`, `hash` y `license`. El mantenedor o autor registrado en un paquete se omite porque es un dato de contacto personal. Las bases de datos de paquetes no guardan ningún hash del paquete instalado en sí. Por eso se lee cada ejecutable y biblioteca compartida que RPM, dpkg o apk registraron, y su SHA-256 y su ruta se anotan en el paquete como propiedad `koda:integrity:sha256` (una anotación en SPDX), en el formato que lee `sha256sum -c`; `hash` sigue siendo desconocido solo en los paquetes sin esos archivos. El destino analizado depende de todos los componentes de los que ningún otro componente depende, y `compositions` nombra el destino al que se aplica su afirmación `incomplete`.

El recopilador no firma su salida. Para una firma del autor, firma `SHA256SUMS` con la clave de tu organización, por ejemplo `gpg --detach-sign SHA256SUMS`, y entrega la firma junto con la recopilación.

## Compilar en otro equipo

La compilación de la distribución usa Go y Python 3. Esta versión se compiló con Go 1.26.11. Si usas otro ejecutable de Go, facilita su ruta y el SHA-256 verificado. Una compilación sin conexión necesita una caché de módulos completa. El archivo distribuido es para Linux amd64 y el código también se compila para Linux ARM64. La procedencia de la compilación se guarda en `release.json`.

```sh
VERSION=0.2.6 GOPROXY=off ./scripts/build-release.sh \
  --go /path/to/go1.26.11/bin/go --go-sha256 "$trusted_go_sha256"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o koda-bom ./cmd/koda-bom
```

## Documentación

- [Instalación sin conexión y comprobación de resultados](air-gapped.es.md)
- [Evidencias de hardware, criptografía y funcionamiento](asset-inventory.es.md)
- [Manifiestos de servicios, modelos de IA y fabricación](additional-bom.es.md)
- [Plataformas compatibles y límites de recopilación](support-matrix.es.md)
- [Procedimientos de compilación y verificación](verification.es.md)
- [Resultados y alcance de las pruebas](verification-results.es.md)
