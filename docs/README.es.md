<h1 align="center">KODA BOM Kit</h1>

<!-- koda-doc-nav -->
<p align="center">
  <a href="../README.md"><img src="badges/en.svg" alt="English"></a>
  <a href="README.ja.md"><img src="badges/ja.svg" alt="日本語"></a>
  <a href="README.zh.md"><img src="badges/zh.svg" alt="简体中文"></a>
  <a href="README.zh-hant.md"><img src="badges/zh-hant.svg" alt="繁體中文"></a>
  <a href="README.ko.md"><img src="badges/ko.svg" alt="한국어"></a>
  <strong>Español</strong>
  <a href="README.fr.md"><img src="badges/fr.svg" alt="Français"></a>
  <a href="README.vi.md"><img src="badges/vi.svg" alt="Tiếng Việt"></a>
  <a href="README.pt.md"><img src="badges/pt.svg" alt="Português"></a>
  <a href="README.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="README.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.es.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## Calidad y alcance de la recopilación · 0.2.6

Los escaneos predeterminados con BOM separados y `ai-bom` / `domain-bom` generan `collection-quality.json` y `collection-quality.html`. La fusión independiente y la salida solo SPDX no los generan. Abra el HTML localmente. Los recuentos describen candidatos observados y fallos registrados. La cobertura total sigue siendo desconocida sin un inventario independiente.

Linux identifica metadatos wheel y módulos Python copiados con una versión declarada. Esto no demuestra instalación. SaaSBOM lee includes nginx/Apache admitidos, OpenAPI JSON y declaraciones URL de aplicaciones, sin demostrar uso. MBOM descubre JSON de fabricación compatible y evidencia in-toto dentro del alcance. La evidencia de compilación requiere un producto local coincidente y las firmas siguen sin verificar.

AI admite `settings.json` con evidencia suficiente del modelo. El límite predeterminado es de 32.768 lecturas de metadatos, hasta 262.144 con `--model-metadata-read-limit`. Para continuar archivos de modelo independientes en un único `--model-dir` local, pase el `nextCursor` relativo a `ai-bom --model-start-after`. Conserve ambos resultados y revise los diagnósticos. Los recursos compartidos mantienen límites propios de tiempo y entradas.

HBOM registra núcleos físicos y lógicos de macOS y Windows cuando están disponibles. CBOM Linux lee paquetes de más de 20 certificados y almacenes de confianza admitidos, e informa errores de análisis, permisos y tamaño. Windows también lee certificados públicos de My. Nunca exporta claves privadas y PFX/P12 requiere una exportación pública. OBOM Linux observa procesos y sockets de `/run` conservando las exclusiones de archivos e informa propietarios desconocidos.


<p align="center"><strong>Linux · macOS · Windows — Los tres sistemas generan siete BOM y una versión consolidada.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>Descargar v0.2.6</b></a> ·
  Autor original <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Repositorio oficial</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.es.md)** — Compare análisis, registre datos de NVIDIA, firme resultados sin conexión y reanude el cálculo de hashes de los pesos del modelo.

## Instalación desde GitHub

El instalador añade el comando al `PATH` del usuario. Usa Bash, Zsh o Windows PowerShell y conserva el script para actualizar o desinstalar.

El instalador comprueba SHA-256. Si ya lo instalaste, descarga el script actual y ejecuta el comando de actualización.

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

Actualizar — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · Desinstalar — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

Actualizar — `.\install.ps1 -Replace` · Desinstalar — `.\install.ps1 -Uninstall`

La desinstalación quita solo la entrada de `PATH` añadida por el instalador. Conserva las rutas anteriores y los informes. Vuelve a abrir las demás terminales.

### Primera ejecución

Ejecuta `koda-bom` en un directorio con permiso de escritura. Los tres sistemas generan siete BOM y una versión consolidada. La última línea indica la nueva carpeta de resultados en `./bom-output/`. [Cobertura por sistema operativo](support-matrix.es.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Análisis del equipo Linux | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

Consulta el estado y las incidencias en `collection.json` (`status`, `issues`). **0** — completo · **3** — parcial · **2** — fallo.

En macOS y Windows, el código 3 con `platform_scope` indica una cobertura limitada. Revisa también las demás incidencias.

En macOS y Windows, `koda-bom` busca modelos de LM Studio, Ollama y Hugging Face automáticamente. Usa `--model-dir` para elegir otra carpeta o `--skip-model-discovery` para desactivar la búsqueda. Los archivos no confirman que el modelo esté en uso.

En Linux, `koda-bom` y `koda-bom ai-bom` detectan automáticamente metadatos de modelos en recursos compartidos compatibles, visibles y ya montados, como NFS, CIFS/SMB y CephFS. macOS y Windows siguen revisando los almacenes locales conocidos. Usa `--skip-shared-model-discovery` para desactivar la detección compartida automática o `--shared-model-dir /mnt/models` para elegir un directorio compartido.

Los escaneos automáticos de recursos compartidos se ejecutan en procesos aislados con límites de tiempo y entradas. Leen metadatos con los permisos de la cuenta actual, sin calcular el hash de archivos de pesos completos. Se eliminan montajes equivalentes duplicados. El recolector no monta almacenamiento ni solicita credenciales. Consulta errores de permisos, tiempos de espera y límites en `modelDiscovery` de `collection.json` o en `model-discovery.json` al ejecutar solo AI-BOM. Los argumentos de inicio no confirman inferencia.

La detección compartida automática acompaña al escaneo predeterminado del host Linux y a AI-BOM sin ruta. Los destinos locales explícitos, las exclusiones, los escaneos de imágenes y las ejecuciones basadas solo en archivos de entrada conservan su alcance. Los volúmenes Docker y PVC de Kubernetes se incluyen únicamente si el sistema de archivos compatible es visible en el espacio de nombres de montaje del recolector. El almacenamiento sin montar o inaccesible queda fuera de cobertura.

## Instalación sin conexión · Linux amd64

Descarga el archivo para Linux amd64 y su fichero SHA-256. Copia ambos a un directorio vacío del servidor de destino y ejecuta allí los siguientes comandos. El servidor no necesita Go, descargas de paquetes ni una base de datos de vulnerabilidades.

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

## Archivos de salida · Linux / macOS / Windows

La última línea muestra el directorio creado dentro de `bom-output/`. Abre `bom.cdx.json` para consultar el inventario consolidado. Las siete listas individuales están en `boms/`.

| Archivo | Contenido |
|---|---|
| `boms/sbom.cdx.json` | Paquetes, bibliotecas y aplicaciones instalados |
| `boms/hbom.cdx.json` | Dispositivos, firmware y controladores |
| `boms/cbom.cdx.json` | Activos criptográficos, como certificados y algoritmos |
| `boms/obom.cdx.json` | Relaciones observadas entre servicios, procesos, sockets y paquetes |
| `boms/aibom.cdx.json` | Archivos locales de modelos, pesos y metadatos aportados |
| `boms/saasbom.cdx.json` | Servicios descritos en un documento OpenAPI o un manifiesto de servicio, y backends declarados en la configuración de proxies |
| `boms/mbom.cdx.json` | descubre JSON de fabricación compatible y evidencia in-toto dentro del alcance. La evidencia de compilación requiere un producto local coincidente y las firmas siguen sin verificar. |

Una lista puede quedar vacía si no se encuentran evidencias. Consulta su estado y `collection.json` para conocer la causa. Envía a Tracker un solo `sbom.cdx.json` (recomendado) o `sbom.spdx.json` del directorio principal; consulta los [límites de registro en Tracker](collector-guide.es.md#registrar-en-tracker). Los formatos predeterminados son CycloneDX 1.6 y SPDX 2.3. Añade `--cyclonedx-17` para generar también CycloneDX 1.7.

Para volver a combinar las listas, copia el directorio `boms/` completo, con su manifiesto, relaciones y sumas de verificación. Asigna a `run_dir` la ruta que mostró el recopilador.

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## Documentación

- [Instalación sin conexión y comprobación de resultados](air-gapped.es.md)
- [Comandos del recopilador y archivos de salida](collector-guide.es.md)
- [Evidencias de hardware, criptografía y funcionamiento](asset-inventory.es.md)
- [Manifiestos de servicios, modelos de IA y fabricación](additional-bom.es.md)
- [Plataformas compatibles y límites de recopilación](support-matrix.es.md)
- [Procedimientos de compilación y verificación](verification.es.md)
- [Resultados y alcance de las pruebas](verification-results.es.md)

### Guías de código y pruebas

- [Importación de activos externos](internal/assetimport/README.es.md)
- [Inventario de plataformas](internal/platforminventory/README.es.md)
- [Identificación de productos](internal/products/README.es.md)
- [Oracle Linux VM](tests/oracle-vm/README.es.md)
- [Ubuntu VM](tests/ubuntu-vm/README.es.md)

## Licencia y atribución

KODA BOM Kit se distribuye bajo Apache-2.0. Los siguientes avisos identifican al autor original y las licencias de las dependencias incluidas. [Apache-2.0](../LICENSE) · [Aviso de autoría](../NOTICE) · [Avisos de terceros](THIRD_PARTY_NOTICES.es.md)
