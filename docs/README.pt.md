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
  <strong>Português</strong>
  <a href="README.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="README.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
  <a href="support-matrix.pt.md"><img src="badges/linux.svg" alt="Linux amd64"></a>
</p>
<!-- /koda-doc-nav -->

## Qualidade e escopo da coleta · 0.2.6

As varreduras padrão com BOMs separados e `ai-bom` / `domain-bom` geram `collection-quality.json` e `collection-quality.html`. A mesclagem isolada e a saída somente SPDX não geram esses relatórios. Abra o HTML localmente. Os números descrevem candidatos observados e falhas registradas. A cobertura total permanece desconhecida sem inventário independente.

Linux identifica metadados wheel e módulos Python copiados com versão declarada. Isso não comprova instalação. SaaSBOM lê includes nginx/Apache permitidos, OpenAPI JSON e URLs declaradas por aplicações, sem comprovar uso. MBOM descobre JSON de fabricação compatível e evidências in-toto dentro do escopo. Evidências de compilação exigem um produto local correspondente e as assinaturas permanecem não verificadas.

AI aceita `settings.json` com evidências suficientes do modelo. O limite padrão é 32.768 leituras de metadados, até 262.144 com `--model-metadata-read-limit`. Para continuar arquivos de modelo independentes em um único `--model-dir` local, passe o `nextCursor` relativo a `ai-bom --model-start-after`. Preserve os dois resultados e revise os diagnósticos. Compartilhamentos mantêm limites próprios de tempo e entradas.

HBOM registra núcleos físicos e lógicos de macOS e Windows quando disponíveis. CBOM Linux lê conjuntos com mais de 20 certificados e repositórios de confiança permitidos, com diagnósticos de análise, permissão e tamanho. Windows também lê certificados públicos de My. Chaves privadas nunca são exportadas e PFX/P12 exige exportação pública. OBOM Linux observa processos e sockets em `/run`, mantém exclusões de arquivos e informa proprietários desconhecidos.


<p align="center"><strong>Linux · macOS · Windows — Os três sistemas geram sete BOMs e uma versão consolidada.</strong></p>

<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><b>Baixar v0.2.6</b></a> ·
  Autor original <a href="https://github.com/jhny-kor">jhny-kor</a> ·
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit">Repositório oficial</a>
</p>

> **[KODA BOM Kit 0.2.6](collector-guide.pt.md)** — Compare coletas, registre dados da NVIDIA, assine resultados offline e retome o cálculo de hashes dos pesos do modelo.

## Instalar pelo GitHub

O instalador adiciona o comando ao `PATH` do usuário. Use Bash, Zsh ou Windows PowerShell e guarde o script para atualizar ou desinstalar.

O instalador verifica o SHA-256. Se já instalou, baixe o script mais recente e use o comando de atualização.

**Linux · macOS** (Bash / Zsh · x86_64 / ARM64)

```sh
curl -fsSL https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.sh -o install.sh &&
  bash install.sh && . "$HOME/.local/libexec/koda-bom/path.sh"
```

Atualizar — `bash install.sh --replace && . "$HOME/.local/libexec/koda-bom/path.sh"` · Desinstalar — `. "$HOME/.local/libexec/koda-bom/unpath.sh" && bash install.sh --uninstall`

**Windows x64 · PowerShell**

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/jhny-kor/KODA-BOM-Kit/main/install.ps1 -OutFile .\install.ps1
.\install.ps1
```

Atualizar — `.\install.ps1 -Replace` · Desinstalar — `.\install.ps1 -Uninstall`

A desinstalação remove apenas a entrada de `PATH` criada pelo instalador. Os caminhos anteriores e os relatórios são preservados. Reabra os outros terminais.

### Primeira execução

Execute `koda-bom` em uma pasta com permissão de escrita. Os três sistemas geram sete BOMs e uma versão consolidada. A última linha indica a nova pasta de resultados em `./bom-output/`. [Cobertura por sistema](support-matrix.pt.md)

```sh
koda-bom
```

`koda-bom version` · `koda-bom --help`

| OS | `bom-output/<run>/` |
|---|---|
| Coleta do host Linux | `bom.cdx.json` · `boms/` · `collection.json` · `collection-quality.json` · `collection-quality.html` |
| macOS / Windows | `bom.cdx.json` · `boms/` · `assets.json` · `collection.json` · `collection-quality.json` · `collection-quality.html` |

Consulte o estado e os problemas em `collection.json` (`status`, `issues`). **0** — concluído · **3** — parcial · **2** — falha.

No macOS e no Windows, o código 3 com `platform_scope` indica cobertura limitada. Verifique também os outros problemas.

No macOS e no Windows, `koda-bom` busca modelos do LM Studio, Ollama e Hugging Face automaticamente. Use `--model-dir` para escolher outra pasta ou `--skip-model-discovery` para desativar a busca. Os arquivos não confirmam que o modelo está em uso.

No Linux, `koda-bom` e `koda-bom ai-bom` descobrem automaticamente metadados de modelos em compartilhamentos compatíveis, visíveis e já montados, incluindo NFS, CIFS/SMB e CephFS. macOS e Windows continuam verificando os repositórios locais conhecidos. Use `--skip-shared-model-discovery` para desativar a descoberta compartilhada automática ou `--shared-model-dir /mnt/models` para escolher um diretório compartilhado.

As varreduras automáticas de compartilhamentos usam processos isolados com limites de tempo e entradas. Leem metadados com as permissões da conta atual, sem calcular o hash dos arquivos de pesos inteiros. Montagens equivalentes são deduplicadas. O coletor não monta armazenamento nem solicita credenciais. Consulte erros de permissão, tempo excedido e limites em `modelDiscovery` de `collection.json` ou em `model-discovery.json` na execução isolada de AI-BOM. Argumentos de inicialização não comprovam inferência.

A descoberta compartilhada automática acompanha a coleta padrão do host Linux e AI-BOM sem caminho. Alvos locais explícitos, exclusões, varreduras de imagens e execuções apenas com arquivos de entrada mantêm seu escopo. Volumes Docker e PVCs Kubernetes são incluídos somente quando o sistema de arquivos compatível está visível no namespace de montagem do coletor. Armazenamento não montado ou inacessível fica fora da cobertura.

## Instalação offline · Linux amd64

Baixe o pacote para Linux amd64 e o arquivo SHA-256 correspondente. Transfira ambos para um diretório vazio do servidor de destino e execute os comandos abaixo. O servidor não precisa de Go, de baixar pacotes nem de uma base de dados de vulnerabilidades.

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

## Arquivos gerados · Linux / macOS / Windows

A última linha mostra o diretório criado em `bom-output/`. Abra `bom.cdx.json` para consultar o inventário consolidado. As sete listas individuais ficam em `boms/`.

| Arquivo | Conteúdo |
|---|---|
| `boms/sbom.cdx.json` | Pacotes, bibliotecas e aplicações instalados |
| `boms/hbom.cdx.json` | Dispositivos, firmware e drivers |
| `boms/cbom.cdx.json` | Ativos criptográficos, como certificados e algoritmos |
| `boms/obom.cdx.json` | Relações observadas entre serviços, processos, sockets e pacotes |
| `boms/aibom.cdx.json` | Arquivos locais de modelos, pesos e metadados fornecidos |
| `boms/saasbom.cdx.json` | Serviços descritos por um documento OpenAPI ou manifesto de serviço, e backends declarados na configuração de proxies |
| `boms/mbom.cdx.json` | descobre JSON de fabricação compatível e evidências in-toto dentro do escopo. Evidências de compilação exigem um produto local correspondente e as assinaturas permanecem não verificadas. |

Uma lista pode ficar vazia quando o host não tem evidências correspondentes. Consulte o estado das evidências e `collection.json` para entender o motivo. Envie ao Tracker um único `sbom.cdx.json` (recomendado) ou `sbom.spdx.json` do diretório principal; veja os [limites de registro no Tracker](collector-guide.pt.md#registrar-no-tracker). Os formatos padrão são CycloneDX 1.6 e SPDX 2.3. Acrescente `--cyclonedx-17` para gerar também o CycloneDX 1.7.

Para consolidar as listas novamente, copie todo o diretório `boms/`, incluindo o manifesto, as relações e as somas de verificação. Defina `run_dir` como o caminho exibido pelo coletor.

```sh
(
  cd koda-bom-linux-amd64-0.2.6-*/ || exit 1
  run_dir='/path/printed/by/koda-bom'
  ./koda-bom bom-merge --set "$run_dir/boms" --output-dir ./merged
)
```

## Documentação

- [Instalação offline e verificação de resultados](air-gapped.pt.md)
- [Comandos do coletor e arquivos de saída](collector-guide.pt.md)
- [Evidências de hardware, criptografia e operação](asset-inventory.pt.md)
- [Manifestos de serviços, modelos de IA e fabricação](additional-bom.pt.md)
- [Plataformas compatíveis e limites de coleta](support-matrix.pt.md)
- [Procedimentos de compilação e verificação](verification.pt.md)
- [Resultados e escopo dos testes](verification-results.pt.md)

### Guias de código e testes

- [Importação de ativos externos](internal/assetimport/README.pt.md)
- [Inventário de plataformas](internal/platforminventory/README.pt.md)
- [Identificação de produtos](internal/products/README.pt.md)
- [Oracle Linux VM](tests/oracle-vm/README.pt.md)
- [Ubuntu VM](tests/ubuntu-vm/README.pt.md)

## Licença e atribuição

O KODA BOM Kit é distribuído sob a licença Apache-2.0. Os avisos abaixo identificam o autor original e as licenças das dependências incluídas. [Apache-2.0](../LICENSE) · [Aviso de autoria](../NOTICE) · [Avisos de terceiros](THIRD_PARTY_NOTICES.pt.md)
