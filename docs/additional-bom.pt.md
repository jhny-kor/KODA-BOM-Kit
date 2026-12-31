# Evidências adicionais para SaaSBOM, AI-BOM e MBOM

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
  <strong>Português</strong>
  <a href="additional-bom.th.md"><img src="badges/th.svg" alt="ไทย"></a>
  <a href="additional-bom.tr.md"><img src="badges/tr.svg" alt="Türkçe"></a>
</p>
<p align="center">
  <a href="https://github.com/jhny-kor/KODA-BOM-Kit/releases/tag/v0.2.6"><img src="badges/release.svg" alt="v0.2.6"></a>
  <a href="../LICENSE"><img src="badges/license.svg" alt="Apache-2.0"></a>
</p>
<!-- /koda-doc-nav -->

## Qualidade e escopo da coleta · 0.2.6

As varreduras padrão com BOMs separados e `ai-bom` / `domain-bom` geram `collection-quality.json` e `collection-quality.html`. A mesclagem isolada e a saída somente SPDX não geram esses relatórios. Abra o HTML localmente. Os números descrevem candidatos observados e falhas registradas. A cobertura total permanece desconhecida sem inventário independente.

Linux identifica metadados wheel e módulos Python copiados com versão declarada. Isso não comprova instalação. SaaSBOM lê includes nginx/Apache permitidos, OpenAPI JSON e URLs declaradas por aplicações, sem comprovar uso. MBOM descobre JSON de fabricação compatível e evidências in-toto dentro do escopo. Evidências de compilação exigem um produto local correspondente e as assinaturas permanecem não verificadas.

AI aceita `settings.json` com evidências suficientes do modelo. O limite padrão é 32.768 leituras de metadados, até 262.144 com `--model-metadata-read-limit`. Para continuar arquivos de modelo independentes em um único `--model-dir` local, passe o `nextCursor` relativo a `ai-bom --model-start-after`. Preserve os dois resultados e revise os diagnósticos. Compartilhamentos mantêm limites próprios de tempo e entradas.

HBOM registra núcleos físicos e lógicos de macOS e Windows quando disponíveis. CBOM Linux lê conjuntos com mais de 20 certificados e repositórios de confiança permitidos, com diagnósticos de análise, permissão e tamanho. Windows também lê certificados públicos de My. Chaves privadas nunca são exportadas e PFX/P12 exige exportação pública. OBOM Linux observa processos e sockets em `/run`, mantém exclusões de arquivos e informa proprietários desconhecidos.



`domain-bom` lê evidências e artefatos locais para gerar `saasbom.cdx.json`, `aibom.cdx.json` e `mbom.cdx.json`. `--cyclonedx-17` acrescenta arquivos 1.7. `scan` aceita as mesmas opções. A coleta do host grava sete BOMs em `boms/` e o documento combinado em `bom.cdx.json`.

```sh
./koda-bom domain-bom --output-dir ./results --cyclonedx-17 \
  --saas-evidence ./services.json \
  --model-evidence ./model.json --model-artifact ./model.safetensors \
  --provenance ./provenance.json --provenance-artifact ./product.bin
```

São registrados SHA-256, escopo e origem declarada ou relatada. A autenticidade da assinatura permanece não verificada em `koda:domain:authenticity`. As evidências fornecidas usam `compositions.aggregate=incomplete`. A correspondência entre declaração e artefato produz `artifact-binding=sha256-matched`. Domínios sem evidência na coleta completa recebem `no-evidence`, com cobertura desconhecida.

Limites dos três domínios combinados, 12 entradas, 16 MiB por JSON e 10.000 itens por lista. Chaves duplicadas, informações de usuário/consulta/fragmento em URL e modelos de servidor não resolvidos são rejeitados. Hashes são calculados em fluxo. Pesos e executáveis são inspecionados sem execução.

## SaaSBOM

`--saas-evidence` aceita OpenAPI 3.x JSON ou `koda-services-1`. OpenAPI fornece título, versão, servidores absolutos declarados na raiz/caminho/operação e autenticação por operação. A localização dos servidores relativos fica desconhecida. Operação anônima explícita define `authenticated=false`. Se todas as operações inspecionadas exigem autenticação, registra `true`. Declarações insuficientes deixam o campo ausente. Exemplos de corpo, conteúdo dos esquemas de segurança, descrições e segredos são omitidos. [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.1.html)

OpenAPI também pode ser YAML. O YAML deve conter um único documento; chaves duplicadas são rejeitadas e números mantêm o texto literal, então `version: 1.0` continua `1.0`.

A coleta do host também lê a configuração de proxies reversos e balanceadores de carga: `upstream`, `proxy_pass` e `grpc_pass` do nginx, `ProxyPass` e `BalancerMember` do Apache, e os `server` de cada `backend` do HAProxy. Cada backend vira um serviço com `observation=declared-proxy-backend` e o arquivo e a linha que o declaram. Só esquema, host e porta são mantidos; caminhos, consultas e credenciais são descartados, e destinos com variáveis são informados como não resolvidos. Se um backend é alcançável aparece nas conexões de saída do OBOM, não nesta declaração. Arquivos `*-available` do Debian só contam por meio dos links `*-enabled`, também para as declarações TLS do CBOM. Se uma varredura de diretório não consegue seguir esses links, os arquivos ainda são lidos e uma ocorrência indica que a ativação não foi resolvida.

Use este formato para provedores, fronteiras de confiança, classificação e dependências.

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

`id` e `name` são obrigatórios. Os demais campos ilustrados e `version` são opcionais. `dependsOn` referencia serviços do mesmo arquivo. `flow` é `inbound`, `outbound`, `bi-directional` ou `unknown`, em relação ao serviço. Autenticação, confiança e chamadas refletem as declarações fornecidas.

## AI-BOM

No Linux, `koda-bom` e `koda-bom ai-bom` descobrem automaticamente metadados de modelos em compartilhamentos compatíveis, visíveis e já montados, incluindo NFS, CIFS/SMB e CephFS. macOS e Windows continuam verificando os repositórios locais conhecidos. Use `--skip-shared-model-discovery` para desativar a descoberta compartilhada automática ou `--shared-model-dir /mnt/models` para escolher um diretório compartilhado.

As varreduras automáticas de compartilhamentos usam processos isolados com limites de tempo e entradas. Leem metadados com as permissões da conta atual, sem calcular o hash dos arquivos de pesos inteiros. Montagens equivalentes são deduplicadas. O coletor não monta armazenamento nem solicita credenciais. Consulte erros de permissão, tempo excedido e limites em `modelDiscovery` de `collection.json` ou em `model-discovery.json` na execução isolada de AI-BOM. Argumentos de inicialização não comprovam inferência.

A descoberta compartilhada automática acompanha a coleta padrão do host Linux e AI-BOM sem caminho. Alvos locais explícitos, exclusões, varreduras de imagens e execuções apenas com arquivos de entrada mantêm seu escopo. Volumes Docker e PVCs Kubernetes são incluídos somente quando o sistema de arquivos compatível está visível no namespace de montagem do coletor. Armazenamento não montado ou inacessível fica fora da cobertura.

```sh
koda-bom ai-bom
koda-bom --skip-shared-model-discovery
# Linux
koda-bom ai-bom --shared-model-dir /mnt/models --output-dir ./shared-results
```

Informe o diretório do modelo no servidor. A coleta do host aplica as mesmas verificações aos caminhos admitidos.

```sh
./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./ai-results
```

- Hugging Face `config.json` fornece arquitetura, camadas, cabeças de atenção, contexto máximo e quantização. Índices fornecem contagem declarada de tensores e fragmentos de pesos.
- Cabeçalhos safetensors/GGUF fornecem formato, tensores e metadados. Modelos e arquivos se conectam por dependências. A leitura é limitada ao cabeçalho, mesmo em pesos grandes. Hashes de configuração/índice/cabeçalho são diferenciados do arquivo inteiro.
- Manifestos Ollama associam camadas aos cabeçalhos de blobs locais legíveis. O estado atual de carregamento requer evidência de execução.
- Um cartão de modelo `README.md` do Hugging Face ao lado de `config.json` fornece licença, `base_model`, `datasets`, `pipeline_tag`, idioma e biblioteca. Modelos base e conjuntos de dados viram componentes declarados ligados ao modelo. Em um cache do Hugging Face, `refs/main` e outras refs que apontam para o snapshot são registradas como `cache-ref`. Os campos do cartão continuam sendo declarações do publicador.
- Arquivos ONNX informam versão IR, produtor, versão do modelo e conjuntos de operadores. Domínios de operadores fora de `ai.onnx` e `ai.onnx.ml` são listados como `onnx:custom-operator-domain`, pois exigem uma biblioteca nativa de operadores personalizados.
- Checkpoints do PyTorch (`pytorch_model*.bin`, `.pt`, `.pth`, `.ckpt`, zip ou legados) são pickles que executam ao carregar as funções que importam. O KODA percorre os opcodes do pickle sem executá-los e registra `pickle:safety`: `allowlisted-imports-only`, `unknown-imports` ou `dangerous-imports`, com cada `pickle:dangerous-import`, como `os.system`. Um arquivo que o scanner não consegue percorrer até o fim é informado com `pickle:inspection=incomplete` e nunca como somente permitido; as importações encontradas antes da falha são mantidas. Pickles de protocolo 0/1 e os cinco fluxos de um arquivo `torch.save` legado também são verificados. Prefira safetensors para qualquer arquivo que não seja somente permitido. Arquivos pickle e ONNX em uma pasta de modelo do Hugging Face, como `pytorch_model.bin`, `training_args.bin` ou `optimizer.pt`, são ligados a esse modelo, que informa o resultado menos seguro em `artifact-pickle-safety`. Um arquivo que não pode ser inspecionado eleva o modelo a pelo menos `unknown-imports`, com `artifact-inspection-status=incomplete`.
- Em um host em execução, um processo vLLM, TGI, llama.cpp, SGLang, Triton ou LMDeploy iniciado com um caminho de modelo ou ID de repositório marca o modelo correspondente com `runtime-state=referenced-by-running-process` e `serving-process`, e o processo no OBOM leva `model-reference`. Isso reflete os argumentos de inicialização; o Ollama escolhe o modelo a cada requisição e não é vinculado.

### Qwen no Linux com GPUs NVIDIA

```sh
sudo ./koda-bom --output-dir ./koda-results

./koda-bom ai-bom --model-dir /srv/models/Qwen --output-dir ./qwen-results
```

Substitua `/srv/models/Qwen` pelo caminho real. Se `snapshots/<revision>/` aponta para `blobs/`, escolha o diretório superior `models--organization--model`. Em bind mounts de contêiner, use o caminho de armazenamento visível pelo host.

| Evidência | Resultado |
|---|---|
| Arquitetura, contexto, precisão, quantização, fragmentos e tensores | Componentes/dependências em `boms/aibom.cdx.json`, conforme formato e campos disponíveis |
| H100, IDs PCI, driver e firmware | `boms/hbom.cdx.json`, usando PCI sysfs e dados do driver NVIDIA |
| Versões PyTorch, Transformers, vLLM, CUDA | SBOM do host/contêiner quando os metadados instalados são legíveis |
| Processo de serviço e sockets de escuta | `boms/obom.cdx.json` se processo e executável forem observados |

Dados de treinamento/avaliação e linhagem que não constam do cartão do modelo exigem declarações de procedência. Uso GPU/VRAM, alocação MIG e contexto efetivo do serviço precisam de observações de execução.

Um artefato de pesos isolado registra SHA-256 completo e cabeçalhos safetensors ou GGUF v2/v3 com `artifact-binding=sha256-calculated`. safetensors fornece dtype e intervalos. GGUF pode fornecer `general.name`, `general.architecture`, `general.file_type`. Dados de tensores e cálculos precisam de validação adicional. [Formato safetensors](https://github.com/safetensors/safetensors#format)

```sh
./koda-bom domain-bom --output-dir ./results \
  --model-artifact ./model.safetensors
```

`koda-model-1` declara identidade, revisão, licença, fonte, modelos base e conjuntos de dados. Substitua `sha256` pelo hash real de 64 caracteres. Associe cada declaração a `--model-artifact` na mesma ordem. A declaração correspondente também pode vincular outros formatos.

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

Modelos usam `machine-learning-model`, dados usam `data`. Dependências e referências `modelCard.modelParameters.datasets` são mantidas. Cada modelo base/conjunto exige `name` e aceita `version`, `sha256`, `source`, `license`. Seus metadados são declarações do fornecedor. O hash do artefato principal fornecido é verificado diretamente.

Campos opcionais para os elementos de modelo do G7 SBOM for AI: `purl`, `supplier`, `description`, `documentation`, `trainingApproach`, `useCases`, `limitations`. `purl` é o identificador do modelo, `supplier` o produtor e `documentation` a URL do cartão de modelo ou da documentação de treinamento. `trainingApproach` aceita `supervised`, `unsupervised`, `reinforcement-learning`, `semi-supervised`, `self-supervised`. Eles são gravados no componente, em `externalReferences` e em `modelCard` (`approach`, `considerations`). Conjuntos de dados também aceitam `description`, `classification`, `sensitiveData` (por exemplo `PII` ou `copyright`), gravados na entrada `data`. Um modelo encontrado em um snapshot do cache do Hugging Face (`models--<owner>--<name>/snapshots/<revision>`) recebe `pkg:huggingface/<owner>/<name>@<revision>`, e um modelo base do cartão nomeado por um ID de repositório `<owner>/<name>` recebe o mesmo purl sem revisão. Cada BOM de domínio registra o horário de geração e a versão do koda-bom em `metadata.timestamp`, `metadata.tools`; uma varredura de host usa o horário de início. Ele também traz um `serialNumber` compartilhado por seus arquivos 1.6 e 1.7, a fase do ciclo de vida, o `--author` quando informado e `compositions` que nomeiam os componentes e serviços listados.

Uma `license` que é exatamente um identificador SPDX é gravada como `license.id`; qualquer outro texto, como `license.name`. Outros campos opcionais registram os demais elementos do G7 quando você os declara: `inputs` e `outputs` (formatos como `text`) vão para `modelCard.modelParameters`, `metrics` (`type`, `value`, `slice` opcional) para `quantitativeAnalysis.performanceMetrics` e `securityReferences` (`type`, como `threat-model`, `risk-assessment` ou `security-contact`, e `url`) para `externalReferences`. `system` (`name`, `version` opcional, `producer`, `description`) adiciona o sistema de IA como componente `application` que depende do modelo. Conjuntos de dados também aceitam `owner` e uma URL `contents`, gravados em `data.governance.owners` e `data.contents.url`. Cada lista aceita até 64 entradas.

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

A lista do G7 é voluntária e o coletor registra apenas o que observa ou o que você declara. Ele não mede desempenho, não avalia controles de segurança nem rastreia a procedência dos conjuntos de dados. Os elementos de infraestrutura estão no SBOM, no HBOM e no OBOM do mesmo host.

## MBOM

### Proveniência de compilação

`--provenance` aceita in-toto Statement v1 com SLSA provenance v1. Forneça o produto em `--provenance-artifact`. Exatamente um `subject` deve corresponder ao SHA-256. Construtor, tipo, entradas, ID de execução e horários alimentam `formulation.workflows`. Parâmetros internos/externos brutos são omitidos. Em uma varredura que grava `mbom.cdx.json`, o `sbom.cdx.json` aponta para ele com uma entrada `externalReferences` do tipo `formulation` contendo o BOM-Link do MBOM `urn:cdx:<serial>/1`. [SLSA provenance v1](https://slsa.dev/spec/v1.0/provenance)

Campos obrigatórios `_type=https://in-toto.io/Statement/v1`, `predicateType=https://slsa.dev/provenance/v1`, `subject[].name`, `subject[].digest.sha256`, `predicate.buildDefinition.buildType`, `predicate.runDetails.builder.id`. `resolvedDependencies` e `runDetails.metadata` com `invocationId`, `startedOn`, `finishedOn` são usados quando presentes. Verifique e extraia envelopes DSSE externamente antes de informar Statement JSON.

### Fabricação física

Use `koda-manufacturing-1` com `--provenance`. IDs e números de peça identificam os itens físicos.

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

`observation` é `declared` para etapas planejadas ou `reported` para execução relatada. `observedAt` indica a captura do registro. Ações aceitas são `assembly`, `inspection`, `test`, `packaging`. Até 1.000 etapas são conectadas na ordem, com `startedOn`/`finishedOn` opcionais. `inputIds` referencia `parts`. Produtos e peças aceitam `version`.

## Exemplos executáveis no código-fonte

`internal/domainbom/testdata/` contém pequenas amostras sintéticas de serviços/OpenAPI, modelos, SLSA e fabricação.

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

[Escopo de coleta](support-matrix.pt.md) · [Inventário de ativos](asset-inventory.pt.md)
