# Sistema de Auditoria de Logs

Aplicação web (Python + Streamlit) para análise e auditoria de arquivos de log no formato **JSONL** (JSON Lines). O projeto evolui o antigo Log Analyzer, mantendo a visualização e filtragem de registros e adicionando fluxo de auditoria, investigação, registro de incidentes e geração de relatório em PDF.

## Funcionalidades

### Dashboard (página inicial)
- Indicadores gerais com base nas auditorias registradas: conjuntos analisados, total de eventos, contagem de `INFO/WARN/ERROR`, incidentes e serviços.
- Lista de conjuntos de logs em `logs_analisados/` com: nome do arquivo, data da última análise, total de registros, registros inválidos, serviços identificados e situação.
- Ação para abrir a análise de um conjunto ou iniciar/atualizar sua auditoria.
- Gráficos com dados reais processados: distribuição por severidade, volume por serviço, evolução temporal, distribuição de status HTTP e incidentes por conjunto.
- Estados vazios quando não há arquivos/auditorias.

### Nova auditoria
- Seleção de arquivo `.jsonl` já existente na pasta `logs_analisados/` (descoberta automática).
- Exibição de metadados do arquivo (tamanho, data de modificação, última auditoria).
- Processamento/indexação dos registros com validação (válidos/inválidos).
- Registro da auditoria no banco local (SQLite), com fingerprint do arquivo (`tamanho` + `mtime_ns`) para identificar alterações.
- Acesso direto à análise após o processamento.

### Análise de logs
Mantém as capacidades de exploração dos registros:
- Filtros combináveis: severidade, serviço, ambiente, país, método HTTP, status, evento, período, usuário, pedido, trace e IP.
- Paginação (10 registros por página).
- Estatísticas do conjunto filtrado.
- Detalhe do registro (campos principais, User-Agent interpretado, JSON original e conteúdo original da linha).
- Registros inválidos permanecem visíveis, com mensagem de erro de parsing.

#### Área 01 — Tráfego e erros
- Contagem de eventos por serviço.
- Distribuição por código de status HTTP.
- Evolução temporal e períodos com concentração de erros.
- Taxa de erro por serviço.
- **Regra da taxa de erro (documentada):** `erros / requisições HTTP consideradas`. Consideradas = registros com status HTTP numérico; erros = status `>= 400` (4xx/5xx). Registros sem status HTTP não entram no denominador.

#### Área 02 — Latência por serviço
- Métricas por serviço e no tempo: `p50`, `p95`, `p99`, média e máximo.
- Baseada no campo `duration_ms`.
- **Regra:** eventos `checkout_received` e `checkout_started` são excluídos das métricas de latência (duração 0 por definição do dataset).
- Limiar de degradação (`p95`) e amostras mínimas configuráveis na interface.

#### Área 03 — Transações e segurança
- Rastreamento por `trace_id`: timeline cronológica com serviço, evento, status, duração, `span_id`, `parent_span_id`, IP e rota.
- Investigação de falhas de autenticação (eventos de login falho e/ou status `401/403`).
- Agrupamento por IP, frequência e última ocorrência.
- Sinalização de **possíveis padrões suspeitos** por limiar configurável (indicador para investigação; não é classificação automática de ataque).
- Consulta de requisições por IP e por rota.
- Análise por método HTTP e status.

#### Área 04 — Resultados da análise
- Registro de incidentes (título, descrição, data/hora, serviços afetados, severidade, status).
- Associação de evidências a registros reais (linha/offset/trace/pedido/evento/snapshot).
- Cálculo de receita:
  - filtra `event = purchase_completed`;
  - considera **1 registro por `order_id`** (deduplicação);
  - soma `order_value`;
  - exibe total em BRL.
- Geração de **relatório PDF** da auditoria selecionada (identificação, resumo, tráfego/erros, latência, segurança, incidentes, receita e conclusões do auditor).

### Dicionário de dados
- Consulta da descrição/finalidade dos campos usados na análise (`timestamp`, `level`, `service`, `trace_id`, `duration_ms`, `order_id`, etc.).

### Persistência
- Auditorias, incidentes e evidências são armazenados em SQLite: `data/auditoria.db`.
- Os arquivos JSONL originais **não são modificados** e **não são copiados** para o banco.
- O histórico permanece disponível após reiniciar a aplicação.

## Estrutura do projeto

```text
.
├── app.py                     # Interface Streamlit e fluxo da aplicação
├── data/
│   └── auditoria.db           # Banco SQLite (auditorias/incidentes/evidências)
├── logs_analisados/           # Arquivos .jsonl para análise
├── utils/
│   ├── audit_analytics.py     # Métricas de auditoria (erros, latência, segurança, receita)
│   ├── audit_store.py         # Persistência SQLite
│   ├── filters.py             # Modelo e aplicação de filtros
│   ├── log_formatter.py       # Formatação/tradução de campos e datas
│   ├── log_reader.py          # Descoberta, indexação e leitura por offset
│   ├── report_generator.py    # Geração de relatório PDF
│   └── user_agent_parser.py   # Interpretação de User-Agent
└── README.md
```

## Requisitos

- Python 3.10+ (recomendado 3.12)
- Dependências Python:
  - `streamlit`
  - `pandas`
  - `reportlab`
  - `user-agents`
  - `babel` (opcional, melhora nomes de países)

> Observação: o projeto usa apenas bibliotecas locais para processamento. Os logs não são enviados para serviços externos.

## Como rodar

1. **Abra a pasta do projeto**:

   ```bash
   cd /caminho/para/Auditoria_log
   ```

2. **(Opcional, recomendado) Crie e ative um ambiente virtual**:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Instale as dependências**:

   ```bash
   pip install streamlit pandas reportlab user-agents babel
   ```

4. **Coloque os arquivos de log na pasta** `logs_analisados/` (formato `.jsonl`):

   ```bash
   cp seu_arquivo.jsonl logs_analisados/
   ```

5. **Inicie a aplicação**:

   ```bash
   streamlit run app.py
   ```

6. Acesse no navegador o endereço exibido pelo Streamlit (normalmente `http://localhost:8501`).

## Fluxo de uso sugerido

1. Abra o **Dashboard** para ver os conjuntos disponíveis.
2. Vá em **Nova auditoria**, selecione um arquivo e clique em **Iniciar processamento e análise**.
3. Em **Análise de logs**, use filtros e navegue pelas áreas de tráfego/erros, latência, transações/segurança e resultados.
4. Registre **incidentes** e associe **evidências** (linhas do log).
5. Gere o **relatório PDF** da auditoria selecionada.

## Observações

- Fuso de exibição: `America/Fortaleza` (os horários originais em UTC são preservados quando disponíveis).
- A paginação da tabela de registros é de 10 itens por página.
- O índice de leitura é cacheado por arquivo (`mtime_ns` + tamanho) para manter desempenho em arquivos grandes.
- Se um arquivo for alterado ou removido após uma auditoria, a interface indica a situação para evitar confundir resultados antigos.
