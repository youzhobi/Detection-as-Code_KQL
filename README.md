# Detection-as-Code Lab — Biblioteca KQL + MITRE ATT&CK + Playbooks CSIRT

![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Enterprise%20v15-red?style=flat-square)
![SIEM](https://img.shields.io/badge/Microsoft-Sentinel%20%7C%20Defender%20XDR-0078D4?style=flat-square)
![Language](https://img.shields.io/badge/Query-KQL-blueviolet?style=flat-square)
[![Detection-as-Code CI](https://github.com/youzhobi/Detection-as-Code_KQL/actions/workflows/ci.yml/badge.svg)](https://github.com/youzhobi/Detection-as-Code_KQL/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)

Repositório estruturado como **Detection-as-Code (DaC)** para **Microsoft Sentinel** e **Microsoft Defender XDR**. Cada pasta representa **uma técnica do MITRE ATT&CK** e reúne o ciclo completo de Engenharia de Detecção: simulação em laboratório, query KQL otimizada com foco em baixos falsos positivos, playbook CSIRT acionável, metadados validados por JSON Schema e testes automatizados em CI.

> ⚠️ **Aviso de laboratório:** 100% dos logs, contas (`@contoso-lab.com`), hosts (`*.contoso-lab.local`), domínios (`.test` — RFC 2606) e IPs (RFC 5737 / RFC 1918) são **fictícios**. A própria pipeline bloqueia qualquer e-mail ou IP real nos testes.

---

## Arquitetura Detection-as-Code

```mermaid
flowchart LR
    A["detections/Txxxx-slug/
    detection.yml · query.kql
    scenario.md · playbook.md · tests.yml"] --> B["CI: validate.py
    Schema · KQL Lint · Playbook
    Guarda de Dados Fictícios"]
    B --> C["CI: Kustainer (ADX)
    Executa query.kql contra
    True Positives + Benignos"]
    C --> D["export_sentinel.py
    ARM Template (Sentinel)
    + ATT&CK Navigator Layer"]
    D --> E["Microsoft Sentinel
    (Deploy via IaC)"]
```

### Por que Detection-as-Code?
- **Versionamento e revisão por pares (PR):** toda regra, exceção de tuning ou atualização de playbook passa por code review e histórico Git.
- **Baixo falso positivo comprovado por código:** cada regra exige casos `true_positive` **e** `benign` em `tests.yml`, executados contra o motor Kusto oficial em container (**Kustainer**).
- **Documentação sem drift:** a tabela de cobertura abaixo e o layer do **MITRE ATT&CK Navigator** são gerados automaticamente a partir dos arquivos `detection.yml`.
- **Pronto para deploy:** `tools/export_sentinel.py` compila todas as regras em um template ARM de *Scheduled Analytics Rules* do Microsoft Sentinel.

---

## Cobertura MITRE ATT&CK

<!-- CATALOG:START -->
| Técnica MITRE | Tática(s) | Regra | Fonte (Tabela) | Severidade | Status | Artefatos |
|---|---|---|---|---|---|---|
| `T1059.001`, `T1027.010`, `T1562.001` | Execution, DefenseEvasion | PowerShell suspeito com score de risco (encoded, download cradle, AMSI bypass) | `DeviceProcessEvents` | `High` | `production` | [Query](detections/T1059.001-suspicious-powershell/query.kql) · [Cenário](detections/T1059.001-suspicious-powershell/scenario.md) · [Playbook](detections/T1059.001-suspicious-powershell/playbook.md) · [Testes](detections/T1059.001-suspicious-powershell/tests.yml) |
| `T1098.003` | Persistence, PrivilegeEscalation | Atribuição de papel privilegiado no Entra ID fora do processo aprovado | `AuditLogs` | `High` | `production` | [Query](detections/T1098.003-entra-privileged-role-assignment/query.kql) · [Cenário](detections/T1098.003-entra-privileged-role-assignment/scenario.md) · [Playbook](detections/T1098.003-entra-privileged-role-assignment/playbook.md) · [Testes](detections/T1098.003-entra-privileged-role-assignment/tests.yml) |
| `T1110.003` | CredentialAccess | Password Spraying contra Entra ID a partir de um único IP | `SigninLogs` | `Medium` | `production` | [Query](detections/T1110.003-password-spraying/query.kql) · [Cenário](detections/T1110.003-password-spraying/scenario.md) · [Playbook](detections/T1110.003-password-spraying/playbook.md) · [Testes](detections/T1110.003-password-spraying/tests.yml) |
| `T1567.002` | Exfiltration | Exfiltração para serviço de armazenamento em nuvem acima do baseline do usuário | `CommonSecurityLog` | `High` | `test` | [Query](detections/T1567.002-exfiltration-cloud-storage/query.kql) · [Cenário](detections/T1567.002-exfiltration-cloud-storage/scenario.md) · [Playbook](detections/T1567.002-exfiltration-cloud-storage/playbook.md) · [Testes](detections/T1567.002-exfiltration-cloud-storage/tests.yml) |
| `T1621` | CredentialAccess | MFA Fatigue (push bombing) com possível aprovação indevida | `SigninLogs` | `Medium` | `production` | [Query](detections/T1621-mfa-fatigue/query.kql) · [Cenário](detections/T1621-mfa-fatigue/scenario.md) · [Playbook](detections/T1621-mfa-fatigue/playbook.md) · [Testes](detections/T1621-mfa-fatigue/tests.yml) |
<!-- CATALOG:END -->

> 💡 O arquivo `dist/mitre-attack-layer.json` gerado pelo exportador pode ser importado diretamente no [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) para visualizar o mapa de calor da biblioteca.

---

## Estrutura do Repositório

```text
.
├── .github/workflows/ci.yml        # Pipeline CI (validação + testes unitários + Kustainer + export)
├── detections/
│   └── <TECNICA>-<slug>/
│       ├── detection.yml           # Metadados (MITRE, severidade, frequência, entity mappings, tuning)
│       ├── query.kql               # Query KQL comentada e otimizada para baixo FP
│       ├── scenario.md             # Cenário simulado de ataque (100% fictício) e lacunas conhecidas
│       ├── playbook.md             # Playbook CSIRT (Triagem → Contenção → Erradicação → Recuperação → Lições)
│       └── tests.yml               # Casos True Positive, Benignos (FP) e Edge Cases em dados fictícios
├── schemas/
│   ├── detection.schema.json       # JSON Schema (Draft 2020-12) do detection.yml
│   └── tables.yml                  # Esquemas das tabelas Sentinel/Defender usados no harness KQL
├── tools/
│   ├── validate.py                 # Validador de estrutura, JSON Schema, KQL lint, playbooks e dados fictícios
│   ├── kql_harness.py              # Compila tests.yml em datatable() KQL + avaliador de asserções
│   ├── run_kql_tests.py            # Runner HTTP v2 contra Kustainer/ADX (com modo --dry-run)
│   ├── export_sentinel.py          # Gera ARM Template (Sentinel) + ATT&CK Navigator Layer
│   └── generate_catalog.py         # Sincroniza a tabela de cobertura neste README
├── tests/test_tools.py             # Testes unitários das ferramentas
└── pyproject.toml                  # Configuração do pytest (pythonpath)
```

---

## Como Executar Localmente

### Pré-requisitos
- Python 3.11+
- (Opcional) Docker, para rodar os testes KQL localmente no Kustainer

### 1. Instalar dependências
```bash
python -m pip install -r requirements.txt
```

### 2. Validar estrutura, schemas, KQL lint, playbooks e dados fictícios
```bash
python -m tools.validate --strict
```

### 3. Rodar os testes unitários das ferramentas
```bash
pytest -v
```

### 4. Compilar as queries de teste (sem Docker)
Gera queries KQL completas com `datatable()` prontas para colar no Azure Portal / [ADX Free Cluster](https://dataexplorer.azure.com/freecluster):
```bash
python -m tools.run_kql_tests --dry-run --dump-dir dist/test-queries
```

### 5. Executar os testes KQL localmente contra o Kustainer (com Docker)
```bash
docker run -d --name kustainer -e ACCEPT_EULA=Y -p 8080:8080 mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
python -m tools.run_kql_tests --endpoint http://localhost:8080 --db NetDefaultDB
```

### 6. Exportar para Microsoft Sentinel + MITRE ATT&CK Navigator
```bash
python -m tools.export_sentinel --out dist
```
Artefatos gerados em `dist/`:
- `dist/sentinel-analytics-rules.json` — Template ARM pronto para `az deployment group create`
- `dist/mitre-attack-layer.json` — Layer v4.5 para o ATT&CK Navigator

---

## Como Contribuir

Quer adicionar uma nova técnica do MITRE ATT&CK? Veja o passo a passo em [CONTRIBUTING.md](CONTRIBUTING.md).

## Licença

Distribuído sob a licença [MIT](LICENSE).
