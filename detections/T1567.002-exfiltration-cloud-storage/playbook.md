# Playbook CSIRT — Exfiltração para armazenamento em nuvem (T1567.002)

| Campo | Valor |
|---|---|
| Regra | `Exfiltração para serviço de armazenamento em nuvem acima do baseline do usuário` |
| Severidade | Medium · **High** se ≥ 1 GB ou primeiro uso do serviço |
| SLA de triagem | High: 30 min · Medium: 2 h |
| Responsáveis | SOC N2 (triagem) · IR (contenção) · **Jurídico/RH/DPO** se insider ou dados pessoais (LGPD) |

> ⚖️ Possível **ameaça interna**: siga o processo de investigação de colaboradores definido com RH e Jurídico. Não confronte o usuário diretamente e preserve a cadeia de custódia.

## 1. Triagem

**Objetivo:** determinar se houve saída de dados sensíveis e se foi intencional.

- [ ] Ler `SourceUserName`, `UploadMB`, `BaselineHourlyMaxMB`, `DeviationFactor`, `Domains`, `SampleURLs`.
- [ ] Contexto do usuário: está em **desligamento / aviso prévio**? Mudou de área? Tem acesso a dados sensíveis? (RH, UEBA, `IdentityInfo`)
- [ ] Há justificativa de negócio (envio a cliente/fornecedor)? Validar com o gestor.
- [ ] Quais arquivos saíram? Correlacionar com atividade de endpoint e M365:

```kql
// Arquivos acessados/compactados pelo usuário antes do upload
let user = "m.costa";
let t = now();
union
  (DeviceFileEvents
   | where TimeGenerated between ((t - 6h) .. t) and InitiatingProcessAccountName =~ user
   | where FileName endswith ".zip" or FileName endswith ".rar" or FileName endswith ".7z"
        or ActionType == "FileCreated" and FolderPath has "\\Downloads\\"
   | project TimeGenerated, Source = "Endpoint", DeviceName, ActionType, FileName, FolderPath, SensitivityLabel),
  (OfficeActivity
   | where TimeGenerated between ((t - 6h) .. t) and UserId startswith user
   | where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
   | project TimeGenerated, Source = "M365", ActionType = Operation, FileName = SourceFileName, FolderPath = SiteUrl)
| order by TimeGenerated asc
```

- [ ] Algum arquivo tinha **rótulo de sensibilidade** (Purview) ou dados pessoais?

| Situação | Classificação | Próximo passo |
|---|---|---|
| Envio aprovado a parceiro | Benign Positive | Fechar; sugerir canal sancionado |
| Dados corporativos sem justificativa | True Positive | Contenção + Jurídico/RH |
| Conta comprometida (usuário não reconhece) | True Positive (comprometimento) | Contenção de identidade + IR |

## 2. Contenção

- [ ] **Bloquear o domínio/categoria** no proxy (ou para o usuário específico, se a investigação precisar ser discreta).
- [ ] Bloquear uploads para apps não sancionados via **Defender for Cloud Apps** (*Unsanctioned app*).
- [ ] Se conta comprometida: revogar sessões, resetar senha, isolar o endpoint.
- [ ] Se insider confirmado: suspender acessos conforme orientação de RH/Jurídico.

## 3. Erradicação

- [ ] Solicitar remoção dos dados ao provedor (via Jurídico) quando aplicável; documentar links/URLs (`SampleURLs`).
- [ ] Remover ferramentas de sincronização/cliente não autorizados no endpoint.
- [ ] Revisar e reduzir permissões do usuário a compartilhamentos sensíveis.

## 4. Recuperação

- [ ] Avaliar **notificação à ANPD e aos titulares (LGPD, art. 48)** se houver dados pessoais — decisão do DPO.
- [ ] Implementar DLP (Purview Endpoint DLP) para bloquear upload de arquivos rotulados a domínios de file sharing.

## 5. Lições aprendidas

- [ ] O processo de desligamento aciona monitoramento reforçado (watchlist `DepartingEmployees`)?
- [ ] Atualizar `exfilDomains` com novos serviços observados (via PR com caso de teste).
- [ ] Atualizar este playbook.
