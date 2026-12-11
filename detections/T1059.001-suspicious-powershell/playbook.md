# Playbook CSIRT — PowerShell suspeito (T1059.001)

| Campo | Valor |
|---|---|
| Regra | `PowerShell suspeito com score de risco` |
| Severidade | Low / Medium / **High** conforme `RiskScore` (AMSI bypass = sempre High) |
| SLA de triagem | High: 15 min · Medium: 1 h · Low: 4 h |
| Responsáveis | SOC N1 (triagem) · SOC N2/IR (contenção) · Endpoint/EDR team (erradicação) |

## 1. Triagem

**Objetivo:** entender o que o comando faz e se ele de fato executou com sucesso.

- [ ] Ler `DecodedCommand`, `Indicators` e `InitiatingProcessCommandLine` no alerta.
- [ ] O processo pai é legítimo? (ex.: documento aberto pelo usuário a partir de `Downloads` = **phishing provável**)
- [ ] Extrair IOCs: URLs, domínios, IPs e hashes do comando decodificado → consultar TI.
- [ ] Verificar a árvore de processos e o que aconteceu **depois**:

```kql
// Linha do tempo do host em +/- 30 min do alerta
let host = "wks-fin-017.contoso-lab.local";
let t = datetime(2026-12-11T10:00:00Z);
union DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents
| where DeviceName == host
| where TimeGenerated between ((t - 30m) .. (t + 30m))
| project TimeGenerated, $table, ActionType, FileName, ProcessCommandLine, RemoteUrl, RemoteIP,
          FolderPath, RegistryKey, InitiatingProcessFileName
| order by TimeGenerated asc
```

- [ ] Houve conexão de rede para a URL do payload (`DeviceNetworkEvents.RemoteUrl`)? Arquivo baixado/gravado?
- [ ] Persistência criada (Run keys, tarefa agendada, serviço, WMI)?
- [ ] O e-mail de origem chegou a outros usuários? (`EmailEvents` / `EmailAttachmentInfo` pelo nome/hash do anexo)

| Situação | Classificação | Próximo passo |
|---|---|---|
| Ferramenta de gestão não mapeada | Benign Positive | Tuning (allowlist) via PR |
| Execução bloqueada pelo AV/AMSI, sem rede | True Positive (tentativa) | Contenção leve + caça no e-mail |
| Payload baixado / C2 estabelecido | True Positive (comprometimento) | Contenção completa → IR |

## 2. Contenção

- [ ] **Isolar o dispositivo** no Defender for Endpoint (*Isolate device* — mantém conexão com o MDE).
- [ ] Bloquear IOCs: *Indicators* do MDE (URL/domínio/hash) e proxy/firewall.
- [ ] **Coletar pacote de investigação** (*Collect investigation package*) antes de qualquer limpeza.
- [ ] Suspender a conta do usuário se houver indício de roubo de credenciais (revogar sessões no Entra ID).
- [ ] Purgar o e-mail de phishing de todas as caixas (*Threat Explorer → Soft delete*).

## 3. Erradicação

- [ ] Encerrar processos maliciosos e remover artefatos (arquivos baixados, persistência identificada).
- [ ] Executar *Full scan* no MDE e validar ausência de novas detecções.
- [ ] Resetar credenciais do usuário (e de contas privilegiadas usadas no host).
- [ ] Caçar o mesmo padrão em toda a frota (executar a query da detecção com `lookback = 30d`).
- [ ] Reimagem do host se houver persistência não totalmente compreendida.

## 4. Recuperação

- [ ] Remover isolamento após validação; monitorar o host por 7 dias.
- [ ] Endurecimento: ASR rule *"Block Office applications from creating child processes"*, Constrained Language Mode / AppLocker/WDAC, bloqueio de macros da internet (MOTW).

## 5. Lições aprendidas

- [ ] Qual controle preventivo falhou (gateway de e-mail, ASR, macros)?
- [ ] Novo padrão de ofuscação? Adicionar indicador + caso de teste em `tests.yml`.
- [ ] Atualizar este playbook.
