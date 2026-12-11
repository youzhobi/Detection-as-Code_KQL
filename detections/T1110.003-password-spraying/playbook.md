# Playbook CSIRT — Password Spraying (T1110.003)

| Campo | Valor |
|---|---|
| Regra | `Password Spraying contra Entra ID a partir de um único IP` |
| Severidade | Medium → **High** se `CompromiseSuspected = true` |
| SLA de triagem | High: 15 min · Medium: 1 h |
| Responsáveis | SOC N1 (triagem) · SOC N2/IR (contenção) · IAM (erradicação) |

## 1. Triagem

**Objetivo:** confirmar se é spraying real e se alguma conta foi comprometida.

- [ ] Ler `IPAddress`, `DistinctUsers`, `AttemptsPerUser`, `CompromisedAccounts` no alerta.
- [ ] O IP pertence à empresa, a um parceiro ou a um pentest autorizado? (consultar CMDB / calendário do Red Team)
- [ ] Reputação do IP (TI interna, VirusTotal, AbuseIPDB) e ASN (VPS/hosting = suspeito).
- [ ] Verificar `UserAgent` / `ClientAppUsed` — autenticação legada (`IMAP`, `ActiveSync`, `python-requests`) aumenta a suspeita.
- [ ] Para cada conta em `CompromisedAccounts`, revisar a atividade pós-login:

```kql
// Atividade das contas suspeitas após o login vindo do IP atacante
let suspectIP = "198.51.100.23";
let suspectUsers = dynamic(["user7@contoso-lab.com"]);
union
  (SigninLogs | where UserPrincipalName in (suspectUsers) | where TimeGenerated > ago(24h)
   | project TimeGenerated, Source="SignIn", UserPrincipalName, IPAddress, AppDisplayName, ResultType),
  (AuditLogs | where TimeGenerated > ago(24h)
   | where tostring(InitiatedBy.user.userPrincipalName) in (suspectUsers)
   | project TimeGenerated, Source="Audit", UserPrincipalName=tostring(InitiatedBy.user.userPrincipalName), OperationName),
  (OfficeActivity | where TimeGenerated > ago(24h) | where UserId in (suspectUsers)
   | project TimeGenerated, Source="M365", UserPrincipalName=UserId, Operation, ClientIP)
| order by TimeGenerated asc
```

**Classificação:**

| Situação | Classificação | Próximo passo |
|---|---|---|
| IP de pentest autorizado | Benign Positive | Fechar + documentar |
| Spraying sem sucesso | True Positive (tentativa) | Contenção leve (bloquear IP) |
| Spraying **com** sucesso | True Positive (comprometimento) | Contenção completa → escalar IR |

## 2. Contenção

- [ ] **Bloquear o IP** atacante via *Named Location* bloqueada no Conditional Access (e no firewall/WAF, se aplicável).
- [ ] Para cada conta comprometida:
  - [ ] **Revogar sessões / refresh tokens** (`Revoke-MgUserSignInSession -UserId <upn>`).
  - [ ] **Resetar a senha** e exigir troca no próximo login.
  - [ ] **Desabilitar temporariamente** a conta se houver atividade maliciosa pós-login.
  - [ ] Revisar e remover métodos de MFA registrados pelo atacante.
- [ ] Confirmar que **autenticação legada está bloqueada** por Conditional Access.

## 3. Erradicação

- [ ] Remover regras de caixa de correio, encaminhamentos externos, consentimentos OAuth e apps registrados pelo atacante.
- [ ] Verificar se houve atribuição de papéis (ver detecção `T1098.003`) ou criação de credenciais em Service Principals.
- [ ] Forçar troca de senha das demais contas visadas (`TargetedUsers`) que usem senha fraca/sazonal.
- [ ] Habilitar/rever **Password Protection** com lista de senhas banidas customizada (nome da empresa, estações do ano, etc.).

## 4. Recuperação

- [ ] Reabilitar contas após reset de credenciais e MFA revalidado com o usuário (por canal fora de banda).
- [ ] Monitorar as contas afetadas por 7 dias (watchlist `HighRiskUsers`).

## 5. Lições aprendidas

- [ ] O alerta chegou a tempo? Ajustar `minDistinctUsers` / frequência se necessário.
- [ ] Houve FP? Adicionar IP ao `trustedEgressIPs` (com justificativa no PR).
- [ ] Atualizar este playbook e o caso de teste com o novo padrão observado.
