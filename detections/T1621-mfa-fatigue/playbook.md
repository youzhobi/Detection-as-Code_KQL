# Playbook CSIRT — MFA Fatigue / Push Bombing (T1621)

| Campo | Valor |
|---|---|
| Regra | `MFA Fatigue (push bombing) com possível aprovação indevida` |
| Severidade | Medium · **High** se `PossibleCompromise = true` |
| SLA de triagem | High: 15 min · Medium: 1 h |
| Responsáveis | SOC N1 (triagem) · SOC N2/IR (contenção) · IAM (erradicação) |

> Em **qualquer** desfecho, a **senha do usuário está comprometida** (o 1º fator foi aceito). Nunca feche o alerta sem reset de senha.

## 1. Triagem

- [ ] Ler `MfaFailures`, `BurstDurationMin`, `SourceIPs`, `Countries`, `PossibleCompromise`, `ApprovedFromIPs`.
- [ ] Os IPs/países são compatíveis com o usuário (VPN corporativa, viagem registrada)?
- [ ] **Contatar o usuário por canal confiável** (telefone do cadastro de RH, não por e-mail): ele tentou logar? Aprovou algum push? Recebeu ligação de "suporte"?
- [ ] Se houve aprovação, revisar atividade da sessão:

```kql
// O que a sessão aprovada fez? (sign-ins não-interativos, auditoria e e-mail)
let user = "r.souza@contoso-lab.com";
let since = ago(6h);
union
  (AADNonInteractiveUserSignInLogs | where TimeGenerated > since and UserPrincipalName =~ user
   | project TimeGenerated, Source = "NonInteractive", IPAddress, AppDisplayName, ResultType),
  (AuditLogs | where TimeGenerated > since
   | where tostring(InitiatedBy.user.userPrincipalName) =~ user
   | project TimeGenerated, Source = "Audit", OperationName, Result),
  (OfficeActivity | where TimeGenerated > since and UserId =~ user
   | project TimeGenerated, Source = "M365", Operation, ClientIP)
| order by TimeGenerated asc
// Atenção especial a: "User registered security info", "New-InboxRule", "Set-Mailbox -ForwardingSmtpAddress"
```

| Situação | Classificação | Próximo passo |
|---|---|---|
| Usuário confirma falhas próprias (celular/app) | Benign Positive | Fechar + orientar |
| Rajada sem aprovação | True Positive (senha comprometida) | Reset de senha + bloqueio de IP |
| Rajada **com** aprovação | True Positive (conta comprometida) | Contenção completa → IR |

## 2. Contenção

- [ ] **Revogar todas as sessões e refresh tokens** (`Revoke-MgUserSignInSession`).
- [ ] **Resetar a senha** (o atacante já a possui).
- [ ] Bloquear IPs de origem (Named Location bloqueada no Conditional Access).
- [ ] Se `PossibleCompromise = true`: **desabilitar a conta** temporariamente e marcar usuário como *Confirmed compromised* no Entra ID Protection.

## 3. Erradicação

- [ ] **Remover métodos de MFA registrados pelo atacante** (Authenticator/telefone adicionados durante a sessão).
- [ ] Remover regras de caixa de correio, encaminhamentos, consentimentos OAuth e dispositivos registrados.
- [ ] Verificar movimentação lateral: atribuição de papéis (`T1098.003`), acesso a SharePoint/OneDrive em massa.
- [ ] Investigar a origem do vazamento da senha (infostealer no dispositivo pessoal? reutilização?).

## 4. Recuperação

- [ ] Reativar a conta com MFA re-registrado **presencialmente** ou via *Temporary Access Pass*.
- [ ] Monitorar o usuário por 14 dias (watchlist `HighRiskUsers`).

## 5. Lições aprendidas

- [ ] Habilitar **number matching + contexto adicional** (padrão do Authenticator) e avaliar **FIDO2/passkeys**.
- [ ] Campanha de conscientização: "nunca aprove um MFA que você não iniciou — reporte ao SOC".
- [ ] Ajustar `minMfaFailures` e atualizar este playbook.
