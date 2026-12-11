# Playbook CSIRT — Atribuição de papel privilegiado no Entra ID (T1098.003)

| Campo | Valor |
|---|---|
| Regra | `Atribuição de papel privilegiado no Entra ID fora do processo aprovado` |
| Severidade | **High** (Tier 0, auto-atribuição ou atribuição direta) · Medium (demais) |
| SLA de triagem | High: 15 min · Medium: 1 h |
| Responsáveis | SOC N2 (triagem) · IR + IAM (contenção/erradicação) · CISO informado se Tier 0 confirmado |

## 1. Triagem

**Objetivo:** confirmar se a atribuição foi autorizada (mudança aprovada) ou maliciosa.

- [ ] Ler `Actor`, `TargetPrincipal`, `RoleName`, `AssignmentType`, `IsSelfAssignment`, `OutsideBusinessHours`.
- [ ] Existe **change/ticket aprovado** (ITSM) para essa atribuição? Confirmar com o gestor do `Actor` **por canal fora de banda** (telefone/Teams de outro dispositivo).
- [ ] O login do `Actor` que originou a mudança é legítimo? (IP, país, dispositivo, risco no Entra ID Protection)

```kql
// Logins do ator nas 24h anteriores e o que mais ele alterou no diretório
let actor = "it.helpdesk@contoso-lab.com";
SigninLogs
| where TimeGenerated > ago(24h) and UserPrincipalName =~ actor
| project TimeGenerated, IPAddress, Country = tostring(LocationDetails.countryOrRegion), AppDisplayName,
          ResultType, RiskLevelDuringSignIn, DeviceDetail, AuthenticationRequirement
| union (
    AuditLogs
    | where TimeGenerated > ago(24h)
    | where tostring(InitiatedBy.user.userPrincipalName) =~ actor
    | project TimeGenerated, OperationName, Result, TargetResources)
| order by TimeGenerated asc
```

- [ ] O `TargetPrincipal` teve atividade administrativa após receber o papel?

| Situação | Classificação | Próximo passo |
|---|---|---|
| Change aprovado, mas fora do processo de IGA | Benign Positive | Fechar + abrir melhoria de processo |
| Sem change / ator não reconhece a ação | True Positive | **Contenção imediata** |

## 2. Contenção

> Tratar como **comprometimento de identidade privilegiada**. Agir rápido, mas preservar evidências (export do AuditLogs antes de alterar objetos).

- [ ] **Remover a atribuição de papel** do `TargetPrincipal` (e a elegibilidade no PIM).
- [ ] **Desabilitar** `Actor` e `TargetPrincipal` e **revogar sessões** (`Revoke-MgUserSignInSession`).
- [ ] Resetar senhas e **remover métodos de autenticação** cadastrados recentemente (atacantes registram MFA próprio).
- [ ] Se Global Admin foi usado: acionar **contas break-glass** e restringir com Conditional Access (bloquear IPs atacantes).

## 3. Erradicação

Revisar tudo o que o atacante pode ter feito com o privilégio (janela: do primeiro login suspeito até a contenção):

- [ ] Novos usuários, convidados (B2B), grupos role-assignable e outras atribuições de papel.
- [ ] **Credenciais adicionadas a App Registrations / Service Principals** (`"Add service principal credentials"`, `"Update application – Certificates and secrets management"`).
- [ ] **Consentimentos OAuth** concedidos (`"Consent to application"`).
- [ ] Alterações de **Conditional Access**, domínios federados (`"Set domain authentication"`) e configurações de MFA.
- [ ] Remover todos os artefatos de persistência encontrados.

## 4. Recuperação

- [ ] Restaurar acessos legítimos via PIM (elegível, com aprovação e MFA) — **nunca atribuição permanente**.
- [ ] Monitorar as contas envolvidas por 30 dias; habilitar *Access Reviews* para papéis privilegiados.

## 5. Lições aprendidas

- [ ] Por que o `Actor` tinha privilégio permanente para atribuir papéis? Aplicar *least privilege* + PIM.
- [ ] Phishing-resistant MFA (FIDO2/Windows Hello) para todos os administradores?
- [ ] Atualizar `approvedActors`, este playbook e os casos de teste.
