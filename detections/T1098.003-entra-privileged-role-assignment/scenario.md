# Cenário simulado — Atribuição de papel privilegiado no Entra ID (T1098.003)

> ⚠️ **100% laboratório / dados fictícios.** Tenant `contoso-lab.com`, contas e IPs (RFC 5737) inventados.

## Contexto

Após um phishing com *AiTM* (roubo de cookie de sessão), o adversário controla a conta `it.helpdesk@contoso-lab.com`, que tem o papel **User Administrator**/**Privileged Role Administrator** atribuído permanentemente (má prática comum). O objetivo é **escalar para Global Administrator** e **criar persistência** que sobreviva ao reset de senha da conta inicial.

## Simulação do ataque (lab)

| Etapa | Ação do adversário | Observável em `AuditLogs` |
|---|---|---|
| 1 | Com o token roubado, acessa o portal Entra a partir de `198.51.100.40` | `SigninLogs` (fora do escopo desta regra) |
| 2 | Atribui **Global Administrator** diretamente (fora do PIM) a `j.silva@contoso-lab.com`, conta já comprometida | `OperationName = "Add member to role"`, `Role.DisplayName = "Global Administrator"` |
| 3 | Persistência discreta: torna-se **elegível permanente** a *Privileged Authentication Administrator* via PIM | `"Add eligible member to role in PIM completed (permanent)"` com ator = alvo |

Reprodução em lab (tenant de desenvolvedor M365 gratuito): `New-MgRoleManagementDirectoryRoleAssignment` (Microsoft Graph PowerShell) com uma conta de teste, ou via portal *Entra ID → Roles and administrators*.

## Telemetria gerada

```text
OperationName                                              Actor                         Target                       Role
Add member to role                                         it.helpdesk@contoso-lab.com   j.silva@contoso-lab.com      Global Administrator
Add eligible member to role in PIM completed (permanent)   adm.backup@contoso-lab.com    adm.backup@contoso-lab.com   Privileged Authentication Administrator
```

Trecho do JSON real de `TargetResources` (o nome do papel vem entre aspas escapadas):

```json
[{ "type": "User", "userPrincipalName": "j.silva@contoso-lab.com",
   "modifiedProperties": [{ "displayName": "Role.DisplayName", "oldValue": null, "newValue": "\"Global Administrator\"" }] }]
```

## Por que a detecção funciona (e evita falsos positivos)

- **Somente papéis privilegiados** (Tier 0 e Tier 1) — atribuições de papéis de leitura não alertam.
- **Ativações de PIM são excluídas**: o uso normal de um papel elegível (com MFA/aprovação/justificativa) não é incidente.
- **Automação de IGA aprovada** fica em allowlist — atribuições "pelo processo" não geram ruído.
- **Parsing robusto**: o papel e o principal-alvo são extraídos tanto de `modifiedProperties` quanto do `TargetResource` do tipo `Role`, cobrindo atribuições diretas e via PIM.
- **Contexto para priorização**: `IsSelfAssignment`, `AssignmentType` (direta fora do PIM = alto risco) e `OutsideBusinessHours`.

## Lacunas conhecidas

- Atribuição de papéis via **grupos role-assignable** (adicionar membro ao grupo) → complementar com regra para `"Add member to group"` em grupos com `isAssignableToRole = true`.
- Papéis de **Azure RBAC** (Owner/User Access Administrator em subscriptions) são registrados em `AzureActivity`, não em `AuditLogs`.
