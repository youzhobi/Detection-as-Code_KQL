# Cenário simulado — Password Spraying (T1110.003)

> ⚠️ **100% laboratório / dados fictícios.** Tenant `contoso-lab.com`, IPs de documentação (RFC 5737) e usuários inventados. Nenhum dado real foi utilizado.

## Contexto

A empresa fictícia **Contoso Lab** usa Microsoft Entra ID para M365. Um adversário obteve uma lista de e-mails corporativos via OSINT (LinkedIn, vazamentos públicos) e quer acesso inicial sem disparar o *smart lockout*.

## Simulação do ataque (lab)

| Etapa | Ação do adversário | Observável |
|---|---|---|
| 1 | Monta lista com 12 UPNs `userN@contoso-lab.com` | — |
| 2 | Testa **uma** senha sazonal (ex.: `Verao2026!`) em cada conta, 1 tentativa/minuto, a partir de uma VPS (`198.51.100.23`) | `SigninLogs` com `ResultType = 50126` |
| 3 | Usa um cliente de autenticação legada (`Exchange ActiveSync`, UA `python-requests`) para fugir do MFA | `ClientAppUsed`, `UserAgent` anômalos |
| 4 | A conta `user7` usa a senha testada → login bem-sucedido | `ResultType = 0` do mesmo IP |

Em laboratório, a simulação pode ser reproduzida com ferramentas de Red Team (ex.: *MSOLSpray*, *Spray365*) **apenas em tenant de teste próprio e autorizado**. Neste repositório, a telemetria é reproduzida pelos casos em [`tests.yml`](tests.yml).

## Telemetria gerada

```text
TimeGenerated         UserPrincipalName          IPAddress        ResultType  ClientAppUsed
2026-12-11 10:01:00   user1@contoso-lab.com      198.51.100.23    50126       Exchange ActiveSync
2026-12-11 10:02:00   user2@contoso-lab.com      198.51.100.23    50126       Exchange ActiveSync
...                   ...                        ...              ...         ...
2026-12-11 10:12:30   user7@contoso-lab.com      198.51.100.23    0           Exchange ActiveSync
```

## Por que a detecção funciona (e evita falsos positivos)

- **Spraying ≠ brute force:** exigimos muitas contas (`DistinctUsers ≥ 10`) **e** poucas tentativas por conta (`AttemptsPerUser ≤ 3`).
- **Só erros de credencial** (`50126`, `50053`, `50055`) — falhas de MFA, Conditional Access ou dispositivo não entram.
- **Allowlist de egress corporativo** elimina o clássico FP de "troca de senha em massa atrás do NAT".
- **Correlação com sucesso** do mesmo IP eleva a severidade para *High* — o analista sabe na hora que há conta provavelmente comprometida.

## Lacunas conhecidas

- Spraying distribuído (botnet / proxies residenciais, 1 IP por tentativa) não é coberto por esta regra → complementar com agregação por `UserAgent`/ASN ou o alerta nativo *Entra ID Protection – Password Spray*.
