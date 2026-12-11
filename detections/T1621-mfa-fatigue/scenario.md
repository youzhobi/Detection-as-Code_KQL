# Cenário simulado — MFA Fatigue / Push Bombing (T1621)

> ⚠️ **100% laboratório / dados fictícios.** Tenant `contoso-lab.com`, IPs RFC 5737, usuários inventados.

## Contexto

A senha de `r.souza@contoso-lab.com` vazou em um *infostealer* (log vendido em mercado underground). O tenant exige MFA por **notificação push simples** (sem number matching). O adversário — imitando o modus operandi de **Lapsus$ / Scattered Spider (Octo Tempest)** — dispara dezenas de pushes de madrugada até a vítima aprovar para "fazer parar".

## Simulação do ataque (lab)

| Etapa | Ação do adversário | Observável em `SigninLogs` |
|---|---|---|
| 1 | Login com usuário + senha válidos a partir de VPS (`198.51.100.88`) | primeiro fator OK |
| 2 | Push enviado ao Authenticator → vítima nega / ignora (8×, 1 por minuto) | `ResultType = 500121`, `Status.additionalDetails = "MFA denied; user declined the authentication"` |
| 3 | (Opcional) Atacante liga/manda mensagem fingindo ser o suporte de TI | — |
| 4 | Vítima aprova o 9º push | `ResultType = 0` do mesmo usuário, após a rajada |

Reprodução em lab: conta de teste em tenant de desenvolvedor com MFA push; fazer logins repetidos e negar no app Authenticator do celular de teste.

## Telemetria gerada

```text
TimeGenerated   UserPrincipalName           IPAddress       ResultType  Status.additionalDetails
-8m             r.souza@contoso-lab.com     198.51.100.88   500121      MFA denied; user declined the authentication
...             ...                         ...             500121      ...
-1m             r.souza@contoso-lab.com     198.51.100.88   500121      MFA denied; user declined the authentication
-20s            r.souza@contoso-lab.com     198.51.100.88   0
```

## Por que a detecção funciona (e evita falsos positivos)

- `500121` só ocorre **depois que a senha foi validada** — é um sinal forte de credencial comprometida.
- **Limiar de rajada** (`≥ 5` em 1h) ignora o usuário que falhou 1–2 vezes por falta de sinal no celular.
- **Correlação temporal**: só conta como aprovação o sucesso **após** o início da rajada (há caso de teste *edge* para isso).
- Severidade dinâmica: *Medium* (senha vazada, MFA segurou) vs. *High* (MFA provavelmente aprovado).

## Lacunas conhecidas

- Pushes **muito espaçados** (1 a cada 15 min durante a noite) podem não atingir o limiar em 1h → regra complementar com janela de 24h e limiar menor.
- A técnica é **mitigada** (não apenas detectada) com *number matching* + contexto geográfico ou MFA phishing-resistant (FIDO2).
