# Cenário simulado — Exfiltração para armazenamento em nuvem (T1567.002)

> ⚠️ **100% laboratório / dados fictícios.** Usuários `@contoso-lab.com`, IPs internos de lab e volumes simulados.

## Contexto

Um colaborador do time comercial da **Contoso Lab** pediu demissão e tem acesso à base de clientes. Na última semana, antes de sair, ele decide copiar propostas e planilhas para uma conta pessoal no **MEGA**. Em paralelo, o time de marketing usa **WeTransfer** diariamente para enviar vídeos à agência — o que torna inviável uma regra "qualquer upload para file sharing".

## Simulação do ataque (lab)

| Etapa | Ação | Observável em `CommonSecurityLog` (proxy) |
|---|---|---|
| 1 | Histórico normal: uploads ocasionais de ~5 MB para Dropbox | `SentBytes ≈ 5 MB`, 1x/dia |
| 2 | Compacta `\\fs01\comercial\clientes` em 3 arquivos de 200 MB | (DeviceFileEvents — fora do escopo) |
| 3 | Faz upload via navegador para `*.userstorage.mega.nz` em 30 min | 3 × `POST` com `SentBytes = 200 MB` |
| 4 (variante) | Conta de DevOps sem histórico envia `backup.tar.gz` para `transfer.sh` via `curl --upload-file` | 1 × `PUT` 150 MB |

Reprodução em lab: proxy **Squid** ou **pfSense** enviando CEF para um Log Analytics Workspace via AMA, e uploads de arquivos aleatórios (`fsutil file createnew dummy.bin 209715200`) para um serviço de teste.

## Telemetria gerada

```text
TimeGenerated     SourceUserName            DestinationHostName                 RequestMethod  SentBytes
-5d               m.costa@contoso-lab.com   www.dropbox.com                     POST           5242880
-30m              m.costa@contoso-lab.com   gfs270n3.userstorage.mega.nz        POST           209715200
-20m              m.costa@contoso-lab.com   gfs270n2.userstorage.mega.nz        POST           209715200
-10m              m.costa@contoso-lab.com   gfs270n1.userstorage.mega.nz        POST           209715200
```

Saída da detecção:

```text
SourceUserName            UploadMB  BaselineHourlyMaxMB  DeviationFactor  AlertSeverity
m.costa@contoso-lab.com   600       5                    120              Medium
```

## Por que a detecção funciona (e evita falsos positivos)

- **Dupla condição:** piso absoluto (`≥ 100 MB/h`) **e** desvio do baseline individual (`> 5×` a maior hora dos últimos 14 dias).
- O time de marketing (250 MB/h diários) **não alerta** com 400 MB, mas alertaria com 1,3 GB.
- **Primeiro uso** de um serviço de file sharing com volume relevante eleva a severidade.
- **Tráfego bloqueado não conta** — o alerta foca em dados que de fato saíram.
- **Domínios sancionados** (tenant corporativo do SharePoint/OneDrive) ficam fora da lista.

## Lacunas conhecidas

- Tráfego **TLS sem inspeção** no proxy pode não reportar `SentBytes` por requisição → depender de logs de sessão do NGFW.
- Exfiltração lenta (abaixo de 100 MB/h por dias) → complementar com agregação diária / UEBA do Sentinel.
- Upload para contas pessoais de serviços **sancionados** (ex.: OneDrive pessoal) exige CASB (Defender for Cloud Apps — tenant restrictions).
