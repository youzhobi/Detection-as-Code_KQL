# Roteiro de Postagem no LinkedIn

Este arquivo traz **duas opções prontas** de post para divulgar o projeto no LinkedIn (uma mais técnica/storytelling e outra mais direta para carrossel), além de um checklist de prints que aumentam muito o engajamento com recrutadores e líderes de SOC/Blue Team.

---

## Checklist antes de publicar

- [ ] Subir o repositório para o GitHub (público) e confirmar que a aba **Actions** ficou verde ✅ (tanto o job de validação quanto o de testes KQL no Kustainer).
- [ ] Rodar `python -m tools.export_sentinel --out dist` e importar `dist/mitre-attack-layer.json` no [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) para tirar um print da matriz colorida.
- [ ] Tirar **3 a 4 prints limpos** (para montar um carrossel em PDF ou anexar imagens):
  1. **Capa / Arquitetura:** diagrama Detection-as-Code do README.
  2. **Matriz MITRE ATT&CK Navigator:** print do heatmap gerado automaticamente.
  3. **Query KQL + Teste de Falso Positivo:** lado a lado de um trecho de `query.kql` (ex.: `T1059.001` decodificando Base64 com score de risco ou `T1567.002` com baseline de 14 dias) e o `tests.yml`.
  4. **GitHub Actions verde ✅:** mostrando o Kustainer executando os 22 casos de teste automaticamente.
- [ ] Atualizar o campo `author` nos `detection.yml` com seu nome ou `@github` antes do primeiro commit (opcional, mas deixa o portfólio com a sua assinatura).

---

## Opção 1 — Post técnico (formato storytelling)

> **Título/Gancho:**
> Escrever uma query KQL que gera alerta é fácil. Difícil é escrever uma que o SOC confia às 3h da manhã — e provar isso em código.
>
> Nos últimos dias construí um laboratório **Detection-as-Code (DaC)** focado em **Microsoft Sentinel, Defender XDR e Entra ID**, estruturado como um repositório real de Engenharia de Detecção.
>
> Em vez de soltar queries avulsas num README, cada pasta cobre **1 técnica do MITRE ATT&CK** com 5 artefatos integrados:
>
> 1️⃣ **Cenário simulado (`scenario.md`)** — 100% em dados fictícios (RFC 5737 / `contoso-lab.com`), incluindo lacunas conhecidas da detecção.
> 2️⃣ **Query KQL otimizada (`query.kql`)** — pensada para reduzir falsos positivos na raiz (score de risco + decodificação Base64 no PowerShell, baseline individual de 14 dias em exfiltração, correlação temporal em MFA Fatigue e Password Spraying).
> 3️⃣ **Playbook CSIRT (`playbook.md`)** — fluxo acionável de Triagem → Contenção → Erradicação → Recuperação → Lições Aprendidas, com queries prontas de caça/investigação.
> 4️⃣ **Metadados em YAML (`detection.yml`)** — validados por JSON Schema, com mapeamento de entidades e parâmetros de tuning.
> 5️⃣ **Testes automatizados (`tests.yml`)** — casos True Positive **e** Benignos (prova de baixo falso positivo).
>
> ⚙️ **O que a pipeline no GitHub Actions faz a cada Pull Request:**
> • Valida estrutura, JSON Schema, lint KQL, fases obrigatórias do playbook e garante que nenhum IP/e-mail real vazou nos testes.
> • Sobe o emulador oficial do Kusto (**Kustainer**) em container e **executa todas as queries KQL** contra os cenários fictícios.
> • Exporta automaticamente um **ARM Template pronto para Microsoft Sentinel** e um **Layer JSON para o MITRE ATT&CK Navigator**.
>
> 🎯 **Técnicas cobertas nesta v1:**
> • `T1110.003` — Password Spraying no Entra ID (com detecção de comprometimento na janela)
> • `T1059.001` — PowerShell suspeito com score de risco (decodifica `-EncodedCommand`, download cradle, AMSI bypass)
> • `T1098.003` — Atribuição de papel privilegiado no Entra ID fora do processo aprovado / PIM
> • `T1567.002` — Exfiltração para Cloud Storage acima do baseline de 14 dias do usuário
> • `T1621` — MFA Fatigue (Push Bombing) com detecção de aprovação pós-rajada
>
> O projeto é 100% open-source e aberto a feedbacks da comunidade de Blue Team e Detection Engineering!
>
> 🔗 Repositório no GitHub: [COLE_SEU_LINK_AQUI]
>
> Qual técnica do MITRE ATT&CK você incluiria na v2? (Estou pensando em `T1098.001` credenciais em Service Principal e `T1114.003` regras de encaminhamento no Exchange.)
>
> #CyberSecurity #BlueTeam #SOC #DetectionEngineering #DetectionAsCode #KQL #MicrosoftSentinel #MITREATTACK #CloudSecurity #SecOps #InfoSec

---

## Opção 2 — Post direto (ideal para acompanhar Carrossel PDF)

> Montei uma biblioteca **Detection-as-Code em KQL** para **Microsoft Sentinel & Defender XDR**, com testes automatizados em **GitHub Actions + Kustainer** e playbooks CSIRT completos.
>
> O objetivo foi unir teoria de **MITRE ATT&CK** com prática real de **SOC / Detection Engineering**:
> ✅ 5 técnicas de alto impacto (`T1110.003`, `T1059.001`, `T1098.003`, `T1567.002`, `T1621`)
> ✅ Queries KQL otimizadas para baixo falso positivo
> ✅ Casos de teste True Positive + Benignos executados em CI no motor Kusto real
> ✅ Playbooks CSIRT (Triagem → Contenção → Erradicação → Recuperação)
> ✅ Export automático para **ARM Template (Sentinel)** + **MITRE ATT&CK Navigator**
>
> Arraste para ver a arquitetura, os bastidores da pipeline e o mapa de cobertura 👉
>
> 🔗 Link do repositório nos comentários (ou aqui: [COLE_SEU_LINK_AQUI])
>
> #DetectionEngineering #BlueTeam #SOC #KQL #MicrosoftSentinel #AzureSecurity #MITREATTACK #SecOps
