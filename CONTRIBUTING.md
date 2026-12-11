# Como Adicionar uma Nova Detecção

Este repositório segue o fluxo **Detection-as-Code**: toda regra entra por Pull Request e precisa passar pela pipeline antes do merge.

## Passo a passo

1. **Crie a pasta** em `detections/` seguindo o padrão `<TECNICA-MITRE>-<slug-kebab-case>`:
   ```text
   detections/T1098.001-entra-app-credentials/
   ├── detection.yml
   ├── query.kql
   ├── scenario.md
   ├── playbook.md
   └── tests.yml
   ```

2. **Preencha `detection.yml`** seguindo o contrato em [schemas/detection.schema.json](schemas/detection.schema.json).
   - Gere um UUID v4 novo para o campo `id`:
     ```bash
     python -c "import uuid; print(uuid.uuid4())"
     ```
   - A técnica no nome da pasta deve estar listada em `mitre.techniques`.

3. **Escreva `query.kql`** comentada e otimizada:
   - Comece com cabeçalho `//` contendo o ID da técnica MITRE.
   - Sempre filtre por janela temporal (`TimeGenerated > ago(...)`).
   - Evite `search *`, `union *` e `take`/`limit` no fim da query.
   - Projete explicitamente as colunas mapeadas em `entity_mappings` e `custom_details`.

4. **Documente `scenario.md` e `playbook.md`**:
   - `scenario.md`: contexto, simulação (100% fictícia), telemetria e lacunas conhecidas.
   - `playbook.md`: fases na ordem **Triagem → Contenção → Erradicação → Recuperação → Lições aprendidas**, com checklists (`- [ ]`) e pelo menos uma query KQL de investigação.

5. **Escreva `tests.yml`** com **pelo menos 1 caso `true_positive` e 1 caso `benign`**:
   - Use apenas e-mails `@contoso-lab.com` e IPs reservados (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` ou RFC 1918).
   - Se usar uma nova tabela Sentinel/Defender, declare seus campos em [schemas/tables.yml](schemas/tables.yml).

6. **Valide e sincronize o catálogo** antes do commit:
   ```bash
   python -m tools.validate --strict
   python -m tools.generate_catalog
   pytest -v
   ```
