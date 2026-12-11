"""Validador estrutural do repositório Detection-as-Code.

Uso:
    python -m tools.validate            # valida todas as detecções
    python -m tools.validate --strict   # warnings também quebram o build

Checagens:
  * Estrutura de pastas/arquivos obrigatórios e nome da pasta = técnica MITRE
  * detection.yml contra o JSON Schema (schemas/detection.schema.json)
  * Unicidade de id/nome, coerência de datas e de técnica da pasta
  * Lint da query KQL (cabeçalho, filtro de tempo, tabelas, parênteses, colunas mapeadas)
  * Playbook com as fases do CSIRT e scenario com as seções obrigatórias
  * tests.yml: esquema dos casos, colunas válidas, TP + benigno obrigatórios
  * Guarda de dados fictícios: e-mails/IPs dos testes devem ser de laboratório
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from .common import (DETECTIONS_DIR, REQUIRED_FILES, SCHEMAS_DIR, Detection, iter_detection_dirs,
                     load_detection, load_table_schemas, normalize)
from .kql_harness import expand_rows

PLAYBOOK_PHASES = ("triagem", "contencao", "erradicacao", "recuperacao", "licoes aprendidas")
SCENARIO_SECTIONS = ("contexto", "simulacao", "telemetria")
CASE_TYPES = {"true_positive", "benign", "edge_case"}
FICTITIOUS_EMAIL_DOMAINS = ("contoso-lab.com",)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LAB_NETWORKS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",      # RFC 5737 (documentação)
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",          # RFC 1918 (lab interno)
    "127.0.0.0/8",
)]
SENTINEL_QUERY_MAX = 10_000
FORBIDDEN_KQL = {
    r"\bsearch\s+\*": "`search *` varre todas as tabelas (custo/performance)",
    r"\bunion\s+\*": "`union *` varre todas as tabelas (custo/performance)",
    r"\|\s*(take|limit)\s+\d+\s*$": "`take/limit` no final trunca alertas silenciosamente",
}


class Report:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"[ERRO] {where}: {msg}")

    def warn(self, where: str, msg: str) -> None:
        self.warnings.append(f"[AVISO] {where}: {msg}")


# --------------------------------------------------------------------------- KQL lint
def strip_kql_comments_and_strings(query: str) -> str:
    """Remove comentários e literais de string, preservando o resto (para contar parênteses)."""
    out, i, n = [], 0, len(query)
    while i < n:
        c = query[i]
        if query.startswith("//", i):
            while i < n and query[i] != "\n":
                i += 1
            continue
        if c in "@" and i + 1 < n and query[i + 1] in "\"'":
            q = query[i + 1]
            i += 2
            while i < n:
                if query[i] == q and i + 1 < n and query[i + 1] == q:  # aspas dobradas em verbatim
                    i += 2
                    continue
                if query[i] == q:
                    break
                i += 1
            i += 1
            out.append('""')
            continue
        if c in "\"'":
            q = c
            i += 1
            while i < n and query[i] != q:
                i += 2 if query[i] == "\\" else 1
            i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)


def lint_kql(det: Detection, known_tables: set[str], rep: Report) -> None:
    where = f"{det.slug}/query.kql"
    q = det.query
    if not q.strip():
        rep.error(where, "query vazia")
        return
    lines = q.strip().splitlines()
    if not lines[0].lstrip().startswith("//"):
        rep.error(where, "a query deve começar com um cabeçalho de comentários (//)")
    header = "\n".join(l for l in lines[:15] if l.lstrip().startswith("//"))
    for tech in det.meta.get("mitre", {}).get("techniques", []):
        if tech not in header:
            rep.error(where, f"cabeçalho não menciona a técnica {tech}")
    comment_lines = sum(1 for l in lines if l.lstrip().startswith("//") or "//" in l)
    if comment_lines / max(len(lines), 1) < 0.15:
        rep.warn(where, "query pouco comentada (<15% das linhas com comentários)")

    code = strip_kql_comments_and_strings(q)
    if "ago(" not in code and "between" not in code:
        rep.error(where, "sem filtro de tempo (use TimeGenerated > ago(...))")
    for pattern, msg in FORBIDDEN_KQL.items():
        if re.search(pattern, code, re.IGNORECASE | re.MULTILINE):
            rep.error(where, msg)
    for open_c, close_c in ("()", "[]", "{}"):
        if code.count(open_c) != code.count(close_c):
            rep.error(where, f"'{open_c}' e '{close_c}' desbalanceados "
                             f"({code.count(open_c)} vs {code.count(close_c)})")
    if len(q) > SENTINEL_QUERY_MAX:
        rep.error(where, f"query com {len(q)} caracteres excede o limite do Sentinel ({SENTINEL_QUERY_MAX})")

    used = {t for t in known_tables if re.search(rf"\b{re.escape(t)}\b", code)}
    declared = set(det.tables)
    for t in declared - used:
        rep.error(where, f"tabela declarada em data_sources mas não usada: {t}")
    for t in used - declared:
        rep.error(where, f"tabela usada mas não declarada em data_sources: {t}")

    # Colunas referenciadas em entity_mappings / custom_details precisam existir na query
    columns: set[str] = set()
    for em in det.meta.get("entity_mappings", []) or []:
        columns.update(fm["column"] for fm in em.get("field_mappings", []))
    columns.update((det.meta.get("custom_details") or {}).values())
    for col in sorted(columns):
        if not re.search(rf"\b{re.escape(col)}\b", code):
            rep.error(where, f"coluna '{col}' (entity_mappings/custom_details) não aparece na query")
    # Linhas finais: o resultado precisa ser projetado explicitamente
    if not re.search(r"\|\s*project\b", code):
        rep.warn(where, "sem `project` explícito: alertas podem trazer colunas desnecessárias")


# --------------------------------------------------------------------------- Markdown
def headings(md: str) -> list[str]:
    return [normalize(l.lstrip("#").strip()) for l in md.splitlines() if l.startswith("#")]


def check_markdown(det: Detection, rep: Report) -> None:
    pb_path = det.path / "playbook.md"
    if pb_path.exists():
        md = pb_path.read_text(encoding="utf-8")
        hs = headings(md)
        positions = []
        for phase in PLAYBOOK_PHASES:
            idx = next((i for i, h in enumerate(hs) if phase in h), None)
            if idx is None:
                rep.error(f"{det.slug}/playbook.md", f"fase obrigatória ausente: '{phase}'")
            else:
                positions.append(idx)
        if positions != sorted(positions):
            rep.error(f"{det.slug}/playbook.md", "fases fora de ordem (triagem → contenção → erradicação → ...)")
        if "```kql" not in md:
            rep.warn(f"{det.slug}/playbook.md", "sem query KQL de investigação (bloco ```kql)")
        if "- [ ]" not in md:
            rep.warn(f"{det.slug}/playbook.md", "sem checklist acionável (- [ ])")
    sc_path = det.path / "scenario.md"
    if sc_path.exists():
        md = sc_path.read_text(encoding="utf-8")
        hs = headings(md)
        for sec in SCENARIO_SECTIONS:
            if not any(sec in h for h in hs):
                rep.error(f"{det.slug}/scenario.md", f"seção obrigatória ausente: '{sec}'")
        if "ficticio" not in normalize(md):
            rep.error(f"{det.slug}/scenario.md", "falta o aviso de que os dados são fictícios")


# --------------------------------------------------------------------------- testes
def iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from iter_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from iter_strings(v)


def check_fictitious(where: str, rows: list[dict[str, Any]], rep: Report) -> None:
    for s in {s for r in rows for s in iter_strings(r)}:
        for m in EMAIL_RE.finditer(s):
            if not m.group(1).lower().endswith(FICTITIOUS_EMAIL_DOMAINS):
                rep.error(where, f"e-mail fora do domínio de laboratório: {m.group(0)}")
        for ip in IPV4_RE.findall(s):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(addr in net for net in LAB_NETWORKS):
                rep.error(where, f"IP não reservado para documentação/lab: {ip} (use RFC 5737/1918)")


def check_tests(det: Detection, schemas: dict[str, dict[str, str]], rep: Report) -> None:
    where = f"{det.slug}/tests.yml"
    cases = det.tests.get("cases") if isinstance(det.tests, dict) else None
    if not cases:
        rep.error(where, "nenhum caso em `cases`")
        return
    names = Counter(c.get("name") for c in cases)
    for name, cnt in names.items():
        if cnt > 1:
            rep.error(where, f"nome de caso duplicado: {name}")
    has_tp = has_benign = False
    for case in cases:
        cw = f"{where}::{case.get('name', '?')}"
        for key in ("name", "type", "description", "data", "expect"):
            if key not in case:
                rep.error(cw, f"campo obrigatório ausente: {key}")
        ctype = case.get("type")
        if ctype not in CASE_TYPES:
            rep.error(cw, f"type inválido '{ctype}' (use {sorted(CASE_TYPES)})")
        expect = case.get("expect") or {}
        if not any(k in expect for k in ("row_count", "min_rows")):
            rep.error(cw, "expect precisa de row_count ou min_rows")
        rc = expect.get("row_count", expect.get("min_rows"))
        if ctype == "true_positive":
            if isinstance(rc, int) and rc >= 1:
                has_tp = True
            else:
                rep.error(cw, "true_positive deve esperar ao menos 1 linha")
        if ctype == "benign":
            if expect.get("row_count") == 0:
                has_benign = True
            else:
                rep.error(cw, "benign deve esperar row_count: 0")
        for table, rows in (case.get("data") or {}).items():
            if table not in det.tables:
                rep.error(cw, f"tabela '{table}' não declarada em data_sources")
                continue
            if table not in schemas:
                rep.error(cw, f"tabela '{table}' sem esquema em schemas/tables.yml")
                continue
            expanded = expand_rows(rows)
            if not expanded:
                rep.error(cw, f"tabela '{table}' sem linhas")
            for row in expanded:
                unknown = set(row) - set(schemas[table])
                if unknown:
                    rep.error(cw, f"colunas inexistentes em {table}: {sorted(unknown)}")
                    break
            check_fictitious(cw, expanded, rep)
    if not has_tp:
        rep.error(where, "é obrigatório ao menos 1 caso true_positive")
    if not has_benign:
        rep.error(where, "é obrigatório ao menos 1 caso benign (prova de baixo falso positivo)")


# --------------------------------------------------------------------------- orquestração
def validate(base: Path = DETECTIONS_DIR) -> Report:
    rep = Report()
    schema = json.loads((SCHEMAS_DIR / "detection.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    table_schemas = load_table_schemas()
    known_tables = set(table_schemas) | {
        "SecurityEvent", "OfficeActivity", "AzureActivity", "DeviceNetworkEvents", "DeviceFileEvents",
        "DeviceEvents", "DeviceRegistryEvents", "DeviceLogonEvents", "AADNonInteractiveUserSignInLogs",
        "CloudAppEvents", "EmailEvents", "IdentityInfo", "Syslog",
    }
    ids: Counter[str] = Counter()
    names: Counter[str] = Counter()

    dirs = iter_detection_dirs(base)
    if not dirs:
        rep.error("detections", "nenhuma detecção encontrada")
    for d in dirs:
        det = load_detection(d)
        if not det.folder_technique:
            rep.error(d.name, "nome da pasta deve seguir <TÉCNICA>-<slug-kebab-case>, ex.: T1110.003-password-spraying")
        missing = [f for f in REQUIRED_FILES if not (d / f).exists()]
        for f in missing:
            rep.error(d.name, f"arquivo obrigatório ausente: {f}")
        if "detection.yml" in missing:
            continue

        for err in sorted(validator.iter_errors(det.meta), key=lambda e: list(e.path)):
            loc = "/".join(str(p) for p in err.path) or "<raiz>"
            rep.error(f"{d.name}/detection.yml", f"{loc}: {err.message}")
        ids[str(det.meta.get("id"))] += 1
        names[str(det.meta.get("name"))] += 1

        techniques = det.meta.get("mitre", {}).get("techniques", [])
        if det.folder_technique and det.folder_technique not in techniques:
            rep.error(f"{d.name}/detection.yml", f"técnica da pasta ({det.folder_technique}) não está em mitre.techniques")
        if str(det.meta.get("modified", "")) < str(det.meta.get("created", "")):
            rep.error(f"{d.name}/detection.yml", "modified anterior a created")
        for t in det.tables:
            if t not in table_schemas:
                rep.warn(f"{d.name}/detection.yml", f"tabela {t} sem esquema de teste em schemas/tables.yml")

        if "query.kql" not in missing:
            lint_kql(det, known_tables, rep)
        check_markdown(det, rep)
        if "tests.yml" not in missing:
            check_tests(det, table_schemas, rep)

    for value, cnt in ids.items():
        if cnt > 1:
            rep.error("detections", f"id duplicado: {value}")
    for value, cnt in names.items():
        if cnt > 1:
            rep.error("detections", f"nome duplicado: {value}")
    return rep


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", type=Path, default=DETECTIONS_DIR)
    ap.add_argument("--strict", action="store_true", help="avisos também falham o build")
    args = ap.parse_args(argv)

    rep = validate(args.path)
    for line in rep.warnings + rep.errors:
        print(line)
    total = len(iter_detection_dirs(args.path))
    failed = bool(rep.errors) or (args.strict and bool(rep.warnings))
    status = "FALHOU" if failed else "OK"
    print(f"\n{status}: {total} detecções | {len(rep.errors)} erro(s) | {len(rep.warnings)} aviso(s)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
