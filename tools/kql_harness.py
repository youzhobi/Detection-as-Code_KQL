"""Harness de testes KQL.

Transforma os casos de `tests.yml` em `datatable()` KQL, prefixados à query da
detecção, para execução em um cluster Kusto (Kustainer na CI ou o cluster gratuito
do Azure Data Explorer). Também compara o resultado com o esperado.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .common import Detection

RELATIVE_TIME = re.compile(r"^-(\d+)([smhd])$")
UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
NULL_LITERAL = {
    "datetime": "datetime(null)",
    "long": "long(null)",
    "int": "int(null)",
    "real": "real(null)",
    "bool": "bool(null)",
    "dynamic": "dynamic(null)",
    "string": '""',  # strings em Kusto não são nulos
}


# --------------------------------------------------------------------------- dados
def expand_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Expande linhas com `_repeat: N`, substituindo `{i}` (1..N) em valores string."""
    out: list[dict[str, Any]] = []
    for row in rows or []:
        row = dict(row)
        n = int(row.pop("_repeat", 1))
        for i in range(1, n + 1):
            out.append({k: _subst(v, i) for k, v in row.items()})
    return out


def _subst(value: Any, i: int) -> Any:
    if isinstance(value, str):
        return value.replace("{i}", str(i))
    if isinstance(value, dict):
        return {k: _subst(v, i) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, i) for v in value]
    return value


def resolve_time(value: Any, now: datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    s = str(value).strip()
    if s == "now":
        return now
    m = RELATIVE_TIME.match(s)
    if m:
        return now - timedelta(**{UNITS[m.group(2)]: int(m.group(1))})
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


# --------------------------------------------------------------------------- literais
def kql_literal(value: Any, kql_type: str, now: datetime) -> str:
    if value is None:
        return NULL_LITERAL[kql_type]
    if kql_type == "datetime":
        ts = resolve_time(value, now).astimezone(timezone.utc)
        return f"datetime({ts.strftime('%Y-%m-%dT%H:%M:%S.%fZ')})"
    if kql_type == "string":
        return json.dumps(str(value), ensure_ascii=False)
    if kql_type in ("long", "int"):
        return f"{kql_type}({int(value)})"
    if kql_type == "real":
        return f"real({float(value)})"
    if kql_type == "bool":
        return "true" if bool(value) else "false"
    if kql_type == "dynamic":
        return f"dynamic({json.dumps(value, ensure_ascii=False, default=str)})"
    raise ValueError(f"Tipo KQL não suportado: {kql_type}")


def build_datatable(table: str, schema: dict[str, str], rows: list[dict[str, Any]], now: datetime) -> str:
    cols = ", ".join(f"{c}:{t}" for c, t in schema.items())
    values = []
    for row in rows:
        values.append(", ".join(kql_literal(row.get(c), t, now) for c, t in schema.items()))
    body = ",\n    ".join(values)
    return f"let {table} = datatable({cols}) [\n    {body}\n];"


def build_test_query(det: Detection, case: dict[str, Any], schemas: dict[str, dict[str, str]],
                     now: datetime | None = None) -> str:
    """Query final = datatables fictícias (todas as tabelas da detecção) + query original."""
    now = now or datetime.now(timezone.utc)
    data = case.get("data", {}) or {}
    prelude = []
    for table in det.tables:
        rows = expand_rows(data.get(table, []))
        prelude.append(build_datatable(table, schemas[table], rows, now))
    header = f"// Teste: {det.slug} :: {case.get('name')}\n"
    return header + "\n".join(prelude) + "\n" + det.query


# --------------------------------------------------------------------------- asserções
def _coerce(actual: Any) -> Any:
    if isinstance(actual, str) and actual[:1] in "[{":
        try:
            return json.loads(actual)
        except ValueError:
            return actual
    return actual


def value_matches(actual: Any, expected: Any) -> bool:
    actual = _coerce(actual)
    if isinstance(expected, dict) and set(expected) == {"contains"}:
        return str(expected["contains"]).lower() in json.dumps(actual, ensure_ascii=False).lower() \
            if not isinstance(actual, str) else str(expected["contains"]).lower() in actual.lower()
    if isinstance(expected, list):
        if not isinstance(actual, list):
            return False
        norm = {str(a).lower() for a in actual}
        return all(str(e).lower() in norm for e in expected)
    if isinstance(expected, bool):
        if isinstance(actual, str):
            return actual.lower() == str(expected).lower()
        return actual is expected or actual == expected
    if isinstance(expected, (int, float)):
        try:
            return abs(float(actual) - float(expected)) < 1e-6
        except (TypeError, ValueError):
            return False
    return str(actual) == str(expected)


def row_matches(row: dict[str, Any], expected: dict[str, Any]) -> bool:
    return all(k in row and value_matches(row[k], v) for k, v in expected.items())


def evaluate(rows: list[dict[str, Any]], expect: dict[str, Any]) -> list[str]:
    """Retorna lista de falhas (vazia = passou)."""
    failures: list[str] = []
    if "row_count" in expect and len(rows) != int(expect["row_count"]):
        failures.append(f"row_count esperado={expect['row_count']} obtido={len(rows)}")
    if "min_rows" in expect and len(rows) < int(expect["min_rows"]):
        failures.append(f"min_rows esperado>={expect['min_rows']} obtido={len(rows)}")
    for exp in expect.get("rows_contain", []) or []:
        if not any(row_matches(r, exp) for r in rows):
            failures.append(f"nenhuma linha corresponde a {exp}")
    return failures
