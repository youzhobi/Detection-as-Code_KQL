"""Executor de testes KQL contra um emulador Kusto (Kustainer) ou cluster ADX.

Uso:
    # Com Kustainer rodando em localhost:8080 (usado na CI com Docker)
    python -m tools.run_kql_tests --endpoint http://localhost:8080 --db NetDefaultDB

    # Sem Docker: gera as queries KQL prontas com datatable() para rodar no Azure Portal / ADX Free
    python -m tools.run_kql_tests --dry-run --dump-dir dist/test-queries
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .common import DETECTIONS_DIR, load_all, load_table_schemas
from .kql_harness import build_test_query, evaluate


class KustoError(RuntimeError):
    """Erro retornado pelo motor Kusto ao executar uma query."""


def execute_kusto_query(endpoint: str, database: str, query: str, timeout: int = 30) -> list[dict[str, Any]]:
    """Envia uma query KQL à API REST v2 do Kusto/Kustainer e retorna as linhas do PrimaryResult."""
    url = f"{endpoint.rstrip('/')}/v2/rest/query"
    payload = json.dumps({"db": database, "csl": query}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            frames = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise KustoError(f"HTTP {exc.code}: {body[:500]}") from exc
    except urllib.error.URLError as exc:
        raise KustoError(f"Falha ao conectar em {url}: {exc.reason}") from exc

    return parse_v2_response(frames)


def parse_v2_response(frames: Any) -> list[dict[str, Any]]:
    """Extrai o PrimaryResult de uma resposta JSON v2 do Kusto."""
    if not isinstance(frames, list):
        raise KustoError(f"Resposta inesperada do Kusto: {str(frames)[:300]}")

    for frame in frames:
        if frame.get("FrameType") == "DataSetCompletion" and frame.get("HasErrors"):
            raise KustoError(f"Erro KQL: {frame.get('OneApiErrors') or frame}")

    for frame in frames:
        if frame.get("FrameType") == "DataTable" and (
            frame.get("TableKind") == "PrimaryResult" or frame.get("TableName") == "PrimaryResult"
        ):
            columns = [c["ColumnName"] for c in frame.get("Columns", [])]
            return [dict(zip(columns, row)) for row in frame.get("Rows", [])]

    raise KustoError("Nenhum PrimaryResult encontrado na resposta do Kusto.")


def run_suite(
    base: Path = DETECTIONS_DIR,
    endpoint: str = "http://localhost:8080",
    database: str = "NetDefaultDB",
    only_slug: str | None = None,
    dry_run: bool = False,
    dump_dir: Path | None = None,
) -> tuple[int, int]:
    """Executa (ou compila em dry-run) todos os casos de teste. Retorna (passaram, falharam)."""
    schemas = load_table_schemas()
    detections = load_all(base)
    if only_slug:
        detections = [d for d in detections if d.slug == only_slug]

    now = datetime.now(timezone.utc)
    passed = failed = 0

    for det in detections:
        cases = (det.tests or {}).get("cases") or []
        print(f"\n==> {det.slug} ({len(cases)} caso(s))")
        for case in cases:
            cname = case["name"]
            ctype = case["type"]
            full_query = build_test_query(det, case, schemas, now=now)

            if dump_dir is not None:
                target = dump_dir / det.slug / f"{cname}.kql"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(full_query, encoding="utf-8")

            if dry_run:
                print(f"  [COMPILADO] {cname} ({ctype})")
                passed += 1
                continue

            try:
                rows = execute_kusto_query(endpoint, database, full_query)
            except KustoError as exc:
                print(f"  [ERRO KQL]  {cname} ({ctype}): {exc}")
                failed += 1
                continue

            failures = evaluate(rows, case.get("expect") or {})
            if failures:
                print(f"  [FALHOU]    {cname} ({ctype})")
                for msg in failures:
                    print(f"              - {msg}")
                failed += 1
            else:
                print(f"  [OK]        {cname} ({ctype}) -> {len(rows)} linha(s)")
                passed += 1

    return passed, failed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", type=Path, default=DETECTIONS_DIR)
    ap.add_argument("--endpoint", default="http://localhost:8080", help="URL do Kustainer/ADX")
    ap.add_argument("--db", default="NetDefaultDB", help="Nome do banco Kusto")
    ap.add_argument("--filter", dest="only_slug", default=None, help="Executa apenas uma detecção (slug da pasta)")
    ap.add_argument("--dry-run", action="store_true", help="Apenas compila os testes sem chamar o Kusto")
    ap.add_argument("--dump-dir", type=Path, default=None, help="Salva as queries KQL compiladas neste diretório")
    args = ap.parse_args(argv)

    passed, failed = run_suite(
        base=args.path,
        endpoint=args.endpoint,
        database=args.db,
        only_slug=args.only_slug,
        dry_run=args.dry_run,
        dump_dir=args.dump_dir,
    )
    mode = "DRY-RUN" if args.dry_run else "KQL TESTS"
    print(f"\n[{mode}] {passed} passou(aram) | {failed} falhou(aram)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
