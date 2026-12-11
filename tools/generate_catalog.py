"""Gera (ou verifica) a tabela de cobertura MITRE ATT&CK no README.md.

Uso:
    python -m tools.generate_catalog          # atualiza README.md no local
    python -m tools.generate_catalog --check  # falha na CI se README.md estiver desatualizado
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .common import DETECTIONS_DIR, ROOT, Detection, load_all

START_MARKER = "<!-- CATALOG:START -->"
END_MARKER = "<!-- CATALOG:END -->"


def render_table(detections: list[Detection]) -> str:
    lines = [
        "| Técnica MITRE | Tática(s) | Regra | Fonte (Tabela) | Severidade | Status | Artefatos |",
        "|---|---|---|---|---|---|---|",
    ]
    for det in detections:
        m = det.meta
        techs = ", ".join(f"`{t}`" for t in m["mitre"]["techniques"])
        tactics = ", ".join(m["mitre"]["tactics"])
        tables = ", ".join(f"`{t}`" for t in det.tables)
        base = f"detections/{det.slug}"
        links = (
            f"[Query]({base}/query.kql) · "
            f"[Cenário]({base}/scenario.md) · "
            f"[Playbook]({base}/playbook.md) · "
            f"[Testes]({base}/tests.yml)"
        )
        lines.append(
            f"| {techs} | {tactics} | {m['name']} | {tables} | `{m['severity']}` | `{m['status']}` | {links} |"
        )
    return "\n".join(lines)


def update_readme(readme_path: Path, detections: list[Detection], check_only: bool = False) -> bool:
    content = readme_path.read_text(encoding="utf-8")
    if START_MARKER not in content or END_MARKER not in content:
        raise RuntimeError(f"Marcadores {START_MARKER} / {END_MARKER} não encontrados em {readme_path}")

    before, rest = content.split(START_MARKER, 1)
    _, after = rest.split(END_MARKER, 1)
    updated = f"{before}{START_MARKER}\n{render_table(detections)}\n{END_MARKER}{after}"

    if content == updated:
        return True
    if check_only:
        return False
    readme_path.write_text(updated, encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", type=Path, default=DETECTIONS_DIR)
    ap.add_argument("--readme", type=Path, default=ROOT / "README.md")
    ap.add_argument("--check", action="store_true", help="Apenas verifica se o catálogo está sincronizado")
    args = ap.parse_args(argv)

    detections = load_all(args.path)
    ok = update_readme(args.readme, detections, check_only=args.check)
    if not ok:
        print("[ERRO] Catálogo no README.md está desatualizado. Rode: python -m tools.generate_catalog")
        return 1
    print(f"OK: catálogo sincronizado ({len(detections)} detecções)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
