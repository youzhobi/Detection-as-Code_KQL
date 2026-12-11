"""Utilitários compartilhados pelas ferramentas do repositório Detection-as-Code."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = ROOT / "detections"
SCHEMAS_DIR = ROOT / "schemas"
DIST_DIR = ROOT / "dist"

REQUIRED_FILES = ("detection.yml", "query.kql", "playbook.md", "scenario.md", "tests.yml")
FOLDER_PATTERN = re.compile(r"^(T\d{4}(?:\.\d{3})?)-[a-z0-9]+(?:-[a-z0-9]+)*$")


@dataclass
class Detection:
    path: Path
    meta: dict[str, Any] = field(default_factory=dict)
    query: str = ""
    tests: dict[str, Any] = field(default_factory=dict)

    @property
    def slug(self) -> str:
        return self.path.name

    @property
    def folder_technique(self) -> str | None:
        m = FOLDER_PATTERN.match(self.path.name)
        return m.group(1) if m else None

    @property
    def tables(self) -> list[str]:
        out: list[str] = []
        for ds in self.meta.get("data_sources", []) or []:
            for t in ds.get("tables", []) or []:
                if t not in out:
                    out.append(t)
        return out


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_table_schemas() -> dict[str, dict[str, str]]:
    return load_yaml(SCHEMAS_DIR / "tables.yml") or {}


def iter_detection_dirs(base: Path = DETECTIONS_DIR) -> list[Path]:
    return sorted(p for p in base.iterdir() if p.is_dir() and not p.name.startswith((".", "_")))


def _stringify_dates(obj: Any) -> Any:
    """Converte datas lidas pelo PyYAML para strings ISO (compatível com JSON Schema)."""
    if isinstance(obj, datetime):
        return obj.date().isoformat()
    if isinstance(obj, date):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {k: _stringify_dates(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_stringify_dates(v) for v in obj]
    return obj


def load_detection(path: Path) -> Detection:
    det = Detection(path=path)
    if (path / "detection.yml").exists():
        det.meta = _stringify_dates(load_yaml(path / "detection.yml") or {})
    if (path / "query.kql").exists():
        det.query = (path / "query.kql").read_text(encoding="utf-8")
    if (path / "tests.yml").exists():
        det.tests = load_yaml(path / "tests.yml") or {}
    return det


def load_all(base: Path = DETECTIONS_DIR) -> list[Detection]:
    return [load_detection(p) for p in iter_detection_dirs(base)]


def normalize(text: str) -> str:
    """Minúsculas e sem acentos (para checar seções em PT-BR de forma tolerante)."""
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(c for c in nfkd if not unicodedata.combining(c)).lower()
