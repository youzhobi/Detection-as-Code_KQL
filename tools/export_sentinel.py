"""Exporta as detecções para artefatos prontos de produção e visualização:
  1. Template ARM do Microsoft Sentinel (Scheduled Analytics Rules)
  2. Layer do MITRE ATT&CK Navigator (v4.5) para visualizar a cobertura do lab

Uso:
    python -m tools.export_sentinel
    python -m tools.export_sentinel --out dist
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .common import DETECTIONS_DIR, DIST_DIR, Detection, load_all

TACTIC_TO_NAVIGATOR = {
    "Reconnaissance": "reconnaissance",
    "ResourceDevelopment": "resource-development",
    "InitialAccess": "initial-access",
    "Execution": "execution",
    "Persistence": "persistence",
    "PrivilegeEscalation": "privilege-escalation",
    "DefenseEvasion": "defense-evasion",
    "CredentialAccess": "credential-access",
    "Discovery": "discovery",
    "LateralMovement": "lateral-movement",
    "Collection": "collection",
    "CommandAndControl": "command-and-control",
    "Exfiltration": "exfiltration",
    "Impact": "impact",
}

STATUS_SCORE = {
    "production": 3,
    "test": 2,
    "experimental": 1,
    "deprecated": 0,
}


def split_techniques(techniques: list[str]) -> tuple[list[str], list[str]]:
    """Separa técnicas base (T1110) e subtécnicas (T1110.003) conforme a API do Sentinel."""
    base: list[str] = []
    subs: list[str] = []
    for tech in techniques:
        root = tech.split(".", 1)[0]
        if root not in base:
            base.append(root)
        if "." in tech and tech not in subs:
            subs.append(tech)
    return base, subs


def detection_to_sentinel_resource(det: Detection) -> dict[str, Any]:
    """Converte uma detecção em recurso Microsoft.SecurityInsights/alertRules (Scheduled)."""
    m = det.meta
    suppression = m.get("suppression") or {}
    techniques, sub_techniques = split_techniques(m["mitre"]["techniques"])

    entity_mappings = [
        {
            "entityType": em["entity_type"],
            "fieldMappings": [
                {"identifier": fm["identifier"], "columnName": fm["column"]}
                for fm in em["field_mappings"]
            ],
        }
        for em in m.get("entity_mappings", [])
    ]

    properties: dict[str, Any] = {
        "displayName": m["name"],
        "description": m["description"],
        "severity": m["severity"],
        "enabled": m["status"] == "production",
        "query": det.query.strip(),
        "queryFrequency": m["query_frequency"],
        "queryPeriod": m["query_period"],
        "triggerOperator": m["trigger_operator"],
        "triggerThreshold": m["trigger_threshold"],
        "suppressionDuration": suppression.get("duration", "PT5H"),
        "suppressionEnabled": bool(suppression.get("enabled", False)),
        "tactics": m["mitre"]["tactics"],
        "techniques": techniques,
        "subTechniques": sub_techniques,
        "entityMappings": entity_mappings,
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {
                "enabled": True,
                "reopenClosedIncident": False,
                "lookbackDuration": "PT5H",
                "matchingMethod": "AllEntities",
            },
        },
    }
    if m.get("custom_details"):
        properties["customDetails"] = m["custom_details"]

    return {
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        "apiVersion": "2023-11-01",
        "name": f"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/{m['id']}')]",
        "kind": "Scheduled",
        "properties": properties,
    }


def build_arm_template(detections: list[Detection]) -> dict[str, Any]:
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {
            "workspaceName": {
                "type": "string",
                "metadata": {
                    "description": "Nome do Log Analytics Workspace onde o Microsoft Sentinel está habilitado."
                },
            }
        },
        "resources": [detection_to_sentinel_resource(d) for d in detections],
    }


def build_attack_navigator_layer(detections: list[Detection]) -> dict[str, Any]:
    """Gera um layer JSON v4.5 compatível com https://mitre-attack.github.io/attack-navigator/."""
    entries: dict[str, dict[str, Any]] = {}
    parents_with_subs: set[str] = set()

    for det in detections:
        m = det.meta
        score = STATUS_SCORE.get(m.get("status", "experimental"), 1)
        comment = f"[{m['status']}] {m['name']} ({det.slug})"
        for tech in m["mitre"]["techniques"]:
            if "." in tech:
                parents_with_subs.add(tech.split(".", 1)[0])
            prev = entries.get(tech)
            if prev:
                prev["score"] = max(prev["score"], score)
                prev["comment"] += f"\n{comment}"
            else:
                entries[tech] = {
                    "techniqueID": tech,
                    "score": score,
                    "enabled": True,
                    "showSubtechniques": False,
                    "comment": comment,
                }

    # Garante que a técnica-pai apareça expandida no Navigator para exibir as subtécnicas verdes
    for parent in sorted(parents_with_subs):
        if parent in entries:
            entries[parent]["showSubtechniques"] = True
        else:
            entries[parent] = {
                "techniqueID": parent,
                "enabled": True,
                "showSubtechniques": True,
            }

    return {
        "name": "Detection-as-Code KQL Lab — Cobertura MITRE ATT&CK",
        "versions": {"attack": "20", "navigator": "5.1.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Layer gerado automaticamente a partir dos arquivos detection.yml do repositório.",
        "sorting": 3,
        "layout": {
            "layout": "side",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
            "aggregateFunction": "max",
            "expandedSubtechniques": "annotated",
        },
        "hideDisabled": False,
        "techniques": list(entries.values()),
        "gradient": {
            "colors": ["#ffe766", "#8ec843", "#2b8a3e"],
            "minValue": 1,
            "maxValue": 3,
        },
        "legendItems": [
            {"label": "Production (score 3)", "color": "#2b8a3e"},
            {"label": "Test (score 2)", "color": "#8ec843"},
            {"label": "Experimental (score 1)", "color": "#ffe766"},
        ],
    }


def export_all(base: Path = DETECTIONS_DIR, out_dir: Path = DIST_DIR) -> tuple[Path, Path]:
    detections = load_all(base)
    out_dir.mkdir(parents=True, exist_ok=True)

    arm_path = out_dir / "sentinel-analytics-rules.json"
    arm_path.write_text(
        json.dumps(build_arm_template(detections), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    nav_path = out_dir / "mitre-attack-layer.json"
    nav_path.write_text(
        json.dumps(build_attack_navigator_layer(detections), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return arm_path, nav_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", type=Path, default=DETECTIONS_DIR)
    ap.add_argument("--out", type=Path, default=DIST_DIR)
    args = ap.parse_args(argv)

    arm_path, nav_path = export_all(args.path, args.out)
    print(f"Exportado: {arm_path}")
    print(f"Exportado: {nav_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
