"""SARIF 2.1.0 export: one result per (ledger row, breaker).

Rules are the rubric's breakers. Levels: a cap at L0 or L1 is ``error``, L2 is
``warning``. Evidence sources that are host paths become physical locations under
the ``HOSTROOT`` base (``file:///``); everything else is a logical location named after
the ledger row. ``partialFingerprints`` use the row id and breaker, so code-scanning
tools can track a result between scans.
"""

from __future__ import annotations

import hashlib
import json

from unplugcheck.rubric import Rubric

INFO_URI = "https://github.com/unplugcheck/unplugcheck"  # placeholder until the public repository exists


def _level(cap: str) -> str:
    return "error" if cap in ("L0", "L1") else "warning"


def render(rep: dict, rubric: Rubric | None = None) -> str:
    rubric = rubric or Rubric.load()
    b = rep["body"]
    breakers = rubric.breakers
    used = sorted({bid for r in b["ledger"] for bid in r["breakers"]} | {c["breaker"] for c in b["summary"]["caps"]})
    rules = [{"id": bid, "name": breakers[bid]["name"],
              "shortDescription": {"text": breakers[bid]["title"]},
              "fullDescription": {"text": breakers[bid]["trigger"]},
              "defaultConfiguration": {"level": _level(breakers[bid]["cap"])},
              "properties": {"cap": breakers[bid]["cap"], "rubric": f"unplugcheck rubric v{rubric.version} (project's own)"}}
             for bid in used if bid in breakers]
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for row in b["ledger"]:
        for bid in row["breakers"]:
            if bid not in breakers:
                continue
            loc: dict = {"logicalLocations": [{"name": row["id"], "kind": "resource"}]}
            path = next((e["source"] for e in row["evidence"] if e["source"].startswith("/")), None)
            if path:
                loc["physicalLocation"] = {"artifactLocation": {"uri": path.lstrip("/").split(":")[0], "uriBaseId": "HOSTROOT"}}
            ctrl = (row["controller"] or {}).get("name") or "unknown controller"
            country = (row["jurisdiction"] or {}).get("country") or "unknown"
            results.append({
                "ruleId": bid, "ruleIndex": index[bid], "level": _level(breakers[bid]["cap"]),
                "message": {"text": f"{row['description']} → {row['target']} ({row['status']}; evidence {row['evidence_grade']}; "
                                    f"{ctrl}, jurisdiction {country}). Caps the level at {breakers[bid]['cap']}."},
                "locations": [loc],
                "partialFingerprints": {"unplugcheckRow/v1": hashlib.sha256(f"{row['id']}|{bid}".encode()).hexdigest()},
                "properties": {"area": row["area"], "status": row["status"], "evidence_grade": row["evidence_grade"],
                               "jurisdiction": country, "tags": row["tags"]},
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "unplugcheck", "version": b["tool"]["version"], "informationUri": INFO_URI,
                                "rules": rules}},
            "originalUriBaseIds": {"HOSTROOT": {"uri": "file:///"}},
            "results": results,
            "properties": {"level": b["summary"]["level"], "report_hash": rep["report_hash"], "disclaimer": rep["disclaimer"]},
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
