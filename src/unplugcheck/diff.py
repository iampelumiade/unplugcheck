"""Compare two unplugcheck reports (baseline and current).

A regression is: the level went down, a breaker was newly triggered, or a row that
was disabled is now enabled. The diff is kept outside the hashed body, like meta.
"""

from __future__ import annotations

import json
from pathlib import Path

from unplugcheck.readfiles import open_regular

WATCHED = ("status", "requirement", "evidence_grade", "breakers")


def _level_n(level) -> int:
    return -1 if level is None else int(str(level)[1:])


def _rows(rep: dict) -> dict:
    return {r["id"]: r for r in rep["body"]["ledger"]}


def _country(row: dict):
    return (row.get("jurisdiction") or {}).get("country")


def _digests(row: dict) -> list:
    return sorted(f.get("sha256") or "" for f in (row.get("attributes") or {}).get("files") or [])


def compare(before: dict, after: dict) -> dict:
    a, b = _rows(before), _rows(after)
    changed = []
    for rid in sorted(set(a) & set(b)):
        changes = {}
        for k in WATCHED:
            if a[rid].get(k) != b[rid].get(k):
                changes[k] = {"before": a[rid].get(k), "after": b[rid].get(k)}
        if _country(a[rid]) != _country(b[rid]):
            changes["jurisdiction"] = {"before": _country(a[rid]), "after": _country(b[rid])}
        if a[rid]["area"] == "model" and _digests(a[rid]) != _digests(b[rid]):
            changes["sha256"] = {"before": _digests(a[rid]), "after": _digests(b[rid])}
        if changes:
            changed.append({"id": rid, "changes": changes})
    lb, la = before["body"]["summary"]["level"], after["body"]["summary"]["level"]
    caps_b = {c["breaker"] for c in before["body"]["summary"]["caps"]}
    caps_a = {c["breaker"] for c in after["body"]["summary"]["caps"]}
    flipped_on = [c["id"] for c in changed if c["changes"].get("status", {}).get("before") == "disabled"
                  and c["changes"]["status"]["after"] in ("enabled", "unknown")]
    regression = (lb is not None and la is not None and _level_n(la) < _level_n(lb)) or bool(caps_a - caps_b) or bool(flipped_on)
    return {
        "baseline_hash": before["report_hash"], "current_hash": after["report_hash"],
        "level": {"before": lb, "after": la},
        "rows_added": sorted(set(b) - set(a)), "rows_removed": sorted(set(a) - set(b)), "rows_changed": changed,
        "breakers_added": sorted(caps_a - caps_b), "breakers_removed": sorted(caps_b - caps_a),
        "switched_back_on": flipped_on, "regression": regression,
    }


def load_report(path: Path) -> dict:
    with open_regular(path) as fh:
        doc = json.loads(fh.read().decode("utf-8"))
    if not isinstance(doc, dict) or "body" not in doc or "report_hash" not in doc:
        raise ValueError(f"{path}: not an unplugcheck JSON report")
    return doc


def to_text(d: dict) -> str:
    lines = [f"baseline {d['baseline_hash'][:19]}… → current {d['current_hash'][:19]}…",
             f"level: {d['level']['before'] or 'n/a'} → {d['level']['after'] or 'n/a'}"]
    for label, key in (("new breakers", "breakers_added"), ("breakers cleared", "breakers_removed"),
                       ("rows added", "rows_added"), ("rows removed", "rows_removed"), ("switched back on", "switched_back_on")):
        if d.get(key):
            lines.append(f"{label}: " + ", ".join(d[key]))
    for c in d["rows_changed"]:
        lines.append(f"changed {c['id']}: " + "; ".join(f"{k} {v['before']} → {v['after']}" for k, v in c["changes"].items()))
    lines.append("REGRESSION" if d["regression"] else "no regression")
    return "\n".join(lines)
