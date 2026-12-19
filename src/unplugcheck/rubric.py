"""Apply the published rubric to a ledger. See rubric/v0.yaml and docs/method.md."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources

import yaml

from unplugcheck.ledger import Ledger

ASSESSED_NOW = {"UC-B01", "UC-B02", "UC-B03", "UC-B04", "UC-B05", "UC-B06"}


@dataclass
class Rubric:
    doc: dict

    @classmethod
    def load(cls, text: str | None = None) -> Rubric:
        if text is None:
            text = resources.files("unplugcheck").joinpath("rubric/v0.yaml").read_text(encoding="utf-8")
        return cls(yaml.safe_load(text))

    @property
    def version(self) -> str:
        return str(self.doc["version"])

    @property
    def breakers(self) -> dict:
        return {b["id"]: b for b in self.doc["breakers"]}

    @property
    def levels(self) -> dict:
        return {lv["id"]: lv for lv in self.doc["levels"]}


def _lv(level_id: str) -> int:
    return int(level_id[1:])


def evaluate(ledger: Ledger, rubric: Rubric, runtimes_found: bool, models_found: int,
             drills: list[dict] | None = None, runtime_names: set[str] | None = None) -> dict:
    """Mark rows with the breakers they trigger and compute the weakest-link level."""
    triggered: dict[str, list[str]] = {}

    def hit(bid: str, row_id: str) -> None:
        triggered.setdefault(bid, []).append(row_id)

    for row in ledger.rows:
        tags = set(row.tags)
        if row.area == "cloud_api" and tags & {"ai-api", "mcp-remote"} and "external" in tags:
            row.breakers.append("UC-B02")
            hit("UC-B02", row.id)
        if "vendor-outbound-default" in tags and row.status in ("enabled", "unknown"):
            row.breakers.append("UC-B03")
            hit("UC-B03", row.id)
        if row.area == "model" and "not-found-on-host" not in tags \
                and tags & {"licence-unknown", "origin-unknown", "digest-not-verified"}:
            row.breakers.append("UC-B04")
            hit("UC-B04", row.id)
        if row.area == "update_channel" and "internal-mirror" not in tags and row.status != "disabled" \
                and (row.jurisdiction or {}).get("country") != "local":
            row.breakers.append("UC-B05")
            hit("UC-B05", row.id)

        if row.area == "hardware" and "online-licence-validation" in tags and "local-licence-server" not in tags \
                and row.status != "disabled":
            row.breakers.append("UC-B06")
            hit("UC-B06", row.id)
        if "drill-required" in tags:
            row.breakers.append("UC-B07")
            hit("UC-B07", row.id)

    if runtimes_found and models_found == 0:
        hit("UC-B01", "(no model rows)")

    assessed = runtimes_found or models_found > 0
    breakers = rubric.breakers
    assessed_now = ASSESSED_NOW | ({"UC-B07"} if drills is not None else set())
    not_assessed = sorted(b for b in breakers if b not in assessed_now)
    drill_summary = _drill_summary(drills, runtime_names or set())
    if not assessed:
        level = None
        caps = []
    else:
        level_n = _lv(rubric.doc.get("max_level_without_drill", "L3"))
        if drill_summary and drill_summary["l4_possible"]:
            level_n = _lv(rubric.doc.get("max_level_with_drill", "L4"))
        caps = []
        for bid in sorted(triggered):
            cap = _lv(breakers[bid]["cap"])
            caps.append({"breaker": bid, "cap": breakers[bid]["cap"], "rows": sorted(triggered[bid])})
            level_n = min(level_n, cap)
        level = f"L{level_n}"

    rows = ledger.rows
    grades: dict[str, int] = {}
    countries: dict[str, int] = {}
    known = 0
    for r in rows:
        grades[r.grade] = grades.get(r.grade, 0) + 1
        c = (r.jurisdiction or {}).get("country")
        if c:
            known += 1
        countries[c or "unknown"] = countries.get(c or "unknown", 0) + 1

    return {
        "level": level,
        "level_name": rubric.levels[level]["name"] if level else "not applicable: no AI runtime or model found",
        "rubric_version": rubric.version,
        "caps": caps,
        "not_assessed": [{"breaker": b, "reason": ("no drill report given (scan --drill)" if b == "UC-B07"
                                                   else f"assessed from {breakers[b]['assessed_from']}")}
                         for b in not_assessed],
        "drill": drill_summary,
        "coverage": {
            "rows": len(rows),
            "rows_with_known_jurisdiction": known,
            "by_evidence_grade": dict(sorted(grades.items())),
            "by_jurisdiction": dict(sorted(countries.items())),
        },
    }


def _drill_summary(drills: list[dict] | None, runtime_names: set[str]) -> dict | None:
    """Which runtimes the merged drills cover, and whether L4 is within reach."""
    if drills is None:
        return None
    covered = {d["runtime"] for d in drills}
    uncovered = sorted(runtime_names - covered)
    passed = bool(drills) and all(d["result"] == "passed" for d in drills)
    lab_only = all(d["context"] == "lab" for d in drills)
    return {"drills": sorted(drills, key=lambda d: (d["runtime"], d["drill_hash"])),
            "uncovered_runtimes": uncovered,
            "l4_possible": passed and not uncovered and bool(runtime_names),
            "contexts": sorted({d["context"] for d in drills}),
            "lab_only": lab_only}
