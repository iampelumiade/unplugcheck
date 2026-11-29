"""The dependency ledger: one row per thing a deployment depends on."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

AREAS = ("telemetry", "cloud_api", "update_channel", "model", "hardware", "egress")

# Strongest first. See docs/method.md.
GRADES = ("observed", "configured", "vendor_documented", "declared", "unknown")

REQUIREMENTS = ("runtime_required", "runtime_optional", "update_time", "unknown")

STATUSES = ("enabled", "disabled", "present", "unknown")

_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSW|PASSWD|PWD|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE)", re.I)


def is_secret_name(name: str) -> bool:
    return bool(_SECRET_NAME.search(name or ""))


def grade_rank(grade: str) -> int:
    return GRADES.index(grade)


@dataclass
class Evidence:
    grade: str
    source: str
    detail: str = ""

    def to_dict(self) -> dict:
        return {"grade": self.grade, "source": self.source, "detail": self.detail}


@dataclass
class Row:
    id: str
    area: str
    component: str
    target: str
    description: str
    status: str = "present"
    requirement: str = "unknown"
    tags: list[str] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)
    controller: dict | None = None
    jurisdiction: dict | None = None
    breakers: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.area not in AREAS:
            raise ValueError(f"unknown area {self.area!r}")
        if self.status not in STATUSES:
            raise ValueError(f"unknown status {self.status!r}")
        if self.requirement not in REQUIREMENTS:
            raise ValueError(f"unknown requirement {self.requirement!r}")

    @property
    def grade(self) -> str:
        if not self.evidence:
            return "unknown"
        return min((e.grade for e in self.evidence), key=grade_rank)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "area": self.area,
            "component": self.component,
            "target": self.target,
            "description": self.description,
            "status": self.status,
            "requirement": self.requirement,
            "tags": sorted(set(self.tags)),
            "evidence_grade": self.grade,
            "evidence": sorted((e.to_dict() for e in self.evidence), key=lambda e: (e["grade"], e["source"], e["detail"])),
            "attributes": self.attributes,
            "controller": self.controller,
            "jurisdiction": self.jurisdiction,
            "breakers": sorted(set(self.breakers)),
        }


class Ledger:
    def __init__(self) -> None:
        self._rows: dict[str, Row] = {}
        self.inventory: dict[str, dict] = {}
        self.limitations: set[str] = set()
        self.containers: list = []
        self.imports: list[dict] = []

    def add(self, row: Row) -> Row:
        """Add a row, merging evidence and tags if the same id already exists."""
        existing = self._rows.get(row.id)
        if existing is None:
            self._rows[row.id] = row
            return row
        seen = {(e.grade, e.source, e.detail) for e in existing.evidence}
        for e in row.evidence:
            if (e.grade, e.source, e.detail) not in seen:
                existing.evidence.append(e)
        existing.tags = sorted(set(existing.tags) | set(row.tags))
        if existing.status == "unknown" and row.status != "unknown":
            existing.status = row.status
        if existing.requirement == "unknown" and row.requirement != "unknown":
            existing.requirement = row.requirement
        for k, v in row.attributes.items():
            old = existing.attributes.get(k)
            if isinstance(old, list) and isinstance(v, list):
                try:
                    existing.attributes[k] = sorted(set(old) | set(v))
                except TypeError:  # unhashable items: keep order, drop exact duplicates
                    existing.attributes[k] = old + [x for x in v if x not in old]
            else:
                existing.attributes.setdefault(k, v)
        return existing

    def note_component(self, name: str, how: str, detail: str = "") -> None:
        entry = self.inventory.setdefault(name, {"detected_by": []})
        item = f"{how}: {detail}" if detail else how
        if item not in entry["detected_by"]:
            entry["detected_by"].append(item)
            entry["detected_by"].sort()

    def limit(self, text: str) -> None:
        self.limitations.add(text)

    @property
    def rows(self) -> list[Row]:
        return [self._rows[k] for k in sorted(self._rows)]

    def __len__(self) -> int:
        return len(self._rows)
