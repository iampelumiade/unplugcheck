"""Importers: bring other tools' results into an unplugcheck report.

unplugcheck does not re-implement hardening checks or traffic recording. Instead it
reads the output of tools that do, and records each file it read (with its SHA-256)
in the report. Formats were written from each project's public documentation and
output format; no code was copied.

=================  ==========================================  ==========================
Kind               File                                        Goes into
=================  ==========================================  ==========================
``dave``           Dave ``--format json``                      imported findings
``sarif``          any SARIF 2.1.0 log (Dave, others)          imported findings
``iscooked``       iscooked ``--json`` (schema_version 1)      imported findings
``egress``         llm-egress-watch JSONL log (file or dir)    ledger rows (area egress)
``cyclonedx``      CycloneDX 1.4–1.6 JSON (ML-BOM)             ledger model / cloud_api rows
=================  ==========================================  ==========================
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from unplugcheck.readfiles import open_regular

KINDS = ("dave", "sarif", "iscooked", "egress", "cyclonedx")
MAX_FINDINGS = 1000
MAX_BYTES = 64 * 1024 * 1024

_SECRETISH = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|[A-Za-z0-9+_-]{40,})")


class ImportError_(ValueError):
    """A file could not be imported (wrong format or incomplete)."""


def scrub(text, limit: int = 300) -> str:
    """Shorten a message and mask anything that looks like a credential."""
    t = _SECRETISH.sub("[redacted]", str(text or ""))
    t = " ".join(t.split())
    return t if len(t) <= limit else t[: limit - 1] + "…"


@dataclass
class ImportResult:
    kind: str
    tool: str
    version: str
    file: str
    sha256: str
    findings: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    rows_added: int = 0

    def to_dict(self) -> dict:
        sev: dict[str, int] = {}
        for f in self.findings:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        return {"kind": self.kind, "tool": self.tool, "version": self.version, "file": self.file,
                "sha256": self.sha256, "rows_added": self.rows_added, "findings_by_severity": dict(sorted(sev.items())),
                "findings": self.findings, "notes": sorted(self.notes)}


def file_digest(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for p in paths:
        with open_regular(p) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    return "sha256:" + h.hexdigest()


def detect(path: Path) -> str:
    """Guess the kind of a file from its content."""
    if path.is_dir() or path.suffix == ".jsonl":
        return "egress"
    with open_regular(path) as fh:
        head = fh.read(MAX_BYTES)
    text = head.decode("utf-8", "replace").lstrip()
    if text.startswith("{") and "\n{" in text and '"proto"' in text.splitlines()[0]:
        return "egress"
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImportError_(f"{path}: not JSON or JSONL") from exc
    if isinstance(doc, dict):
        if doc.get("bomFormat") == "CycloneDX":
            return "cyclonedx"
        if "runs" in doc and str(doc.get("version", "")).startswith("2.1"):
            return "sarif"
        if doc.get("tool") == "dave" and isinstance(doc.get("findings"), list):
            return "dave"
        if (doc.get("scanner") or {}).get("name") == "iscooked" or ("schema_version" in doc and "coverage" in doc):
            return "iscooked"
    raise ImportError_(f"{path}: format not recognised; prefix it with one of {', '.join(KINDS)}:")


def parse_spec(spec: str) -> tuple[str | None, Path]:
    """'kind:path' or just 'path'."""
    if ":" in spec:
        kind, rest = spec.split(":", 1)
        if kind in KINDS:
            return kind, Path(rest)
    return None, Path(spec)
