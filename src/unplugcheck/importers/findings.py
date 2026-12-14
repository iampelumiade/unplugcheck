"""Hardening findings from Dave (JSON), iscooked (JSON) and any SARIF 2.1.0 log.

These are kept as a separate, clearly attributed section of the report. They do not
change the unplugcheck level: they answer a different question (is it hardened?)
and the source tool's own grade or score is reported as that tool's, not ours.
"""

from __future__ import annotations

import json
from pathlib import Path

from unplugcheck.importers import MAX_BYTES, MAX_FINDINGS, ImportError_, ImportResult, file_digest, scrub
from unplugcheck.readfiles import open_regular

SEVERITIES = ("critical", "high", "medium", "low", "info")


def _load(path: Path) -> dict:
    try:
        with open_regular(path) as fh:
            doc = json.loads(fh.read(MAX_BYTES).decode("utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ImportError_(f"{path}: not readable JSON") from exc
    if not isinstance(doc, dict):
        raise ImportError_(f"{path}: expected a JSON object")
    return doc


def dave(path: Path) -> ImportResult:
    """Dave JSON: {"tool": "dave", "version", "score", "grade", "findings": [{rule_id, severity, title, source, ...}]}."""
    doc = _load(path)
    if doc.get("tool") != "dave" or not isinstance(doc.get("findings"), list):
        raise ImportError_(f"{path}: not a Dave JSON report")
    res = ImportResult("dave", "dave", str(doc.get("version", "")), str(path), file_digest([path]))
    for f in doc["findings"][:MAX_FINDINGS]:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "info")).lower()
        where = str(f.get("source", "")) + (f":{f['line']}" if f.get("line") else "") + (f" [{f['service']}]" if f.get("service") else "")
        res.findings.append({"id": scrub(f.get("rule_id"), 40), "severity": sev if sev in SEVERITIES else "info",
                             "title": scrub(f.get("title")), "location": scrub(where, 200)})
    if "grade" in doc:
        res.notes.append(f"Dave's own grade: {scrub(doc.get('grade'), 5)} ({scrub(doc.get('score'), 8)}/100)")
    if len(doc["findings"]) > MAX_FINDINGS:
        res.notes.append(f"only the first {MAX_FINDINGS} findings were imported")
    return res


_ISC_SEV = {"critical": "critical", "warning": "medium", "unknown": "info"}


def iscooked(path: Path) -> ImportResult:
    """iscooked --json, schema_version 1. Only complete reports are accepted; only problem states are kept."""
    doc = _load(path)
    if doc.get("schema_version") != 1 or not isinstance(doc.get("findings"), list):
        raise ImportError_(f"{path}: not an iscooked schema_version 1 report")
    if doc.get("completed") is not True:
        raise ImportError_(f"{path}: iscooked report is incomplete (completed is not true)")
    scanner = doc.get("scanner") or {}
    res = ImportResult("iscooked", str(scanner.get("name", "iscooked")), str(scanner.get("version", "")), str(path),
                       file_digest([path]))
    for f in doc["findings"]:
        if not isinstance(f, dict):
            continue
        status = str(f.get("status", ""))
        if status not in _ISC_SEV:
            continue
        chk = f.get("check") or {}
        res.findings.append({"id": f"iscooked-{scrub(chk.get('id'), 8)}", "severity": _ISC_SEV[status],
                             "title": scrub(f"{chk.get('title', '')}: {f.get('message', '')}"),
                             "location": "", "source_status": status})
        if len(res.findings) >= MAX_FINDINGS:
            res.notes.append(f"only the first {MAX_FINDINGS} problem findings were imported")
            break
    score = (doc.get("summary") or {}).get("score") or {}
    if "value" in score:
        res.notes.append(f"iscooked's own heuristic score: {scrub(score.get('value'), 8)}/{scrub(score.get('maximum', 100), 8)}"
                         " (higher means more exposed)")
    return res


_SARIF_SEV = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


def sarif(path: Path) -> ImportResult:
    """SARIF 2.1.0: runs[].tool.driver, runs[].results[] (ruleId, level, message.text, locations)."""
    doc = _load(path)
    runs = doc.get("runs")
    if not isinstance(runs, list) or not str(doc.get("version", "")).startswith("2.1"):
        raise ImportError_(f"{path}: not a SARIF 2.1 log")
    tools = []
    res = ImportResult("sarif", "", "", str(path), file_digest([path]))
    for run in runs:
        driver = ((run or {}).get("tool") or {}).get("driver") or {}
        tname = str(driver.get("name", "unknown"))
        tools.append(f"{tname} {driver.get('version', '')}".strip())
        rule_level = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict):
                rule_level[rule.get("id")] = ((rule.get("defaultConfiguration") or {}).get("level"))
        for r in (run or {}).get("results") or []:
            if not isinstance(r, dict):
                continue
            level = r.get("level") or rule_level.get(r.get("ruleId")) or "warning"
            loc = ""
            for location in r.get("locations") or []:
                phys = (location or {}).get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri")
                if uri:
                    line = (phys.get("region") or {}).get("startLine")
                    loc = f"{uri}:{line}" if line else str(uri)
                    break
            res.findings.append({"id": scrub(r.get("ruleId") or "", 60), "severity": _SARIF_SEV.get(level, "medium"),
                                 "title": scrub((r.get("message") or {}).get("text")), "location": scrub(loc, 200),
                                 "source_tool": tname})
            if len(res.findings) >= MAX_FINDINGS:
                break
    res.tool = ", ".join(sorted(set(t.split(" ")[0] for t in tools))) or "unknown"
    res.version = ", ".join(sorted(set(tools)))
    res.kind = "sarif"
    return res
