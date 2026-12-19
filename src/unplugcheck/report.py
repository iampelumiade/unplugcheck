"""JSON and Markdown reports with a deterministic hash.

The hash covers the report body only (tool, rubric and dataset versions, summary,
inventory, ledger and limitations). The time of the scan and the host name are kept
in a separate "meta" block outside the hash, so the same evidence always gives the
same hash.
"""

from __future__ import annotations

import hashlib
import json
import platform
from datetime import datetime, timezone

DISCLAIMER = ("This report lists dependencies that unplugcheck found and the evidence for each. It does not certify "
              "that a deployment is sovereign, secure or compliant, and running models locally does not by itself "
              "make anyone sovereign. Levels use the unplugcheck project's own draft rubric, not a standard.")


def canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def report_hash(body: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical(body)).hexdigest()


def build(body: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    return {
        "report_hash": report_hash(body),
        "meta": {"generated_at": now.replace(microsecond=0).isoformat(), "host": platform.node(),
                 "note": "meta is not covered by report_hash"},
        "disclaimer": DISCLAIMER,
        "body": body,
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _cell(text) -> str:
    return str(text if text not in (None, "") else "–").replace("|", "\\|").replace("\n", " ")


def to_markdown(report: dict) -> str:
    b = report["body"]
    s = b["summary"]
    out = ["# unplugcheck report", ""]
    level = s["level"] or "n/a"
    out += [f"**Level: {level} ({s['level_name']})** under rubric v{b['rubric_version']} "
            f"(the project's own draft rubric). Report hash `{report['report_hash']}`.", "",
            f"> {report['disclaimer']}", ""]
    if s["caps"]:
        out += ["## What capped the level", "", "| Breaker | Caps at | Rows |", "|---|---|---|"]
        for c in s["caps"]:
            out.append(f"| {c['breaker']} | {c['cap']} | {_cell(', '.join(c['rows']))} |")
        out.append("")
    if s["not_assessed"]:
        out += ["Not assessed in this version: " + ", ".join(f"{n['breaker']} ({n['reason']})" for n in s["not_assessed"]) + ".", ""]
    dr = s.get("drill")
    if dr is not None:
        out += ["## Disconnect drill", "", "| Runtime | Result | Context | Label | Version | Drill hash |", "|---|---|---|---|---|---|"]
        out += [f"| {_cell(d['runtime'])} | {d['result']} | {d['context']} | {_cell(d['label'])} | {_cell(d['version'])} | "
                f"`{d['drill_hash']}` |" for d in dr["drills"]]
        out.append("")
        if dr["uncovered_runtimes"]:
            out += ["Runtimes found but not drilled: " + ", ".join(dr["uncovered_runtimes"]) + ".", ""]
        if any(d["context"] == "smoke-test" for d in dr["drills"]):
            out += ["**Includes a SMOKE TEST drill, not a lab finding.**", ""]
    cov = s["coverage"]
    out += ["## Coverage", "",
            f"{cov['rows']} ledger rows; {cov['rows_with_known_jurisdiction']} with a known jurisdiction.",
            "Evidence grades: " + (", ".join(f"{k} {v}" for k, v in cov["by_evidence_grade"].items()) or "none") + ".",
            "Jurisdictions: " + (", ".join(f"{k} {v}" for k, v in cov["by_jurisdiction"].items()) or "none") + ".", ""]
    if b["inventory"]:
        out += ["## AI components found", ""]
        for name, info in b["inventory"].items():
            out.append(f"- **{name}**: " + "; ".join(info["detected_by"]))
        out.append("")
    out += ["## Dependency ledger", ""]
    if b["ledger"]:
        out += ["| Area | Component | Target | Status | Evidence | Controller | Jurisdiction | Breakers |",
                "|---|---|---|---|---|---|---|---|"]
        for r in b["ledger"]:
            ctrl = (r["controller"] or {}).get("name")
            jur = (r["jurisdiction"] or {}).get("country") or "unknown"
            out.append(f"| {r['area']} | {_cell(r['component'])} | {_cell(r['target'])} | {r['status']} | "
                       f"{r['evidence_grade']} | {_cell(ctrl or 'unknown')} | {jur} | {_cell(', '.join(r['breakers']))} |")
    else:
        out.append("No dependencies were found in the searched locations.")
    out.append("")
    if b.get("containers"):
        out += ["## Containers", "", "| Name | Image | Registry | Running |", "|---|---|---|---|"]
        for c in b["containers"]:
            out.append(f"| {_cell(c['name'])} | {_cell(c['image'])} | {_cell(c['registry'])} | {_cell(c['running'])} |")
        out.append("")
    for imp in b.get("imports") or []:
        out += [f"## Imported: {_cell(imp['tool'])} ({imp['kind']})", "",
                f"File {_cell(imp['file'])}, `{imp['sha256']}`. Imported findings are the source tool's own; "
                "they do not change the unplugcheck level.", ""]
        out += [f"- {_cell(n)}" for n in imp["notes"]] + ([""] if imp["notes"] else [])
        if imp["findings"]:
            out += ["| Severity | ID | Finding | Location |", "|---|---|---|---|"]
            out += [f"| {f['severity']} | {_cell(f['id'])} | {_cell(f['title'])} | {_cell(f['location'])} |" for f in imp["findings"]]
            out.append("")
    d = report.get("baseline_diff")
    if d:
        out += ["## Change since baseline", "", f"Level {d['level']['before'] or 'n/a'} → {d['level']['after'] or 'n/a'}; "
                + ("**regression**." if d["regression"] else "no regression."), ""]
        for label, key in (("New breakers", "breakers_added"), ("Breakers cleared", "breakers_removed"),
                           ("Rows added", "rows_added"), ("Rows removed", "rows_removed")):
            if d.get(key):
                out.append(f"- {label}: " + ", ".join(f"`{x}`" for x in d[key]))
        for c in d["rows_changed"]:
            out.append(f"- Changed `{c['id']}`: " + "; ".join(f"{k} {_cell(v['before'])} → {_cell(v['after'])}"
                                                             for k, v in c["changes"].items()))
        out.append("")
    if b["limitations"]:
        out += ["## Limitations of this run", ""] + [f"- {_cell(x)}" for x in b["limitations"]] + [""]
    out += [f"Generated {report['meta']['generated_at']} by unplugcheck {b['tool']['version']} "
            f"(dataset v{b['dataset_version']}). Generation time and host name are not covered by the hash.", ""]
    return "\n".join(out)
