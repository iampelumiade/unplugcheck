"""Drill reports: analysis of the runs, the report body and hash, and ledger rows for ``scan --drill``.

A drill report is a separate JSON document (kind ``unplugcheck-drill``) with its own
``report_hash`` over the body, like the scan report. Timings and the host name are kept in
``meta``, outside the hash.
"""

from __future__ import annotations

import json
from pathlib import Path

from unplugcheck import __version__, report
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import is_local_host

DRILL_SCHEMA_VERSION = "0.1"
KIND = "unplugcheck-drill"
CONTEXTS = ("lab", "smoke-test", "other")
RUNTIMES = ("ollama", "llama.cpp", "vllm", "open-webui", "lm-studio", "openai", "custom")
PROBE_ORDER = ("start", "list_models", "completion", "embedding", "smoke")

DISCLAIMER = ("This drill report records what the stack's own smoke test did with the network denied on the "
              "machine named in meta, for the stack version recorded here. A passing drill shows only that these "
              "probes worked offline at the time of the run; it does not certify that a deployment is sovereign, "
              "secure or compliant.")


def _external(names) -> list[str]:
    return sorted({n for n in names if n and not is_local_host(n) and not n.endswith((".in-addr.arpa", ".ip6.arpa"))})


def analyse(runtime: str, denied: dict, control: dict | None) -> dict:
    """Decide the verdict and which hosts each failure points at."""
    from unplugcheck.drill.probes import NET_ERROR  # loaded here so that `scan` never imports the probe code
    if denied.get("aborted"):
        return {"result": "inconclusive", "reason": denied["aborted"], "findings": [], "attempted_hosts": []}
    by_phase: dict[str, set[str]] = {}
    for q in denied.get("dns_queries", []):
        by_phase.setdefault(q["phase"], set()).add(q["name"])
    ctrl = {p["id"]: p["status"] for p in (control or {}).get("probes", [])}
    findings = []
    for p in denied.get("probes", []):
        if p["status"] != "fail":
            continue
        phases = {p["id"]} | ({"startup", "version"} if p["id"] == "start" else set())
        hosts = set().union(*(by_phase.get(ph, set()) for ph in phases))
        hosts |= set(p.get("log_hosts") or [])
        if p["id"] == "start":
            hosts |= set(denied.get("log_hosts") or [])
        hosts_l = _external(hosts)
        net_text = bool(NET_ERROR.search(p.get("detail") or "")) or bool(p.get("log_signs"))
        if p["id"] == "start":
            net_text = net_text or bool(denied.get("log_signs"))
        if control is not None:
            attributed = ctrl.get(p["id"]) == "pass"
            why = ("passed with the network allowed (control run)" if attributed
                   else f"also {ctrl.get(p['id'], 'not run')} with the network allowed (control run)")
        else:
            attributed = bool(hosts_l) or net_text
            why = ("the stack tried to reach " + ", ".join(hosts_l) if hosts_l
                   else "network errors in the output" if net_text else "no sign of a network cause (no control run)")
        if control is not None and hosts_l:
            why += "; the stack asked for " + ", ".join(hosts_l)
        findings.append({"probe": p["id"], "attributed_to_network": attributed, "hosts": hosts_l, "why": why})

    attempted = _external([q["name"] for q in denied.get("dns_queries", [])] + list(denied.get("log_hosts") or [])
                          + [h for p in denied.get("probes", []) for h in (p.get("log_hosts") or [])])
    statuses = {p["id"]: p["status"] for p in denied.get("probes", [])}
    if findings:
        if any(f["attributed_to_network"] for f in findings):
            result, reason = "failed", "at least one probe failed with the network denied, with a network cause shown"
        else:
            result, reason = "inconclusive", "probes failed but a network cause was not shown; run again with --control"
    elif not any(statuses.get(k) == "pass" for k in ("completion", "embedding", "smoke")):
        result, reason = "inconclusive", ("no completion, embedding or smoke command passed, so the drill shows "
                                          "nothing about inference")
    else:
        result, reason = "passed", "every probe that ran passed with the network denied"
    return {"result": result, "reason": reason, "findings": findings, "attempted_hosts": attempted}


def build(opts: dict, denied: dict, control: dict | None) -> tuple[dict, dict]:
    """Return (body, meta) for a drill report."""
    verdict = analyse(opts["runtime"], denied, control)
    breakers = ["UC-B07"] if verdict["result"] == "failed" else []

    def run_view(r: dict) -> dict:
        probes = sorted(r.get("probes", []), key=lambda p: PROBE_ORDER.index(p["id"]) if p["id"] in PROBE_ORDER else 99)
        return {"network": r["network"], "isolation": r.get("isolation", {}), "probes": probes,
                "dns_queries": r.get("dns_queries", []), "log_signs": r.get("log_signs", []),
                "log_hosts": r.get("log_hosts", []), "notes": sorted(r.get("notes", [])),
                "aborted": r.get("aborted")}

    runs = [run_view(denied)] + ([run_view(control)] if control is not None else [])
    body = {
        "schema_version": DRILL_SCHEMA_VERSION,
        "kind": KIND,
        "tool": {"name": "unplugcheck", "version": __version__},
        "context": opts["context"],
        "label": opts.get("label") or "",
        "runtime": opts["runtime"],
        "backend": opts["backend"],
        "stack": {"start": opts.get("start_display"), "image": opts.get("image"), "image_id": opts.get("image_id"),
                  "executable_sha256": opts.get("executable_sha256"), "env_names": sorted(opts.get("env_names") or []),
                  "version": denied.get("version") or (control or {}).get("version"), "base_url": opts["base_url"]},
        "runs": runs,
        "verdict": verdict,
        "breakers": breakers,
        "limitations": sorted(set(opts.get("limitations") or [])),
    }
    meta = {"timings": {r["network"]: r.get("timings", {}) for r in [denied] + ([control] if control else [])}}
    return body, meta


def to_report(body: dict, meta_extra: dict | None = None) -> dict:
    rep = report.build(body)
    rep["disclaimer"] = DISCLAIMER
    rep["meta"].update(meta_extra or {})
    return rep


def to_json(rep: dict) -> str:
    return json.dumps(rep, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def summary(rep: dict) -> str:
    b = rep["body"]
    v = b["verdict"]
    lines = [f"unplugcheck drill ({b['context']}): {b['runtime']} via {b['backend']}: {v['result'].upper()}",
             f"  {v['reason']}"]
    for run in b["runs"]:
        lines.append(f"  network {run['network']}: " + ", ".join(f"{p['id']} {p['status']}" for p in run["probes"])
                     + (f" (aborted: {run['aborted']})" if run.get("aborted") else ""))
    for f in v["findings"]:
        lines.append(f"  {f['probe']} failed: {f['why']}")
    if v["attempted_hosts"]:
        lines.append("  names the stack tried to resolve: " + ", ".join(v["attempted_hosts"]))
    if b["breakers"]:
        lines.append("  triggers " + ", ".join(b["breakers"]) + " when merged with `unplugcheck scan --drill`")
    for lim in b["limitations"]:
        lines.append(f"  limitation: {lim}")
    lines.append(f"  drill hash {rep['report_hash']}")
    if b["context"] == "smoke-test":
        lines.append("  SMOKE TEST, not a lab finding.")
    lines.append("  Not a certification: a passing drill does not make a stack sovereign or compliant.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- scan --drill
class DrillError(ValueError):
    pass


def load(path: Path) -> dict:
    try:
        rep = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DrillError(f"{path.name}: not readable as JSON ({exc})") from exc
    body = rep.get("body") if isinstance(rep, dict) else None
    if not isinstance(body, dict) or body.get("kind") != KIND:
        raise DrillError(f"{path.name}: not an unplugcheck drill report")
    if report.report_hash(body) != rep.get("report_hash"):
        raise DrillError(f"{path.name}: drill hash does not match its body (edited after the run?)")
    return rep


def apply(ledger: Ledger, rep: dict) -> dict:
    """Add the drill's evidence to the ledger and return its entry for summary.drill."""
    b = rep["body"]
    rt = b["runtime"]
    v = b["verdict"]
    src = f"disconnect drill ({b['backend']}, network denied, {b['context']})"
    required_hosts: dict[str, list[str]] = {}
    unidentified: list[str] = []
    for f in v["findings"]:
        if not f["attributed_to_network"]:
            continue
        if not f["hosts"]:
            unidentified.append(f["probe"])
        for h in f["hosts"]:
            required_hosts.setdefault(h, []).append(f["probe"])
    rows_added = []

    def add(target: str, required: bool, probes: list[str]) -> None:
        if required:
            detail = (f"{', '.join(sorted(probes))} failed with the network denied"
                      + (f"; the stack asked for {target}" if target != "(not identified)" else "; no host name was seen"))
        else:
            detail = f"the stack asked for {target} with the network denied; its probes did not depend on it"
        ev = Evidence("observed", src, detail)
        rid = f"egress:drill:{rt}:{target}"
        if target != "(not identified)":
            for r in ledger.rows:
                if r.area != "egress" and r.target and (target == r.target.lower() or target.endswith("." + r.target.lower())):
                    r.evidence.append(ev)
                    r.tags = sorted(set(r.tags) | {"drill-observed"})
                    if r.status == "disabled":
                        r.status = "enabled"
                        r.tags = sorted(set(r.tags) | {"contradicted-by-drill"})
                    if required:
                        r.requirement = "runtime_required"
        ledger.add(Row(id=rid, area="egress", component=rt, target=target,
                       description=("Needed at run time: the stack's own smoke test failed without it" if required
                                    else "Asked for by the stack during the drill, but not needed for the probes"),
                       status="enabled", requirement="runtime_required" if required else "runtime_optional",
                       tags=["drill", "external"] + (["drill-required"] if required else ["drill-attempted"]),
                       attributes={"drill_hash": rep["report_hash"], "probes": sorted(probes)}, evidence=[ev]))
        rows_added.append(rid)

    for h in sorted(required_hosts):
        add(h, True, required_hosts[h])
    if unidentified:
        add("(not identified)", True, unidentified)
    for h in v["attempted_hosts"]:
        if h not in required_hosts:
            add(h, False, [])
    return {"runtime": rt, "result": v["result"], "context": b["context"], "label": b["label"],
            "backend": b["backend"], "version": b["stack"].get("version"), "drill_hash": rep["report_hash"],
            "rows": sorted(rows_added)}
