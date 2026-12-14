"""llm-egress-watch JSONL logs: connections actually observed leaving the host.

Each log line is one outbound connection with at least ``t``, ``proto``, ``ip`` and
``port``, plus attribution fields when known (``name`` from DNS, ``container``,
``image``, ``unit``, ``process``, ``comm``, ``exe``, ``script``) and ``skipped`` (identical
connections folded into this line). Private destinations are already dropped by the
recorder. Lines are grouped by (who, destination) into ledger rows of area ``egress``.

When an observed destination matches the target of an existing ledger row, the
observation is added to that row as evidence. If the row said the feature was
switched off, the row is set to enabled and tagged ``contradicted-by-egress``.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

from unplugcheck.importers import MAX_BYTES, ImportError_, ImportResult, file_digest
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import is_local_host
from unplugcheck.readfiles import open_regular

KNOWN = ("ollama", "vllm", "open-webui", "llama", "lm-studio", "litellm", "n8n", "qdrant")
MAX_ROWS = 2000


def _who(rec: dict) -> str:
    for key in ("container", "unit", "process", "comm"):
        v = str(rec.get(key) or "").strip()
        if v:
            v = v.removesuffix(".service").lstrip("/")
            low = v.lower()
            for k in KNOWN:
                if k in low:
                    return "llama.cpp" if k == "llama" else k
            return v[:60]
    return "unknown"


def _files(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(path.glob("*.jsonl"))
    return [path]


def load(path: Path, ledger: Ledger) -> ImportResult:
    files = _files(path)
    if not files:
        raise ImportError_(f"{path}: no .jsonl files")
    res = ImportResult("egress", "llm-egress-watch", "", str(path), file_digest(files))
    groups: dict[tuple[str, str], dict] = {}
    bad = 0
    read = 0
    for f in files:
        with io.TextIOWrapper(open_regular(f), encoding="utf-8", errors="replace") as fh:
            for line in fh:
                read += len(line)
                if read > MAX_BYTES * 4:
                    res.notes.append("log larger than 256 MB: the rest was not read")
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    bad += 1
                    continue
                if not isinstance(rec, dict) or "ip" not in rec or "port" not in rec:
                    bad += 1
                    continue
                dest = str(rec.get("name") or rec["ip"]).lower().rstrip(".")
                if is_local_host(dest):
                    continue
                key = (_who(rec), dest)
                g = groups.setdefault(key, {"count": 0, "ports": set(), "protos": set(), "first": None, "last": None,
                                            "named": bool(rec.get("name")), "images": set()})
                g["count"] += 1 + int(rec.get("skipped") or 0)
                g["ports"].add(int(rec["port"]))
                g["protos"].add(str(rec.get("proto", "")))
                t = str(rec.get("t", ""))
                g["first"] = min(filter(None, [g["first"], t])) if t else g["first"]
                g["last"] = max(filter(None, [g["last"], t])) if t else g["last"]
                if rec.get("image"):
                    g["images"].add(str(rec["image"]))
    if bad:
        res.notes.append(f"{bad} line(s) were not llm-egress-watch records and were skipped")
    if not groups and bad:
        raise ImportError_(f"{path}: no llm-egress-watch records found")
    label = f"llm-egress-watch log {path.name}"
    for (who, dest), g in sorted(groups.items())[:MAX_ROWS]:
        detail = (f"{g['count']} connection(s) from {who} to {dest} ports {','.join(map(str, sorted(g['ports'])))}"
                  f" between {g['first']} and {g['last']}")
        ev = Evidence("observed", label, detail)
        matched = [r for r in ledger.rows if r.area != "egress" and r.target
                   and (dest == r.target.lower() or dest.endswith("." + r.target.lower()))]
        for r in matched:
            r.evidence.append(ev)
            r.tags = sorted(set(r.tags) | {"observed-egress"})
            if r.status == "disabled":
                r.status = "enabled"
                r.tags = sorted(set(r.tags) | {"contradicted-by-egress"})
            elif r.status in ("unknown", "present") and r.area in ("telemetry", "cloud_api"):
                r.status = "enabled"
        ledger.add(Row(id=f"egress:{who}:{dest}", area="egress", component=who, target=dest,
                       description="Outbound connection observed by llm-egress-watch", status="enabled",
                       requirement="unknown", tags=["observed-egress", "external"] + ([] if g["named"] else ["no-dns-name"]),
                       attributes={"connections": g["count"], "ports": sorted(g["ports"]), "protocols": sorted(g["protos"]),
                                   "first_seen": g["first"], "last_seen": g["last"], "images": sorted(g["images"]),
                                   "matches_rows": sorted(r.id for r in matched)},
                       evidence=[ev]))
        res.rows_added += 1
    if len(groups) > MAX_ROWS:
        res.notes.append(f"only the first {MAX_ROWS} destinations were imported")
    return res
