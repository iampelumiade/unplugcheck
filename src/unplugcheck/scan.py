"""Run the collectors, resolve controllers and jurisdictions, and apply the rubric."""

from __future__ import annotations

from pathlib import Path

from unplugcheck import __version__, importers
from unplugcheck.collectors import hardware, mcp, models, runtimes, update_channels
from unplugcheck.drill import result as drill_result
from unplugcheck.hostctx import HostContext
from unplugcheck.importers import cyclonedx, egress, findings
from unplugcheck.jurisdiction import Dataset
from unplugcheck.ledger import Ledger
from unplugcheck.rubric import Rubric, evaluate

SCHEMA_VERSION = "0.3"


def resolve(ledger: Ledger, data: Dataset) -> None:
    for row in ledger.rows:
        if row.attributes.get("org"):
            row.controller, row.jurisdiction = data.controller(row.attributes["org"]), data.jurisdiction(row.attributes["org"])
            if row.controller:
                role = "licence service operator" if "licence-daemon" in row.tags else "hardware or driver vendor"
                row.controller = {**row.controller, "role": role}
            if row.area == "hardware" and "local-licence-server" in row.tags:
                row.controller, row.jurisdiction = data.resolve_host(row.target)
        elif row.area == "model":
            ns = (row.attributes.get("origin_namespaces") or [None])[0] or row.attributes.get("publisher_namespace")
            org = data.org_for_hf_namespace(ns) if ns else None
            row.controller, row.jurisdiction = data.controller(org), data.jurisdiction(org)
            if row.controller:
                row.controller = {**row.controller, "role": "model developer"}
        else:
            row.controller, row.jurisdiction = data.resolve_host(row.target)


def apply_import(ledger: Ledger, spec: str) -> None:
    kind, path = importers.parse_spec(spec)
    try:
        if not path.exists():
            raise importers.ImportError_(f"{path}: file not found")
        kind = kind or importers.detect(path)
        if kind == "egress":
            res = egress.load(path, ledger)
        elif kind == "cyclonedx":
            res = cyclonedx.load(path, ledger)
        else:
            res = getattr(findings, kind)(path)
    except (importers.ImportError_, OSError) as exc:
        ledger.limit(f"import failed: {exc}")
        return
    res.file = path.name  # keep reports free of the operator's directory layout
    ledger.imports.append(res.to_dict())


def run(ctx: HostContext, rubric: Rubric | None = None, data: Dataset | None = None) -> dict:
    rubric = rubric or Rubric.load()
    data = data or Dataset.load()
    ledger = Ledger()

    found, model_paths = runtimes.collect(ctx, ledger)
    update_channels.collect(ctx, ledger, set(found))
    ollama_env_dirs = [v for r in found.values() for _, v in r.get("OLLAMA_MODELS")]
    model_count = models.collect(ctx, ledger, ollama_env_dirs, model_paths)
    hardware.collect(ctx, ledger)
    mcp.collect(ctx, ledger)
    for spec in ctx.imports:
        apply_import(ledger, spec)
    drills = []
    for path in ctx.drills:
        try:
            rep = drill_result.load(Path(path))
        except drill_result.DrillError as exc:
            ledger.limit(f"drill report not used: {exc}")
            continue
        drills.append(drill_result.apply(ledger, rep))

    resolve(ledger, data)
    summary = evaluate(ledger, rubric, runtimes_found=bool(found), models_found=model_count,
                       drills=drills if ctx.drills else None, runtime_names=set(found))

    if not ctx.include_proc:
        ledger.limit("process inspection was turned off (--no-proc)")
    if not ctx.hash_models:
        ledger.limit("model files were not hashed (--hash skip)")
    for path in sorted(ctx.unreadable):
        ledger.limit(f"not readable: {path}")

    body = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "unplugcheck", "version": __version__},
        "rubric_version": rubric.version,
        "dataset_version": data.version,
        "summary": summary,
        "inventory": {k: ledger.inventory[k] for k in sorted(ledger.inventory)},
        "ledger": [r.to_dict() for r in ledger.rows],
        "containers": sorted(({"name": c.name, "image": c.image, "image_id": c.image_id, "running": c.running,
                               "registry": runtimes.image_registry(c.image) if c.image and not c.image.startswith("sha256:") else None,
                               "source": c.source} for c in ledger.containers), key=lambda c: (c["name"], c["image"])),
        "imports": sorted(ledger.imports, key=lambda i: (i["kind"], i["file"], i["sha256"])),
        "limitations": sorted(ledger.limitations),
    }
    return body
