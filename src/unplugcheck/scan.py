"""Run the collectors, resolve controllers and jurisdictions, and apply the rubric."""

from __future__ import annotations

from unplugcheck import __version__
from unplugcheck.collectors import models, runtimes, update_channels
from unplugcheck.hostctx import HostContext
from unplugcheck.jurisdiction import Dataset
from unplugcheck.ledger import Ledger
from unplugcheck.rubric import Rubric, evaluate

SCHEMA_VERSION = "0.1"


def resolve(ledger: Ledger, data: Dataset) -> None:
    for row in ledger.rows:
        if row.area == "model":
            ns = (row.attributes.get("origin_namespaces") or [None])[0] or row.attributes.get("publisher_namespace")
            org = data.org_for_hf_namespace(ns) if ns else None
            row.controller, row.jurisdiction = data.controller(org), data.jurisdiction(org)
            if row.controller:
                row.controller = {**row.controller, "role": "model developer"}
        else:
            row.controller, row.jurisdiction = data.resolve_host(row.target)


def run(ctx: HostContext, rubric: Rubric | None = None, data: Dataset | None = None) -> dict:
    rubric = rubric or Rubric.load()
    data = data or Dataset.load()
    ledger = Ledger()

    found, model_paths = runtimes.collect(ctx, ledger)
    update_channels.collect(ctx, ledger, set(found))
    ollama_env_dirs = [v for r in found.values() for _, v in r.get("OLLAMA_MODELS")]
    model_count = models.collect(ctx, ledger, ollama_env_dirs, model_paths)

    resolve(ledger, data)
    summary = evaluate(ledger, rubric, runtimes_found=bool(found), models_found=model_count)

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
        "limitations": sorted(ledger.limitations),
    }
    return body
