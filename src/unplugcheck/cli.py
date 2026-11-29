"""Command-line interface: ``unplugcheck scan``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from unplugcheck import __version__, diff, report
from unplugcheck.exporters import cyclonedx, html, sarif
from unplugcheck.hostctx import HostContext
from unplugcheck.rubric import Rubric
from unplugcheck.scan import run

LEVELS = ["L0", "L1", "L2", "L3", "L4"]
OUT_FILES = {"json": "unplugcheck-report.json", "markdown": "unplugcheck-report.md", "html": "unplugcheck-report.html",
             "sarif": "unplugcheck-report.sarif", "cyclonedx": "unplugcheck-report.cdx.json"}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="unplugcheck",
        description="Find what a self-hosted AI stack still depends on, who controls each dependency and "
                    "under which jurisdiction. Read-only, offline, for hosts you own or are authorised to assess.",
    )
    p.add_argument("--version", action="version", version=f"unplugcheck {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="assess this host (read-only, no network access)")
    s.add_argument("--root", default="/", help="filesystem root to assess, e.g. /host when the host is mounted "
                                               "read-only into a container (default: /)")
    s.add_argument("--home", action="append", default=None, metavar="DIR",
                   help="home directory to inspect, relative to --root (repeatable; default: all under /home and /root)")
    s.add_argument("--config", action="append", default=[], metavar="FILE",
                   help="Docker Compose file describing the AI stack (repeatable)")
    s.add_argument("--models", action="append", default=[], metavar="DIR",
                   help="extra folder of model files to inventory (repeatable)")
    s.add_argument("--no-proc", action="store_true", help="do not inspect running processes")
    s.add_argument("--hash", choices=["full", "skip"], default="full",
                   help="compute SHA-256 of model files (default: full; 'skip' is faster but caps the level)")
    s.add_argument("--import", dest="imports", action="append", default=[], metavar="[KIND:]FILE",
                   help="add another tool's output: dave, sarif, iscooked, egress (llm-egress-watch JSONL file or "
                        "directory) or cyclonedx; the kind is detected when omitted (repeatable)")
    s.add_argument("--no-docker", action="store_true", help="do not take a container inventory")
    s.add_argument("--baseline", metavar="FILE", help="compare with an earlier unplugcheck JSON report")
    s.add_argument("--fail-on-regression", action="store_true",
                   help="with --baseline: exit with status 4 when the level dropped, a breaker is new or a feature switched back on")
    s.add_argument("--out", metavar="DIR",
                   help="write the report here as JSON, Markdown, HTML, SARIF and CycloneDX (unplugcheck-report.*)")
    s.add_argument("--format", choices=["summary", "markdown", "json", "html", "sarif", "cyclonedx"], default="summary",
                   help="what to print on standard output (default: summary)")
    s.add_argument("--fail-below", choices=LEVELS, metavar="LEVEL",
                   help="exit with status 3 when the level is below LEVEL (for CI); n/a never fails")

    sub.add_parser("rubric", help="print the rubric in use")

    d = sub.add_parser("diff", help="compare two unplugcheck JSON reports")
    d.add_argument("baseline")
    d.add_argument("current")
    d.add_argument("--format", choices=["text", "json"], default="text")
    return p


def _summary(rep: dict) -> str:
    b = rep["body"]
    s = b["summary"]
    lines = [f"unplugcheck {b['tool']['version']}: level {s['level'] or 'n/a'} ({s['level_name']})"]
    lines.append(f"  rubric v{b['rubric_version']} (project's own draft), dataset v{b['dataset_version']}, "
                 f"{s['coverage']['rows']} ledger rows, {s['coverage']['rows_with_known_jurisdiction']} with known jurisdiction")
    for c in s["caps"]:
        lines.append(f"  capped at {c['cap']} by {c['breaker']}: {', '.join(c['rows'][:4])}"
                     + (f" (+{len(c['rows']) - 4} more)" if len(c["rows"]) > 4 else ""))
    if b["inventory"]:
        lines.append("  AI components: " + ", ".join(b["inventory"]))
    if b.get("containers"):
        lines.append(f"  containers: {len(b['containers'])}")
    for imp in b.get("imports") or []:
        lines.append(f"  imported {imp['kind']} ({imp['tool']}): {len(imp['findings'])} findings, {imp['rows_added']} rows")
    diff_ = rep.get("baseline_diff")
    if diff_:
        lines.append(f"  since baseline: level {diff_['level']['before'] or 'n/a'} → {diff_['level']['after'] or 'n/a'}"
                     + (", REGRESSION" if diff_["regression"] else ", no regression"))
    if b["limitations"]:
        lines.append(f"  limitations: {len(b['limitations'])} (see the report)")
    lines.append(f"  report hash {rep['report_hash']}")
    lines.append("  Not a certification: this lists dependencies found; it does not make a stack sovereign or compliant.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "rubric":
        r = Rubric.load()
        print(f"unplugcheck rubric v{r.version} (the project's own draft rubric, not a standard)")
        for lv in r.doc["levels"]:
            print(f"  {lv['id']} {lv['name']}: {lv['meaning']}")
        for b in r.doc["breakers"]:
            print(f"  {b['id']} caps at {b['cap']}: {b['title']} [{b['assessed_from']}]")
        return 0

    if args.command == "diff":
        try:
            dd = diff.compare(diff.load_report(Path(args.baseline)), diff.load_report(Path(args.current)))
        except (OSError, ValueError) as exc:
            print(f"unplugcheck diff: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(dd, indent=2) if args.format == "json" else diff.to_text(dd))
        return 4 if dd["regression"] else 0

    root = Path(args.root)
    homes = [root / h.lstrip("/") for h in args.home] if args.home else None
    ctx = HostContext(root=root, homes=homes, include_proc=not args.no_proc, hash_models=args.hash == "full",
                      extra_model_dirs=[Path(m) for m in args.models], config_files=[Path(c) for c in args.config],
                      docker=not args.no_docker, imports=list(args.imports))
    body = run(ctx)
    rep = report.build(body)
    if args.baseline:
        try:
            rep["baseline_diff"] = diff.compare(diff.load_report(Path(args.baseline)), rep)
        except (OSError, ValueError) as exc:
            print(f"unplugcheck: baseline not usable: {exc}", file=sys.stderr)
            return 2

    renderers = {"json": report.to_json, "markdown": report.to_markdown, "html": html.render,
                 "sarif": sarif.render, "cyclonedx": cyclonedx.render}
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        for kind, name in OUT_FILES.items():
            (out / name).write_text(renderers[kind](rep), encoding="utf-8")

    if args.format in renderers:
        sys.stdout.write(renderers[args.format](rep))
    else:
        print(_summary(rep))
        if args.out:
            print(f"  wrote {', '.join(OUT_FILES.values())} to {Path(args.out)}")

    level = body["summary"]["level"]
    if args.fail_below and level and LEVELS.index(level) < LEVELS.index(args.fail_below):
        return 3
    if args.fail_on_regression and rep.get("baseline_diff", {}).get("regression"):
        return 4
    return 0
