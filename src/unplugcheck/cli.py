"""Command-line interface: ``unplugcheck scan``, ``drill``, ``diff`` and ``rubric``."""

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
    s.add_argument("--drill", dest="drills", action="append", default=[], metavar="FILE",
                   help="merge an unplugcheck drill report (unplugcheck-drill.json); assesses UC-B07 and makes L4 "
                        "possible when every runtime found has a passing drill (repeatable)")
    s.add_argument("--baseline", metavar="FILE", help="compare with an earlier unplugcheck JSON report")
    s.add_argument("--fail-on-regression", action="store_true",
                   help="with --baseline: exit with status 4 when the level dropped, a breaker is new or a feature switched back on")
    s.add_argument("--out", metavar="DIR",
                   help="write the report here as JSON, Markdown, HTML, SARIF and CycloneDX (unplugcheck-report.*)")
    s.add_argument("--format", choices=["summary", "markdown", "json", "html", "sarif", "cyclonedx"], default="summary",
                   help="what to print on standard output (default: summary)")
    s.add_argument("--fail-below", choices=LEVELS, metavar="LEVEL",
                   help="exit with status 3 when the level is below LEVEL (for CI); n/a never fails")

    _drill_parser(sub)

    sub.add_parser("rubric", help="print the rubric in use")

    d = sub.add_parser("diff", help="compare two unplugcheck JSON reports")
    d.add_argument("baseline")
    d.add_argument("current")
    d.add_argument("--format", choices=["text", "json"], default="text")
    return p


def _drill_parser(sub) -> None:
    from unplugcheck.drill.result import CONTEXTS, RUNTIMES
    d = sub.add_parser(
        "drill", help="disconnect drill: run the stack's own smoke test with the network denied",
        description="Start the AI stack in a sandbox with no network (an unprivileged Linux namespace, or a Docker "
                    "network namespace with no interfaces but loopback), run its smoke test, and record what breaks. "
                    "Nothing on the host is changed. Only for systems you own or are authorised to test.")
    d.add_argument("--runtime", choices=RUNTIMES, required=True, help="which API the probes speak")
    d.add_argument("--backend", choices=["unshare", "docker"], default="unshare",
                   help="unshare: unprivileged Linux namespaces, the stack is started by --start (default); "
                        "docker: the stack runs from --image in a --network none namespace")
    d.add_argument("--start", metavar="CMD", help="command that starts the stack in the foreground, e.g. 'ollama serve'")
    d.add_argument("--env", action="append", default=[], metavar="NAME=VALUE",
                   help="extra environment for --start (repeatable; only the names are recorded)")
    d.add_argument("--image", help="docker backend: image of the stack (must already be on this machine)")
    d.add_argument("--docker-arg", action="append", default=[], metavar="ARG",
                   help="docker backend: extra 'docker run' arguments such as \"-v ollama:/root/.ollama\" "
                        "(repeatable; networking and privilege options are refused)")
    d.add_argument("--container-cmd", metavar="CMD", help="docker backend: command for the stack container")
    d.add_argument("--probe-image", default="python:3.12-slim",
                   help="docker backend: local Python image for the probe container (default: python:3.12-slim)")
    d.add_argument("--url", help="API base URL inside the sandbox (default: the runtime's usual port on 127.0.0.1)")
    d.add_argument("--model", help="model for the completion probe (default: the first model listed)")
    d.add_argument("--embedding", action="store_true", help="also run the embedding probe")
    d.add_argument("--no-completion", action="store_true", help="skip the completion probe (embedding-only servers)")
    d.add_argument("--embed-model", help="model for the embedding probe (implies --embedding)")
    d.add_argument("--smoke", metavar="CMD", help="your own smoke test, run in the sandbox; exit status 0 = pass")
    d.add_argument("--api-key-env", metavar="NAME",
                   help="name of an environment variable holding the API key (the value is never recorded)")
    d.add_argument("--control", action="store_true",
                   help="also run once with the network allowed, to show whether failures are caused by the network "
                        "(the stack may then contact its vendors as it normally would)")
    d.add_argument("--context", choices=CONTEXTS, default="other",
                   help="'lab' for findings on your own lab hosts, 'smoke-test' for checks of the tool itself")
    d.add_argument("--label", default="", help="short description stored in the report, e.g. 'ollama 0.13 default install'")
    d.add_argument("--ready-timeout", type=float, default=180, help="seconds to wait for the API (default 180)")
    d.add_argument("--probe-timeout", type=float, default=180, help="seconds per probe (default 180)")
    d.add_argument("--out", metavar="DIR", help="write unplugcheck-drill.json here")
    d.add_argument("--format", choices=["summary", "json"], default="summary")


def _drill(args) -> int:
    from unplugcheck.drill import result, runner
    try:
        opts = runner.Options(
            runtime=args.runtime, backend=args.backend, start=runner.split(args.start), url=args.url, model=args.model,
            embed_model=args.embed_model, embedding=args.embedding, no_completion=args.no_completion,
            smoke=args.smoke, api_key_env=args.api_key_env,
            env=runner.parse_env(args.env), image=args.image,
            docker_args=[a for x in args.docker_arg for a in runner.split(x)],
            container_cmd=runner.split(args.container_cmd), probe_image=args.probe_image,
            ready_timeout=args.ready_timeout, probe_timeout=args.probe_timeout, control=args.control,
            context=args.context, label=args.label)
        denied, control, facts = runner.run(opts)
    except (runner.DrillSetupError, ValueError) as exc:
        print(f"unplugcheck drill: {exc}", file=sys.stderr)
        return 2
    body, meta = result.build({**facts, "runtime": opts.runtime, "backend": opts.backend, "context": opts.context,
                               "label": opts.label, "base_url": opts.base_url}, denied, control)
    rep = result.to_report(body, meta)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "unplugcheck-drill.json").write_text(result.to_json(rep), encoding="utf-8")
    if args.format == "json":
        sys.stdout.write(result.to_json(rep))
    else:
        print(result.summary(rep))
        if args.out:
            print(f"  wrote unplugcheck-drill.json to {Path(args.out)}")
    return {"passed": 0, "failed": 5, "inconclusive": 6}[body["verdict"]["result"]]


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
    dr = s.get("drill")
    if dr is not None:
        lines.append("  disconnect drill: " + (", ".join(f"{d['runtime']} {d['result']} ({d['context']})" for d in dr["drills"])
                                               or "no usable drill report")
                     + (f"; not drilled: {', '.join(dr['uncovered_runtimes'])}" if dr["uncovered_runtimes"] else ""))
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

    if args.command == "drill":
        return _drill(args)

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
                      docker=not args.no_docker, imports=list(args.imports),
                      drills=list(args.drills))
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
