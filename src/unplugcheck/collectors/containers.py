"""Container inventory: which images run on this host and where they come from.

Two read-only sources, in order:

1. Docker's own state files, ``/var/lib/docker/containers/*/config.v2.json``
   (readable by root; works under ``--root`` when the host is mounted into a container).
2. Only when scanning the live host (``--root /``) and those files are not readable:
   ``docker ps`` and ``docker inspect`` against the LOCAL socket, with ``--host`` fixed to
   ``unix:///var/run/docker.sock`` so a remote ``DOCKER_HOST`` or context is never used,
   and a short timeout. This is the only place unplugcheck runs a command.

Environment values are handed to the runtime checks in memory and never written to
the report; only image references, names and states are reported.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Ledger

DOCKER_SOCKET = "unix:///var/run/docker.sock"
TIMEOUT_S = 10
MAX_CONTAINERS = 500


@dataclass
class Container:
    name: str
    image: str
    image_id: str = ""
    running: bool | None = None
    env: dict[str, str] = field(default_factory=dict)
    argv: list[str] = field(default_factory=list)
    source: str = ""


def _env_list(items) -> dict[str, str]:
    env = {}
    for item in items or []:
        if isinstance(item, str) and "=" in item:
            k, v = item.split("=", 1)
            env[k] = v
    return env


def from_state_files(ctx: HostContext, ledger: Ledger) -> list[Container] | None:
    base = ctx.p("/var/lib/docker/containers")
    if not ctx.exists(base):
        return None
    try:
        dirs = sorted(base.iterdir())
    except OSError:
        ledger.limit("docker: /var/lib/docker/containers not readable (run as root for the container inventory)")
        return None
    out = []
    for d in dirs[:MAX_CONTAINERS]:
        text = ctx.read_text(d / "config.v2.json")
        if not text:
            continue
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            continue
        cfg = doc.get("Config") or {}
        out.append(Container(
            name=str(doc.get("Name") or d.name[:12]).lstrip("/"), image=str(cfg.get("Image") or ""),
            image_id=str(doc.get("Image") or ""), running=bool((doc.get("State") or {}).get("Running")),
            env=_env_list(cfg.get("Env")), argv=[str(a) for a in (cfg.get("Cmd") or [])],
            source="/var/lib/docker/containers"))
    return out


Runner = Callable[[list[str]], str]


def _run(argv: list[str]) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}
    res = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT_S, check=True, env=env)  # noqa: S603
    return res.stdout


def from_cli(ledger: Ledger, runner: Runner | None = None) -> list[Container] | None:
    docker = "docker" if runner else shutil.which("docker")
    if not docker:
        return None
    runner = runner or _run
    base = [docker, "--host", DOCKER_SOCKET]
    try:
        ps = runner(base + ["ps", "--all", "--no-trunc", "--format", "{{json .}}"])
    except (OSError, subprocess.SubprocessError) as exc:
        ledger.limit(f"docker: 'docker ps' on the local socket failed ({type(exc).__name__}); container inventory skipped")
        return None
    rows = []
    for line in ps.splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    rows = rows[:MAX_CONTAINERS]
    details: dict[str, dict] = {}
    if rows:
        try:
            out = runner(base + ["inspect", "--format", "{{json .}}"] + [str(r.get("ID")) for r in rows])
            for line in out.splitlines():
                try:
                    d = json.loads(line)
                    details[str(d.get("Id"))] = d
                except json.JSONDecodeError:
                    continue
        except (OSError, subprocess.SubprocessError):
            ledger.limit("docker: 'docker inspect' failed; container environments not checked")
    out_list = []
    for r in rows:
        d = details.get(str(r.get("ID")), {})
        cfg = d.get("Config") or {}
        out_list.append(Container(
            name=str(r.get("Names") or "").split(",")[0], image=str(r.get("Image") or cfg.get("Image") or ""),
            image_id=str(d.get("Image") or ""), running=str(r.get("State", "")).lower() == "running",
            env=_env_list(cfg.get("Env")), argv=[str(a) for a in (cfg.get("Cmd") or [])], source="docker ps (local socket)"))
    return out_list


def inventory(ctx: HostContext, ledger: Ledger) -> list[Container]:
    if not ctx.docker:
        return []
    found = from_state_files(ctx, ledger)
    if found is None and (str(ctx.root) == "/" or ctx.docker_runner is not None):
        found = from_cli(ledger, ctx.docker_runner)
    return found or []
