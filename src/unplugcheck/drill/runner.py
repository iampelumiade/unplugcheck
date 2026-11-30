"""Sandbox backends for the disconnect drill.

``unshare`` (Linux, unprivileged): a new user, network, mount and PID namespace. The stack is
started inside it, so its only interface is a loopback with no route out. ``/etc/resolv.conf``
is replaced inside the mount namespace only, pointing at a logging resolver on 127.0.0.1 that
answers SERVFAIL. When the drill ends, the PID namespace ends and every process started in it
stops. Nothing on the host changes: no firewall rule, no route, no file.

``docker``: a sidecar container with ``--network none`` runs the probes and the logging
resolver; the stack's image is then started with ``--network container:<sidecar>``, so both
share one network namespace that has only loopback. Both containers are removed afterwards.
No image is pulled (``--pull never``).

The optional control run (``--control``) starts the same stack with the network allowed, to
show whether a failure is caused by the network. unplugcheck itself still connects to nothing
outside the sandbox; the stack may, as it normally would.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from unplugcheck.drill import probes
from unplugcheck.ledger import is_secret_name

MARK_RESULT = "UNPLUGCHECK-DRILL-RESULT "
DEFAULT_PORTS = {"ollama": 11434, "llama.cpp": 8080, "vllm": 8000, "open-webui": 8080, "lm-studio": 1234,
                 "openai": 8000, "custom": 8000}
FORBIDDEN_DOCKER_ARGS = ("--network", "--net", "--dns", "--add-host", "-p", "--publish", "-P", "--publish-all",
                         "--privileged", "--cap-add", "--pid", "--ipc", "--userns", "--uts")


class DrillSetupError(RuntimeError):
    pass


@dataclass
class Options:
    runtime: str
    backend: str = "unshare"
    start: list[str] = field(default_factory=list)
    url: str | None = None
    model: str | None = None
    embed_model: str | None = None
    embedding: bool = False
    no_completion: bool = False
    smoke: str | None = None
    api_key_env: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    image: str | None = None
    docker_args: list[str] = field(default_factory=list)
    container_cmd: list[str] = field(default_factory=list)
    probe_image: str = "python:3.12-slim"
    ready_timeout: float = 180
    probe_timeout: float = 180
    control: bool = False
    context: str = "other"
    label: str = ""
    docker_bin: str = "docker"
    unshare_bin: str = "unshare"

    @property
    def base_url(self) -> str:
        return (self.url or f"http://127.0.0.1:{DEFAULT_PORTS.get(self.runtime, 8000)}").rstrip("/")

    def spec(self, network: str) -> dict:
        denied = network == "denied"
        return {"runtime": self.runtime, "base_url": self.base_url, "network": network, "model": self.model,
                "embed_model": self.embed_model, "embedding": self.embedding or bool(self.embed_model),
                "no_completion": self.no_completion,
                "api_key_env": self.api_key_env, "ready_timeout": self.ready_timeout,
                "probe_timeout": self.probe_timeout, "dns_log": denied, "setup_loopback": denied,
                "override_resolver": denied and self.backend == "unshare", "env": self.env}


def display_argv(argv: list[str]) -> list[str]:
    """The start command as recorded in the report: values after secret-looking options are masked."""
    out, mask_next = [], False
    for a in argv:
        if mask_next:
            out.append("[redacted]")
            mask_next = False
            continue
        if a.startswith("-") and "=" in a:
            k, _, _v = a.partition("=")
            out.append(f"{k}=[redacted]" if is_secret_name(k) else a)
            continue
        if a.startswith("-") and is_secret_name(a):
            mask_next = True
        if "/" in a and "://" not in a:  # keep the operator's directory layout out of reports
            a = os.path.basename(a.rstrip("/")) or a
        out.append(probes.redact(a))
    return out


def _sha256_of(cmd: str) -> str | None:
    exe = shutil.which(cmd)
    if not exe:
        return None
    h = hashlib.sha256()
    try:
        with open(exe, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return "sha256:" + h.hexdigest()


def _parse(stdout: str, stderr: str, what: str) -> dict:
    for line in reversed(stdout.splitlines()):
        if line.startswith(MARK_RESULT):
            return json.loads(line[len(MARK_RESULT):])
    tail = probes.redact(" ".join((stderr or "").strip().splitlines()[-3:]))[:400]
    raise DrillSetupError(f"{what} produced no result" + (f": {tail}" if tail else ""))


# --------------------------------------------------------------------------- unshare
UNSHARE_HINT = ("unprivileged user namespaces look disabled on this machine (on Ubuntu 23.10 and later, AppArmor "
                "restricts them by default). Use --backend docker, or see docs/method.md section 7 for the options "
                "that need root.")


def run_unshare(opts: Options, network: str) -> dict:
    spec = {**opts.spec(network), "start": opts.start, "smoke": opts.smoke,
            "wait_ready": False}
    cmd = [sys.executable, probes.__file__, json.dumps(spec)]
    if network == "denied":
        if not shutil.which(opts.unshare_bin):
            raise DrillSetupError("`unshare` (util-linux) was not found; use --backend docker")
        cmd = [opts.unshare_bin, "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "--mount-proc",
               "--kill-child", "--"] + cmd
    timeout = opts.ready_timeout + 6 * opts.probe_timeout + 60
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        raise DrillSetupError(f"the drill did not finish within {int(timeout)} s") from exc
    if network == "denied" and cp.returncode != 0 and MARK_RESULT not in cp.stdout:
        err = cp.stderr or ""
        if "uid_map" in err or "Operation not permitted" in err or "setgroups" in err:
            raise DrillSetupError(UNSHARE_HINT)
    return _parse(cp.stdout, cp.stderr, "the sandboxed run")


# --------------------------------------------------------------------------- docker
def _docker(opts: Options, *args: str, timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run([opts.docker_bin, *args], capture_output=True, text=True, timeout=timeout,
                          stdin=subprocess.DEVNULL)


def check_docker_args(args: list[str]) -> None:
    for a in args:
        if a.split("=", 1)[0] in FORBIDDEN_DOCKER_ARGS:
            raise DrillSetupError(f"--docker-arg {a.split('=', 1)[0]} is not allowed: the drill controls networking "
                                  "and privileges")


def image_id(opts: Options, image: str) -> str | None:
    cp = _docker(opts, "image", "inspect", "--format", "{{.Id}}", image)
    return cp.stdout.strip() or None if cp.returncode == 0 else None


def run_docker(opts: Options, network: str) -> dict:
    if not opts.image:
        raise DrillSetupError("--backend docker needs --image")
    check_docker_args(opts.docker_args)
    if not shutil.which(opts.docker_bin):
        raise DrillSetupError("`docker` was not found")
    for img in (opts.probe_image, opts.image):
        if image_id(opts, img) is None:
            raise DrillSetupError(f"image {img} is not on this machine; pull it before the drill (the drill never pulls)")
    tag = secrets.token_hex(4)
    side, target = f"unplugcheck-drill-{tag}-probe", f"unplugcheck-drill-{tag}-stack"
    denied = network == "denied"
    spec = {**opts.spec(network), "start": None, "smoke": None, "wait_ready": True, "announce": True,
            "external_smoke": bool(opts.smoke)}
    source = Path(probes.__file__).read_text(encoding="utf-8")
    tmp = tempfile.mkdtemp(prefix="unplugcheck-drill-")
    resolv = os.path.join(tmp, "resolv.conf")
    Path(resolv).write_text("# unplugcheck disconnect drill: logging resolver\nnameserver 127.0.0.1\n"
                            "options attempts:1 timeout:1\n", encoding="ascii")
    os.chmod(resolv, 0o644)
    side_cmd = [opts.docker_bin, "run", "--rm", "-i", "--name", side, "--pull", "never",
                "--network", "none" if denied else "bridge", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
                "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp",
                "--entrypoint", "python", opts.probe_image, "-c", source, json.dumps(spec)]
    proc = subprocess.Popen(side_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out_lines: list[str] = []
    err_box: list[str] = []
    threading.Thread(target=lambda: err_box.append(proc.stderr.read()), daemon=True).start()
    started = False
    try:
        for line in proc.stdout:
            out_lines.append(line)
            if line.startswith("UNPLUGCHECK-DRILL-READY") and not started:
                run = [opts.docker_bin, "run", "-d", "--name", target, "--pull", "never",
                       "--network", f"container:{side}"]
                if denied:
                    run += ["-v", f"{resolv}:/etc/resolv.conf:ro"]
                cp = subprocess.run(run + opts.docker_args + [opts.image] + opts.container_cmd,
                                    capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
                started = cp.returncode == 0
                if not started:
                    raise DrillSetupError("could not start the stack container: "
                                          + probes.redact(cp.stderr.strip().splitlines()[-1] if cp.stderr.strip() else "")[:300])
            elif line.startswith("UNPLUGCHECK-DRILL-SMOKE"):
                proc.stdin.write(json.dumps(_docker_smoke(opts, target, tmp)) + "\n")
                proc.stdin.flush()
        proc.wait(30)
        res = _parse("".join(out_lines), "".join(err_box), "the probe container")
        if started:
            logs = os.path.join(tmp, "stack.log")
            cp = _docker(opts, "logs", target, timeout=60)
            Path(logs).write_text(cp.stdout + cp.stderr, encoding="utf-8")
            res["log_signs"], res["log_hosts"] = probes.scan_log(logs)
        return res
    finally:
        if proc.poll() is None:
            proc.kill()
        _docker(opts, "rm", "-f", target, side)
        shutil.rmtree(tmp, ignore_errors=True)


def _docker_smoke(opts: Options, target: str, tmp: str) -> dict:
    log = os.path.join(tmp, "smoke.log")
    try:
        cp = _docker(opts, "exec", target, "sh", "-c", opts.smoke, timeout=opts.probe_timeout)
        Path(log).write_text(cp.stdout + cp.stderr, encoding="utf-8")
        rc, detail = cp.returncode, f"exit status {cp.returncode}"
    except subprocess.TimeoutExpired:
        rc, detail = None, f"timed out after {opts.probe_timeout} s"
    lines, hosts = probes.scan_log(log)
    return {"id": "smoke", "status": "pass" if rc == 0 else "fail", "detail": detail, "http_status": None,
            "log_signs": lines, "log_hosts": hosts}


# --------------------------------------------------------------------------- entry point
def run(opts: Options) -> tuple[dict, dict | None, dict]:
    """Run the drill (and the control run if asked). Returns (denied, control, facts for the report)."""
    host = urlsplit(opts.base_url).hostname or ""
    if host not in ("127.0.0.1", "localhost", "::1") and not host.startswith("127."):
        raise DrillSetupError("--url must point at loopback (127.0.0.1, ::1 or localhost) inside the sandbox")
    if opts.backend == "unshare" and not opts.start and not opts.smoke:
        raise DrillSetupError("the unshare backend starts the stack itself: give --start (and/or --smoke). An already "
                              "running service cannot be cut off without root; see docs/method.md section 7.")
    facts: dict = {"start_display": display_argv(opts.start) if opts.start else None,
                   "env_names": sorted(opts.env), "limitations": []}
    if opts.backend == "unshare":
        facts["executable_sha256"] = _sha256_of(opts.start[0]) if opts.start else None
        fn = run_unshare
    else:
        facts["image"] = opts.image
        facts["image_id"] = image_id(opts, opts.image) if opts.image and shutil.which(opts.docker_bin) else None
        facts["start_display"] = display_argv(opts.container_cmd) if opts.container_cmd else None
        fn = run_docker
    denied = fn(opts, "denied")
    if not (denied.get("isolation") or {}).get("dns_logged"):
        facts["limitations"].append("names asked for were not logged (the logging resolver did not start)")
    if opts.runtime == "open-webui" and not opts.api_key_env:
        facts["limitations"].append("Open WebUI was probed without an API key: only start-up and health were tested")
    if opts.smoke is None and opts.runtime == "custom":
        facts["limitations"].append("custom runtime without --smoke: only start-up was tested")
    control = fn(opts, "allowed") if opts.control else None
    return denied, control, facts


def parse_env(items: list[str]) -> dict[str, str]:
    env = {}
    for it in items:
        k, sep, v = it.partition("=")
        if not sep or not k:
            raise DrillSetupError(f"--env expects NAME=VALUE, got {it.split('=')[0]!r}")
        env[k] = v
    return env


def split(cmd: str | None) -> list[str]:
    return shlex.split(cmd) if cmd else []
