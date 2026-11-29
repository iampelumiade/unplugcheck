"""Detect local AI runtimes and the outbound features their configuration leaves on.

Covered in v0.1: Ollama, vLLM, llama.cpp, LM Studio and Open WebUI. Evidence comes
from running processes (command line and, where readable, environment), systemd
units, user configuration files and Docker Compose files passed with --config.
Secret values are never recorded: only variable names and credential-free URLs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from unplugcheck.hostctx import HostContext, Process
from unplugcheck.ledger import Evidence, Ledger, Row, is_secret_name
from unplugcheck.netutil import find_urls, host_of, is_local_host, safe_url

SRC_VLLM_ENVS = "https://raw.githubusercontent.com/vllm-project/vllm/main/vllm/envs.py"
SRC_VLLM_DOCS = "https://docs.vllm.ai/en/latest/usage/usage_stats/"
SRC_HF_ENV = "https://huggingface.co/docs/huggingface_hub/package_reference/environment_variables"
SRC_OLLAMA_FAQ = "https://docs.ollama.com/faq"
SRC_OLLAMA_UPDATER = "https://raw.githubusercontent.com/ollama/ollama/main/app/updater/updater.go"
SRC_OWUI_ENV = "https://raw.githubusercontent.com/open-webui/open-webui/main/backend/open_webui/env.py"
SRC_OWUI_MAIN = "https://raw.githubusercontent.com/open-webui/open-webui/main/backend/open_webui/main.py"
SRC_LMS_PRIVACY = "https://lmstudio.ai/app-privacy"
SRC_LLAMACPP_ARGS = "https://github.com/ggml-org/llama.cpp/tree/master/tools/server"

TRUTHY = {"1", "true", "yes", "on", "t", "y"}
AI_VAR_HINTS = ("OPENAI", "ANTHROPIC", "GEMINI", "GOOGLE", "MISTRAL", "COHERE", "DEEPSEEK", "OLLAMA", "EMBEDDING",
                "RERANK", "LLM", "MODEL", "INFERENCE", "API_BASE", "BASE_URL", "TTS", "STT", "WHISPER", "IMAGE")

RUNTIME_IMAGES = {
    "ollama": ("ollama/ollama",),
    "vllm": ("vllm/vllm-openai", "vllm-openai"),
    "open-webui": ("open-webui/open-webui", "open-webui"),
    "llama.cpp": ("ggml-org/llama.cpp", "ggerganov/llama.cpp"),
}


@dataclass
class EnvSource:
    label: str
    env: dict[str, str]


@dataclass
class Runtime:
    name: str
    env_sources: list[EnvSource] = field(default_factory=list)
    unreadable_env: bool = False
    argvs: list[list[str]] = field(default_factory=list)

    def get(self, key: str) -> list[tuple[str, str]]:
        return [(s.label, s.env[key]) for s in self.env_sources if key in s.env]


# ---------------------------------------------------------------------------
def _match_process(p: Process) -> str | None:
    exe = p.exe.lower()
    cmd = p.cmdline.lower()
    first = " ".join(p.argv[:3]).lower()
    if exe.startswith("ollama"):
        return "ollama"
    if "vllm.entrypoints" in cmd or exe == "vllm" or " vllm " in f" {first} " or "/vllm " in first:
        return "vllm"
    if exe in {"llama-server", "llama-cli", "llama-cpp-server"} or "llama_cpp.server" in cmd:
        return "llama.cpp"
    if exe in {"lm studio", "lm-studio", "lms"} or "lm studio" in cmd or "lm-studio" in cmd:
        return "lm-studio"
    if "open-webui" in first or "open_webui" in cmd:
        return "open-webui"
    return None


def _parse_systemd_env(text: str) -> tuple[dict[str, str], list[str]]:
    env: dict[str, str] = {}
    env_files: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Environment="):
            body = line[len("Environment="):]
            for part in _split_systemd_words(body):
                if "=" in part:
                    k, v = part.split("=", 1)
                    env[k] = v
        elif line.startswith("EnvironmentFile="):
            env_files.append(line.split("=", 1)[1].lstrip("-"))
    return env, env_files


def _split_systemd_words(body: str) -> list[str]:
    out, cur, quote = [], "", None
    for ch in body:
        if quote:
            if ch == quote:
                quote = None
            else:
                cur += ch
        elif ch in "\"'":
            quote = ch
        elif ch.isspace():
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        out.append(cur)
    return out


def _parse_env_file(text: str) -> dict[str, str]:
    env = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:]
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip("'\"")
    return env


def _runtime_for_image(image: str) -> str | None:
    img = image.lower()
    for rt, needles in RUNTIME_IMAGES.items():
        if any(n in img for n in needles):
            return rt
    return None


def image_registry(image: str) -> str:
    """Registry host for an image reference, following Docker's defaulting rules."""
    first = image.split("/", 1)[0]
    if "/" in image and ("." in first or ":" in first or first == "localhost"):
        return first.lower()
    return "docker.io"


# ---------------------------------------------------------------------------
def discover(ctx: HostContext, ledger: Ledger) -> dict[str, Runtime]:
    runtimes: dict[str, Runtime] = {}

    def rt(name: str) -> Runtime:
        return runtimes.setdefault(name, Runtime(name))

    # 1. processes
    for p in ctx.processes():
        name = _match_process(p)
        if not name:
            continue
        r = rt(name)
        r.argvs.append(p.argv)
        ledger.note_component(name, "running process", p.exe)
        if p.env is None:
            r.unreadable_env = True
        else:
            r.env_sources.append(EnvSource("process environment", p.env))

    # 2. Ollama systemd unit and drop-ins
    unit_dir = ctx.p("/etc/systemd/system")
    unit_files = [unit_dir / "ollama.service"] + ctx.glob(unit_dir / "ollama.service.d", "*.conf")
    for uf in unit_files:
        text = ctx.read_text(uf)
        if text is None:
            continue
        env, env_files = _parse_systemd_env(text)
        r = rt("ollama")
        ledger.note_component("ollama", "systemd unit", ctx.display(uf))
        r.env_sources.append(EnvSource(ctx.display(uf), env))
        for ef in env_files:
            et = ctx.read_text(ctx.p(ef))
            if et is not None:
                r.env_sources.append(EnvSource(ctx.display(ctx.p(ef)), _parse_env_file(et)))

    # 3. Ollama, LM Studio and Open WebUI install footprints in home directories
    for home in [*(ctx.homes or []), ctx.p("/usr/share/ollama")]:
        if ctx.exists(home / ".ollama"):
            rt("ollama")
            ledger.note_component("ollama", "data directory", ctx.display(home / ".ollama"))
        for d in (".lmstudio", ".cache/lm-studio"):
            if ctx.exists(home / d):
                rt("lm-studio")
                ledger.note_component("lm-studio", "data directory", ctx.display(home / d))
    if ctx.exists(ctx.p("/Applications/Ollama.app")):
        rt("ollama")
        ledger.note_component("ollama", "desktop app", "/Applications/Ollama.app")
    if ctx.exists(ctx.p("/Applications/LM Studio.app")):
        rt("lm-studio")
        ledger.note_component("lm-studio", "desktop app", "/Applications/LM Studio.app")

    # 4. Docker Compose files given with --config
    for cf in ctx.config_files:
        _read_compose(ctx, ledger, Path(cf), rt)

    return runtimes


def _read_compose(ctx: HostContext, ledger: Ledger, path: Path, rt) -> None:
    text = ctx.read_text(path)
    if text is None:
        ledger.limit(f"config file not readable: {path}")
        return
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        ledger.limit(f"config file is not valid YAML: {path}")
        return
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        ledger.limit(f"no Compose services found in {path}")
        return
    for svc_name, svc in sorted(services.items()):
        if not isinstance(svc, dict):
            continue
        image = str(svc.get("image") or "")
        if image:
            reg = image_registry(image)
            ledger.add(Row(
                id=f"update_channel:containers:{reg}", area="update_channel", component="containers", target=reg,
                description="Container registry that images in use are pulled from",
                status="present", requirement="update_time", tags=["container-registry"],
                evidence=[Evidence("configured", f"{path.name}: service {svc_name}", f"image {image}")],
            ))
        name = _runtime_for_image(image)
        if not name:
            continue
        env: dict[str, str] = {}
        raw_env = svc.get("environment") or {}
        if isinstance(raw_env, list):
            for item in raw_env:
                if isinstance(item, str) and "=" in item:
                    k, v = item.split("=", 1)
                    env[k] = v
        elif isinstance(raw_env, dict):
            env.update({str(k): "" if v is None else str(v) for k, v in raw_env.items()})
        env_files = svc.get("env_file") or []
        if isinstance(env_files, (str, dict)):
            env_files = [env_files]
        for ef in env_files:
            ef_path = ef.get("path") if isinstance(ef, dict) else ef
            if not ef_path:
                continue
            et = ctx.read_text(path.parent / ef_path)
            if et is not None:
                for k, v in _parse_env_file(et).items():
                    env.setdefault(k, v)
        r = rt(name)
        r.env_sources.append(EnvSource(f"{path.name}: service {svc_name}", env))
        cmd = svc.get("command")
        if isinstance(cmd, str):
            r.argvs.append(cmd.split())
        elif isinstance(cmd, list):
            r.argvs.append([str(c) for c in cmd])
        ledger.note_component(name, "compose service", f"{path.name}: {svc_name} ({image})")


# ---------------------------------------------------------------------------
def _switch(r: Runtime, keys: list[str], is_off) -> tuple[str, list[Evidence]]:
    """Decide whether an outbound feature is switched off.

    Returns (status, evidence). status is 'disabled' when any source turns it
    off, 'enabled' when sources were read and none did, 'unknown' when no
    configuration could be read.
    """
    ev: list[Evidence] = []
    for key in keys:
        for label, value in r.get(key):
            if is_off(key, value):
                ev.append(Evidence("configured", label, f"{key}={value}"))
    if ev:
        return "disabled", ev
    if r.env_sources:
        labels = ", ".join(sorted({s.label for s in r.env_sources}))
        grade = "observed" if all(s.label == "process environment" for s in r.env_sources) else "configured"
        return "enabled", [Evidence(grade, labels, f"none of {', '.join(keys)} switches it off")]
    return "unknown", []


def _truthy(_k: str, v: str) -> bool:
    return v.strip().lower() in TRUTHY


def _eq1(_k: str, v: str) -> bool:
    return v.strip() == "1"


def assess(ctx: HostContext, ledger: Ledger, runtimes: dict[str, Runtime]) -> list[str]:
    """Add ledger rows for each runtime. Returns extra model file paths named on command lines."""
    model_paths: list[str] = []
    for name in sorted(runtimes):
        r = runtimes[name]
        if r.unreadable_env and not r.env_sources:
            ledger.limit(f"{name}: process environment not readable; run as the same user or as root, "
                         "or pass the Compose file with --config")
        if name == "ollama":
            _ollama(ctx, ledger, r)
        elif name == "vllm":
            _vllm(ctx, ledger, r)
        elif name == "open-webui":
            _open_webui(ledger, r)
            _hf_telemetry(ledger, r)
        elif name == "lm-studio":
            _lm_studio(ledger, r)
        elif name == "llama.cpp":
            model_paths += _llama_cpp(ledger, r)
        _endpoints(ledger, r)
    return model_paths


def _row_with_status(ledger: Ledger, *, rid, area, component, target, description, status, ev, default_src,
                     requirement="runtime_optional", tags=(), extra=()):
    evidence = list(ev) + list(extra)
    if status == "enabled":
        evidence.append(Evidence("vendor_documented", default_src, "on by default"))
    ledger.add(Row(id=rid, area=area, component=component, target=target, description=description,
                   status=status, requirement=requirement, tags=list(tags), evidence=evidence))


def _ollama(ctx: HostContext, ledger: Ledger, r: Runtime) -> None:
    status, ev = _switch(r, ["OLLAMA_NO_CLOUD"], _truthy)
    for home in [*(ctx.homes or []), ctx.p("/usr/share/ollama")]:
        sj = home / ".ollama" / "server.json"
        text = ctx.read_text(sj)
        if text:
            try:
                if json.loads(text).get("disable_ollama_cloud") is True:
                    status = "disabled"
                    ev.append(Evidence("configured", ctx.display(sj), "disable_ollama_cloud=true"))
            except (json.JSONDecodeError, AttributeError):
                ledger.limit(f"could not parse {ctx.display(sj)}")
    if status == "unknown" and not r.unreadable_env:
        # installed but no service config or environment found: vendor default applies
        status = "enabled"
        ev = [Evidence("observed", "install footprint", "no OLLAMA_NO_CLOUD or server.json setting found")]
    _row_with_status(ledger, rid="cloud_api:ollama:ollama.com", area="cloud_api", component="ollama",
                     target="ollama.com", status=status, ev=ev, default_src=SRC_OLLAMA_FAQ,
                     description="Ollama cloud features (cloud-hosted models and web search)",
                     tags=["vendor-outbound-default"])
    if ctx.exists(ctx.p("/Applications/Ollama.app")):
        ledger.add(Row(id="telemetry:ollama:ollama.com/api/update", area="telemetry", component="ollama",
                       target="ollama.com", description="Desktop app update check (sends OS, architecture and app version)",
                       status="enabled", requirement="runtime_optional", tags=["vendor-outbound-default", "update-check"],
                       evidence=[Evidence("observed", "/Applications/Ollama.app", "desktop app installed"),
                                 Evidence("vendor_documented", SRC_OLLAMA_UPDATER, "hourly check against /api/update")]))


def _vllm(ctx: HostContext, ledger: Ledger, r: Runtime) -> None:
    status, ev = _switch(r, ["VLLM_NO_USAGE_STATS", "VLLM_DO_NOT_TRACK", "DO_NOT_TRACK"], _eq1)
    for home in ctx.homes or []:
        f = home / ".config" / "vllm" / "do_not_track"
        if ctx.exists(f):
            status = "disabled"
            ev.append(Evidence("observed", ctx.display(f), "do_not_track file present"))
    servers = [v for _, v in r.get("VLLM_USAGE_STATS_SERVER")]
    target = host_of(servers[0]) if servers else "stats.vllm.ai"
    _row_with_status(ledger, rid=f"telemetry:vllm:{target}", area="telemetry", component="vllm", target=target,
                     status=status, ev=ev, default_src=SRC_VLLM_ENVS,
                     description="vLLM usage statistics (hardware, model architecture, selected settings)",
                     tags=["vendor-outbound-default"])
    _hf_telemetry(ledger, r)
    # model named as a Hub repository id rather than a local path
    offline = any(_truthy(k, v) for k in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE") for _, v in r.get(k))
    for argv in r.argvs:
        model = _vllm_model_arg(argv)
        if model and "/" in model and not model.startswith(("/", ".", "~")):
            endpoint = (r.get("HF_ENDPOINT") or [("", "https://huggingface.co")])[0][1]
            host = host_of(endpoint) or "huggingface.co"
            ledger.add(Row(id=f"update_channel:vllm:{host}", area="update_channel", component="vllm", target=host,
                           description="Model weights resolved from a Hub repository id at start-up",
                           status="disabled" if offline else "enabled", requirement="update_time",
                           tags=["model-hub"], attributes={"model_ids": [model]},
                           evidence=[Evidence("configured", "vLLM command line", f"model {model}")]))


def _vllm_model_arg(argv: list[str]) -> str | None:
    for i, a in enumerate(argv):
        if a == "serve" and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
            return argv[i + 1]
        # "-m" is not used: it is usually python's "-m module" switch
        if a == "--model" and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith("--model="):
            return a.split("=", 1)[1]
    return None


def _hf_telemetry(ledger: Ledger, r: Runtime) -> None:
    status, ev = _switch(r, ["HF_HUB_DISABLE_TELEMETRY", "HF_HUB_OFFLINE", "DO_NOT_TRACK"], _truthy)
    endpoint = (r.get("HF_ENDPOINT") or [("", "https://huggingface.co")])[0][1]
    host = host_of(endpoint) or "huggingface.co"
    _row_with_status(ledger, rid=f"telemetry:{r.name}:huggingface_hub", area="telemetry", component=r.name,
                     target=host, status=status, ev=ev, default_src=SRC_HF_ENV,
                     description="huggingface_hub library telemetry (sent by some library calls)",
                     tags=["vendor-outbound-default", "library"])


def _open_webui(ledger: Ledger, r: Runtime) -> None:
    def off(k: str, v: str) -> bool:
        v = v.strip().lower()
        return (k == "OFFLINE_MODE" and v == "true") or (k == "ENABLE_VERSION_UPDATE_CHECK" and v != "true")

    status, ev = _switch(r, ["OFFLINE_MODE", "ENABLE_VERSION_UPDATE_CHECK"], off)
    _row_with_status(ledger, rid="telemetry:open-webui:api.github.com", area="telemetry", component="open-webui",
                     target="api.github.com", status=status, ev=ev, default_src=SRC_OWUI_ENV,
                     description="Open WebUI version check against the GitHub releases API",
                     tags=["vendor-outbound-default", "update-check"],
                     extra=[Evidence("vendor_documented", SRC_OWUI_MAIN, "requests releases/latest")])


def _lm_studio(ledger: Ledger, r: Runtime) -> None:
    ledger.add(Row(id="telemetry:lm-studio:lmstudio.ai", area="telemetry", component="lm-studio", target="lmstudio.ai",
                   description="LM Studio update check (app version, OS and IP address per the vendor). "
                               "Closed source; the exact update host is not published",
                   status="enabled", requirement="runtime_optional", tags=["vendor-outbound-default", "update-check"],
                   evidence=[Evidence("vendor_documented", SRC_LMS_PRIVACY, "update checks and model search are sent")]))
    ledger.add(Row(id="update_channel:lm-studio:huggingface.co", area="update_channel", component="lm-studio",
                   target="huggingface.co", description="Model search and downloads",
                   status="present", requirement="update_time", tags=["model-hub"],
                   evidence=[Evidence("vendor_documented", SRC_LMS_PRIVACY, "model search and downloads")]))


def _llama_cpp(ledger: Ledger, r: Runtime) -> list[str]:
    paths: list[str] = []
    for argv in r.argvs:
        it = iter(range(len(argv)))
        for i in it:
            a = argv[i]
            val = argv[i + 1] if i + 1 < len(argv) else ""
            if a in ("-hf", "-hfr", "--hf-repo"):
                ledger.add(Row(id="update_channel:llama.cpp:huggingface.co", area="update_channel",
                               component="llama.cpp", target="huggingface.co",
                               description="Model fetched from a Hugging Face repository at start-up if not cached",
                               status="enabled", requirement="update_time", tags=["model-hub"],
                               attributes={"model_ids": [val]},
                               evidence=[Evidence("configured", "llama.cpp command line", f"{a} {val}")]))
            elif a in ("-mu", "--model-url"):
                host = host_of(val)
                ledger.add(Row(id=f"update_channel:llama.cpp:{host}", area="update_channel", component="llama.cpp",
                               target=host, description="Model downloaded from a URL at start-up if not cached",
                               status="enabled", requirement="update_time", tags=["model-download"],
                               evidence=[Evidence("configured", "llama.cpp command line", f"{a} {safe_url(val)}")]))
            elif a in ("-m", "--model") and val:
                paths.append(val)
    for label, val in r.get("LLAMA_ARG_HF_REPO"):
        ledger.add(Row(id="update_channel:llama.cpp:huggingface.co", area="update_channel", component="llama.cpp",
                       target="huggingface.co", description="Model fetched from a Hugging Face repository at start-up if not cached",
                       status="enabled", requirement="update_time", tags=["model-hub"],
                       evidence=[Evidence("configured", label, f"LLAMA_ARG_HF_REPO={val}")]))
    for _, val in r.get("LLAMA_ARG_MODEL"):
        paths.append(val)
    return paths


def _endpoints(ledger: Ledger, r: Runtime) -> None:
    for src in r.env_sources:
        for key in sorted(src.env):
            for url in find_urls(src.env[key]):
                host = host_of(url)
                if not host:
                    continue
                local = is_local_host(host)
                ai = any(h in key.upper() for h in AI_VAR_HINTS)
                tags = ["endpoint"] + (["ai-api"] if ai else []) + (["local"] if local else ["external"])
                detail = f"{key} (value redacted)" if is_secret_name(key) else f"{key}={safe_url(url)}"
                ledger.add(Row(id=f"cloud_api:{r.name}:{host}", area="cloud_api", component=r.name, target=host,
                               description="Endpoint named in the runtime configuration",
                               status="present", requirement="unknown", tags=tags,
                               evidence=[Evidence("configured", src.label, detail)]))


def collect(ctx: HostContext, ledger: Ledger) -> tuple[dict[str, Runtime], list[str]]:
    runtimes = discover(ctx, ledger)
    paths = assess(ctx, ledger, runtimes)
    return runtimes, paths
