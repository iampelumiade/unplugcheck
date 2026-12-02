"""MCP (Model Context Protocol) client configuration.

Reads the documented configuration files of common MCP clients and records, for
each configured server, either the remote endpoint it connects to or the package
registry it is fetched from at start-up (``npx``, ``uvx``, ``docker run`` ...).
Environment values and headers are never read into the report.
"""

from __future__ import annotations

from pathlib import Path

from unplugcheck import jsonc
from unplugcheck.collectors.runtimes import image_registry
from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import host_of, is_local_host, safe_url

SRC_VSCODE_DISCOVERY = "https://code.visualstudio.com/docs/agents/reference/mcp-configuration"
SRC_VSCODE = "https://code.visualstudio.com/docs/agent-customization/mcp-servers"
SRC_CLAUDE_CODE = "https://code.claude.com/docs/en/mcp"
SRC_CLAUDE_DESKTOP = "https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers"
SRC_GEMINI = "https://raw.githubusercontent.com/google-gemini/gemini-cli/main/docs/tools/mcp-server.md"
SRC_ZED = "https://zed.dev/docs/ai/mcp"
SRC_CODEX = "https://learn.chatgpt.com/docs/extend/mcp?surface=cli"
SRC_NPM_REGISTRY = "https://docs.npmjs.com/cli/v10/using-npm/registry"
SRC_UV = "https://docs.astral.sh/uv/guides/tools/"

# (client, path relative to a home directory, key holding the servers, source)
HOME_FILES = [
    ("claude-desktop", ".config/Claude/claude_desktop_config.json", "mcpServers", SRC_VSCODE_DISCOVERY),
    ("claude-desktop", "Library/Application Support/Claude/claude_desktop_config.json", "mcpServers", SRC_VSCODE_DISCOVERY),
    # Windows: %APPDATA%\Claude\claude_desktop_config.json
    ("claude-desktop", "AppData/Roaming/Claude/claude_desktop_config.json", "mcpServers", SRC_CLAUDE_DESKTOP),
    ("cursor", ".cursor/mcp.json", "mcpServers", SRC_VSCODE_DISCOVERY),
    ("windsurf", ".codeium/windsurf/mcp_config.json", "mcpServers", SRC_VSCODE_DISCOVERY),
    ("copilot-cli", ".copilot/mcp-config.json", "mcpServers", SRC_VSCODE_DISCOVERY),
    ("claude-code", ".claude.json", "mcpServers", SRC_CLAUDE_CODE),
    ("gemini-cli", ".gemini/settings.json", "mcpServers", SRC_GEMINI),
    ("zed", ".config/zed/settings.json", "context_servers", SRC_ZED),
    # Windows: %APPDATA%\Zed\settings.json
    ("zed", "AppData/Roaming/Zed/settings.json", "context_servers", SRC_ZED),
    ("vscode", ".config/Code/User/mcp.json", "servers", SRC_VSCODE),
    ("vscode", "Library/Application Support/Code/User/mcp.json", "servers", SRC_VSCODE),
    # Windows: %APPDATA%\Code\User\mcp.json
    ("vscode", "AppData/Roaming/Code/User/mcp.json", "servers", SRC_VSCODE),
    ("codex", ".codex/config.toml", "mcp_servers", SRC_CODEX),
]

NPM_RUNNERS = {"npx", "bunx"}
NPM_DLX = {"pnpm", "yarn"}  # "pnpm dlx", "yarn dlx"
PY_RUNNERS = {"uvx"}


def _npm_registry(ctx: HostContext) -> tuple[str, str]:
    for home in ctx.homes or []:
        text = ctx.read_text(home / ".npmrc") or ""
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("registry") and "=" in line:
                host = host_of(line.split("=", 1)[1].strip())
                if host:
                    return host, ctx.display(home / ".npmrc")
    return "registry.npmjs.org", ""


def _first_package(args: list[str]) -> str | None:
    skip_next = {"-p", "--package", "--from", "--with", "--python"}
    prev = None
    for a in args:
        if prev in skip_next:
            prev = a
            continue
        prev = a
        if a.startswith("-"):
            continue
        return a
    return None


def _servers(doc, key: str) -> dict:
    found: dict = {}
    if not isinstance(doc, dict):
        return found
    block = doc.get(key)
    if isinstance(block, dict):
        found.update(block)
    if key == "mcpServers" and isinstance(doc.get("projects"), dict):  # Claude Code per-project servers
        for proj in doc["projects"].values():
            if isinstance(proj, dict) and isinstance(proj.get("mcpServers"), dict):
                found.update(proj["mcpServers"])
    return found


def _load(ctx: HostContext, ledger: Ledger, path: Path):
    text = ctx.read_text(path)
    if text is None:
        return None
    try:
        if path.suffix == ".toml":
            try:
                import tomllib
            except ImportError:  # Python 3.10
                ledger.limit(f"{ctx.display(path)}: TOML not parsed on Python 3.10 (needs tomllib)")
                return None
            return tomllib.loads(text)
        return jsonc.loads(text)
    except Exception:  # noqa: BLE001 - any parse error is reported, never fatal
        ledger.limit(f"could not parse {ctx.display(path)}")
        return None


def _server_rows(ctx: HostContext, ledger: Ledger, client: str, label: str, name: str, spec: dict, npm: tuple[str, str]) -> None:
    if not isinstance(spec, dict):
        return
    comp = f"mcp:{client}"
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
    if isinstance(url, str) and url:
        host = host_of(url)
        if not host:
            return
        local = is_local_host(host)
        ledger.add(Row(id=f"cloud_api:{comp}:{host}", area="cloud_api", component=comp, target=host,
                       description="Remote MCP server the AI client connects to", status="present",
                       requirement="runtime_optional",
                       tags=["mcp", "mcp-remote", "endpoint", "local" if local else "external"],
                       attributes={"servers": [name]},
                       evidence=[Evidence("configured", label, f"server {name}: {safe_url(url)}")]))
        return
    cmd = spec.get("command")
    if not isinstance(cmd, str) or not cmd:
        return
    args = [str(a) for a in spec.get("args") or [] if isinstance(a, (str, int, float))]
    exe = Path(cmd).name.lower()
    channel = package = src = None
    if exe in NPM_RUNNERS or (exe in NPM_DLX and args[:1] == ["dlx"]):
        channel, src = npm[0], SRC_NPM_REGISTRY
        package = _first_package(args[1:] if exe in NPM_DLX else args)
    elif exe in PY_RUNNERS or (exe == "pipx" and args[:1] == ["run"]):
        channel, src = "pypi.org", SRC_UV
        package = _first_package(args[1:] if exe == "pipx" else args)
    elif exe in {"docker", "podman"} and "run" in args:
        rest = args[args.index("run") + 1:]
        flags_with_value = {"-e", "--env", "-v", "--volume", "--name", "--network", "-p", "--publish", "--env-file", "-w", "--user", "-u"}
        i = 0
        while i < len(rest):
            if rest[i] in flags_with_value:
                i += 2
                continue
            if rest[i].startswith("-"):
                i += 1
                continue
            package = rest[i]
            break
        if package:
            channel, src = image_registry(package), "https://docs.docker.com/reference/cli/docker/container/run/"
    if not channel:
        return
    local = is_local_host(channel)
    ev = [Evidence("configured", label, f"server {name}: {exe} {package or ''}".strip()),
          Evidence("vendor_documented", src, "package fetched from this registry when not cached")]
    if npm[1] and channel == npm[0] and src == SRC_NPM_REGISTRY:
        ev.append(Evidence("configured", npm[1], f"registry {channel}"))
    ledger.add(Row(id=f"update_channel:{comp}:{channel}", area="update_channel", component=comp, target=channel,
                   description="Registry an MCP server package or image is fetched from at start-up",
                   status="present", requirement="runtime_required" if exe in NPM_RUNNERS | PY_RUNNERS else "update_time",
                   tags=["mcp", "fetch-at-start", "internal-mirror" if local else "external"],
                   attributes={"packages": [package] if package else []}, evidence=ev))


def collect(ctx: HostContext, ledger: Ledger) -> int:
    npm = _npm_registry(ctx)
    files: list[tuple[str, Path, str]] = []
    for home in ctx.homes or []:
        for client, rel, key, _src in HOME_FILES:
            files.append((client, home / rel, key))
    for cf in ctx.config_files:
        p = Path(cf)
        if p.name in {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"}:
            client = "vscode" if p.parent.name == ".vscode" else ("cursor" if p.parent.name == ".cursor" else "project")
            files.append((client, p, "servers" if client == "vscode" else "mcpServers"))
    count = 0
    for client, path, key in files:
        if not ctx.exists(path):
            continue
        doc = _load(ctx, ledger, path)
        if doc is None:
            continue
        servers = _servers(doc, key)
        if key == "servers" and not servers:
            servers = _servers(doc, "mcpServers")
        if not servers:
            continue
        label = ctx.display(path) if str(path).startswith(str(ctx.root)) else str(path)
        ledger.note_component(f"mcp:{client}", "MCP client config", f"{label} ({len(servers)} servers)")
        for name in sorted(servers):
            _server_rows(ctx, ledger, client, label, str(name), servers[name], npm)
            count += 1
    return count
