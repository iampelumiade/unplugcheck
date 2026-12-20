import json
import sys

import pytest
from conftest import mcp_home, windows_mcp_home

from unplugcheck import jsonc
from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run


def rows(body):
    return {r["id"]: r for r in body["ledger"]}


def test_jsonc():
    assert jsonc.loads('{"a": "http://x//y", /* c */ "b": [1,2,], // end\n}') == {"a": "http://x//y", "b": [1, 2]}


def test_mcp_remote_servers_and_fetch_channels(tmp_path):
    root = tmp_path / "h"
    mcp_home(root / "home/alice")
    body = run(HostContext(root=root))
    r = rows(body)
    remote = r["cloud_api:mcp:cursor:mcp.example-docs.com"]
    assert "UC-B02" in remote["breakers"] and "mcp-remote" in remote["tags"]
    assert remote["attributes"]["servers"] == ["remote-docs"]
    assert r["cloud_api:mcp:cursor:localhost"]["breakers"] == []
    npx = r["update_channel:mcp:cursor:npm.internal.lan"]
    assert npx["attributes"]["packages"] == ["@modelcontextprotocol/server-filesystem"]
    assert "internal-mirror" in npx["tags"] and npx["breakers"] == []
    gh = r["update_channel:mcp:cursor:ghcr.io"]
    assert gh["attributes"]["packages"] == ["ghcr.io/github/github-mcp-server"]
    assert gh["controller"]["id"] == "github"
    assert r["update_channel:mcp:vscode:pypi.org"]["attributes"]["packages"] == ["mcp-server-fetch"]
    assert r["cloud_api:mcp:vscode:api.githubcopilot.com"]["jurisdiction"] is None  # not in the dataset: unknown
    assert "cloud_api:mcp:claude-code:mcp.linear.app" in r
    assert "mcp:cursor" in body["inventory"]
    dumped = json.dumps(body)
    assert "abc123" not in dumped and "ghp_supersecret" not in dumped


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib needs Python 3.11")
def test_codex_toml(tmp_path):
    root = tmp_path / "h"
    mcp_home(root / "home/alice")
    assert "cloud_api:mcp:codex:mcp.example-docs.com" in rows(run(HostContext(root=root)))


def test_windows_home_mcp_configs(tmp_path):
    """A mounted Windows profile is scanned through the same read-only collector."""
    root = tmp_path / "h"
    home = windows_mcp_home(root / "home/alice")
    r = rows(run(HostContext(root=root, homes=[home])))
    # Claude Desktop: %APPDATA%\Claude\claude_desktop_config.json
    remote = r["cloud_api:mcp:claude-desktop:mcp.example-docs.com"]
    assert "UC-B02" in remote["breakers"] and "mcp-remote" in remote["tags"]
    assert r["update_channel:mcp:claude-desktop:npm.internal.lan"]["attributes"]["packages"] == \
        ["@modelcontextprotocol/server-filesystem"]
    # VS Code: %APPDATA%\Code\User\mcp.json
    assert "cloud_api:mcp:vscode:api.githubcopilot.com" in r
    assert r["update_channel:mcp:vscode:pypi.org"]["attributes"]["packages"] == ["mcp-server-fetch"]
    # Zed: %APPDATA%\Zed\settings.json
    assert "cloud_api:mcp:zed:mcp.example-docs.com" in r
    assert r["update_channel:mcp:zed:pypi.org"]["attributes"]["packages"] == ["mcp-server-fetch"]


def test_mcp_does_not_make_level_applicable_alone(tmp_path):
    root = tmp_path / "h"
    mcp_home(root / "home/alice")
    assert run(HostContext(root=root))["summary"]["level"] is None


def test_project_mcp_file_via_config(tmp_path):
    proj = tmp_path / "proj"
    (proj / ".vscode").mkdir(parents=True)
    (proj / ".vscode/mcp.json").write_text(json.dumps({"servers": {"x": {"url": "https://mcp.example-docs.com/x"}}}))
    root = tmp_path / "h"
    root.mkdir()
    r = rows(run(HostContext(root=root, config_files=[proj / ".vscode/mcp.json"])))
    assert "cloud_api:mcp:vscode:mcp.example-docs.com" in r


def test_broken_config_is_a_limitation(tmp_path):
    root = tmp_path / "h"
    (root / "home/alice/.cursor").mkdir(parents=True)
    (root / "home/alice/.cursor/mcp.json").write_text("{not json")
    body = run(HostContext(root=root))
    assert any("could not parse" in x for x in body["limitations"])
