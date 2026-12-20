"""Builds fake hosts on disk. Nothing here touches the real system."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from unplugcheck.formats import gguf, safetensors


def write(path: Path, text: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)
    return path


def fake_proc(root: Path, pid: int, argv: list[str], env: dict | None) -> None:
    d = root / "proc" / str(pid)
    write(d / "cmdline", b"\0".join(a.encode() for a in argv) + b"\0")
    if env is not None:
        write(d / "environ", b"\0".join(f"{k}={v}".encode() for k, v in env.items()) + b"\0")


def ollama_model(root: Path, home: Path, licence_text: str, meta: dict, registry="registry.ollama.ai",
                 namespace="library", model="tiny", tag="latest") -> str:
    models = home / ".ollama" / "models"
    tmp = models / "tmp.gguf"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    gguf.write_minimal(tmp, meta)
    digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
    blob = models / "blobs" / f"sha256-{digest}"
    blob.parent.mkdir(parents=True, exist_ok=True)
    tmp.rename(blob)
    lic = licence_text.encode()
    lic_digest = hashlib.sha256(lic).hexdigest()
    write(models / "blobs" / f"sha256-{lic_digest}", lic)
    manifest = {"schemaVersion": 2, "layers": [
        {"mediaType": "application/vnd.ollama.image.model", "digest": f"sha256:{digest}"},
        {"mediaType": "application/vnd.ollama.image.license", "digest": f"sha256:{lic_digest}"},
    ]}
    write(models / "manifests" / registry / namespace / model / tag, json.dumps(manifest))
    return digest


@pytest.fixture
def host(tmp_path: Path) -> Path:
    """A fake host with Ollama (systemd), vLLM (process), Open WebUI (compose) and update channels."""
    root = tmp_path / "host"
    home = root / "home" / "alice"
    home.mkdir(parents=True)

    # Ollama installed as a systemd service, cloud features left on
    write(root / "etc/systemd/system/ollama.service", "[Service]\nExecStart=/usr/local/bin/ollama serve\n")
    write(root / "etc/systemd/system/ollama.service.d/override.conf",
          '[Service]\nEnvironment="OLLAMA_HOST=127.0.0.1:11434"\n')
    ollama_model(root, home, "LLAMA 3.1 COMMUNITY LICENSE AGREEMENT\nLlama 3.1 Version Release Date",
                 {"general.architecture": "llama", "general.name": "Tiny Llama",
                  "general.base_model.0.repo_url": "https://huggingface.co/meta-llama/Llama-3.1-8B"})

    # vLLM running with usage stats switched off, and an external OpenAI key/base in its env
    fake_proc(root, 4242, ["python3", "-m", "vllm.entrypoints.openai.api_server", "--model", "mistralai/Mistral-7B-v0.1"],
              {"VLLM_NO_USAGE_STATS": "1", "OPENAI_API_KEY": "sk-secret-value-should-never-appear",
               "OPENAI_API_BASE": "https://user:pw@api.openai.com/v1?token=abc", "HF_HUB_OFFLINE": "1"})
    # an unrelated process
    fake_proc(root, 1, ["/sbin/init"], None)

    # Hugging Face cache with a safetensors model
    snap = home / ".cache/huggingface/hub/models--mistralai--Mistral-7B-v0.1/snapshots/abc123"
    snap.mkdir(parents=True)
    safetensors.write_minimal(snap / "model.safetensors", {"format": "pt"})
    write(snap / "README.md", "---\nlicense: apache-2.0\n---\n# Mistral\n")

    # update channels
    write(root / "etc/apt/sources.list", "deb http://archive.ubuntu.com/ubuntu noble main\n# deb http://ignored.example/\n")
    write(root / "etc/apt/sources.list.d/cuda.sources",
          "Types: deb\nURIs: https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64/\nSuites: /\n")
    write(root / "etc/apt/sources.list.d/mirror.list", "deb [arch=amd64] http://10.0.0.5/ubuntu noble main\n")
    write(home / ".config/pip/pip.conf", "[global]\nindex-url = https://pypi.internal.lan/simple\n")
    write(root / "etc/docker/daemon.json", json.dumps({"registry-mirrors": ["https://mirror.gcr.io"]}))
    return root


@pytest.fixture
def compose(tmp_path: Path) -> Path:
    d = tmp_path / "stack"
    write(d / ".env", "OPENAI_API_BASE_URL=https://api.mistral.ai/v1\nWEBUI_SECRET_KEY=topsecret\n")
    write(d / "compose.yaml", """
services:
  webui:
    image: ghcr.io/open-webui/open-webui:main
    env_file: .env
    environment:
      - OLLAMA_BASE_URL=http://ollama:11434
      - ENABLE_VERSION_UPDATE_CHECK=false
  ollama:
    image: ollama/ollama:latest
    environment:
      OLLAMA_NO_CLOUD: "1"
""")
    return d / "compose.yaml"


# ---------------------------------------------------------------------------
# v0.1 fixtures: hardware, MCP, containers and other tools' output files

def gpu_host(root: Path, *, gridd_server: str | None = None) -> Path:
    import os
    import sqlite3

    dev = root / "sys/bus/pci/devices/0000:01:00.0"
    write(dev / "class", "0x030000\n")
    write(dev / "vendor", "0x10de\n")
    write(dev / "device", "0x2684\n")
    (root / "sys/bus/pci/drivers/nvidia").mkdir(parents=True, exist_ok=True)
    os.symlink("../../../bus/pci/drivers/nvidia", dev / "driver")
    amd = root / "sys/bus/pci/devices/0000:03:00.0"
    write(amd / "class", "0x038000\n")
    write(amd / "vendor", "0x1002\n")
    write(amd / "device", "0x744c\n")
    write(amd / "vbios_version", "113-D7020100-102\n")
    nic = root / "sys/bus/pci/devices/0000:05:00.0"
    write(nic / "class", "0x020000\n")
    write(nic / "vendor", "0x8086\n")
    write(root / "sys/module/amdgpu/initstate", "live\n")
    write(root / "proc/driver/nvidia/version",
          "NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  560.35.03  Release Build  (dvs-builder@U16)\n"
          "GCC version:  gcc version 12.2.0\n")
    write(root / "proc/driver/nvidia/gpus/0000:01:00.0/information",
          "Model: \t\t NVIDIA GeForce RTX 4090\nIRQ:   \t\t 140\nVideo BIOS: \t 95.02.18.80.5f\nBus Type: \t PCIe\n")
    write(root / "lib/firmware/nvidia/560.35.03/gsp_ga10x.bin", b"\0" * 16)
    write(root / "usr/local/cuda/version.json", json.dumps({"cuda": {"name": "CUDA SDK", "version": "12.6.2"}}))
    write(root / "usr/local/cuda-11.8/version.txt", "CUDA Version 11.8.89\n")
    write(root / "opt/rocm/.info/version", "6.2.4-120\n")
    conf = "# NVIDIA licensing\nFeatureType=4\n"
    if gridd_server:
        conf += f"ServerAddress={gridd_server}\n"
    write(root / "etc/nvidia/gridd.conf", conf)
    write(root / "etc/nvidia/ClientConfigToken/client_configuration_token_01.tok", "SECRET-TOKEN-CONTENT-NEVER-READ")
    db = root / "var/lib/fwupd/pending.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE hsi_history (timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP, hsi_details TEXT, hsi_score TEXT)")
    con.execute("INSERT INTO hsi_history VALUES ('2026-11-01 10:00:00', '{}', 'HSI:1 (v2.0.1)')")
    con.execute("INSERT INTO hsi_history VALUES ('2026-11-20 10:00:00', '{}', 'HSI:2! (v2.0.2)')")
    con.commit()
    con.close()
    write(root / "etc/fwupd/remotes.d/lvfs.conf",
          "[fwupd Remote]\nEnabled=true\nTitle=Linux Vendor Firmware Service\n"
          "MetadataURI=https://cdn.fwupd.org/downloads/firmware.xml.zst\n")
    write(root / "etc/fwupd/remotes.d/lvfs-testing.conf",
          "[fwupd Remote]\nEnabled=false\nMetadataURI=https://cdn.fwupd.org/downloads/firmware-testing.xml.zst\n")
    return root


def mcp_home(home: Path) -> Path:
    write(home / ".cursor/mcp.json", json.dumps({"mcpServers": {
        "remote-docs": {"url": "https://mcp.example-docs.com/sse?token=abc123"},
        "files": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/alice"]},
        "github": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
                                                  "ghcr.io/github/github-mcp-server"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_supersecretvalue1234567890abcd"}},
        "local-tool": {"url": "http://localhost:3000/mcp"},
        "script": {"command": "/usr/bin/python3", "args": ["/opt/tools/server.py"]},
    }}))
    write(home / ".config/Code/User/mcp.json", """{
  // VS Code user MCP servers (JSONC)
  "servers": {
    "fetch": { "command": "uvx", "args": ["mcp-server-fetch"], },  /* trailing comma */
    "remote": { "type": "http", "url": "https://api.githubcopilot.com/mcp/" },
  },
}""")
    write(home / ".claude.json", json.dumps({"projects": {"/home/alice/app": {"mcpServers": {
        "linear": {"type": "sse", "url": "https://mcp.linear.app/sse"}}}}}))
    write(home / ".codex/config.toml", '[mcp_servers.docs]\nurl = "https://mcp.example-docs.com/mcp"\n')
    write(home / ".npmrc", "registry=https://npm.internal.lan/\n")
    return home


def windows_mcp_home(home: Path) -> Path:
    """A mounted Windows profile: %APPDATA% lives inside the user's home directory."""
    write(home / "AppData/Roaming/Claude/claude_desktop_config.json", json.dumps({"mcpServers": {
        "claude-fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:/Users/alice"]},
        "claude-remote": {"url": "https://mcp.example-docs.com/sse?token=abc123"},
    }}))
    write(home / "AppData/Roaming/Code/User/mcp.json", json.dumps({"servers": {
        "vscode-fs": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "vscode-remote": {"url": "https://api.githubcopilot.com/mcp/"},
    }}))
    write(home / "AppData/Roaming/Zed/settings.json", json.dumps({"context_servers": {
        "zed-fs": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "zed-remote": {"url": "https://mcp.example-docs.com/sse?token=abc123"},
    }}))
    write(home / ".npmrc", "registry=https://npm.internal.lan/\n")
    return home


def docker_state(root: Path) -> None:
    write(root / "var/lib/docker/containers/aaa111/config.v2.json", json.dumps({
        "Name": "/ollama", "Image": "sha256:" + "a" * 64, "State": {"Running": True},
        "Config": {"Image": "ollama/ollama:0.12.0", "Env": ["OLLAMA_NO_CLOUD=1", "PATH=/usr/bin"], "Cmd": ["serve"]}}))
    write(root / "var/lib/docker/containers/bbb222/config.v2.json", json.dumps({
        "Name": "/webui", "Image": "sha256:" + "b" * 64, "State": {"Running": False},
        "Config": {"Image": "ghcr.io/open-webui/open-webui:v0.6.0",
                   "Env": ["ENABLE_OTEL=true", "OTEL_EXPORTER_OTLP_ENDPOINT=https://otlp.example-observability.com:4317",
                           "WEBUI_SECRET_KEY=topsecret-webui"]}}))
    write(root / "var/lib/docker/containers/ccc333/config.v2.json", json.dumps({
        "Name": "/vllm", "Image": "sha256:" + "c" * 64, "State": {"Running": True},
        "Config": {"Image": "vllm/vllm-openai:v0.11.0", "Env": ["VLLM_NO_USAGE_STATS=1"],
                   "Cmd": ["--model", "/models/m"]}}))


# Other tools' output, written to match each project's published format.
DAVE_JSON = {"tool": "dave", "version": "0.4.0", "score": 52, "grade": "C", "findings": [
    {"rule_id": "DV001", "severity": "high", "title": "AI service port published on all interfaces",
     "detail": "Port 11434 is published on 0.0.0.0.", "fix": "Bind to 127.0.0.1.", "source": "compose.yaml",
     "service": "ollama", "line": 7, "evidence": "- 11434:11434"},
    {"rule_id": "DV009", "severity": "medium", "title": "Secret written in clear in the compose file",
     "detail": "WEBUI_SECRET_KEY", "fix": "Use an env file.", "source": "compose.yaml", "service": "webui",
     "evidence": "WEBUI_SECRET_KEY=sk-thisisaverysecretkeyvalue123456"},
]}

DAVE_SARIF = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "dave", "version": "0.4.0", "informationUri": "https://github.com/dave-sec/dave",
                        "rules": [{"id": "DV006", "name": "Unpinned image", "shortDescription": {"text": "Unpinned image"},
                                   "defaultConfiguration": {"level": "note"}}]}},
    "results": [{"ruleId": "DV006", "message": {"text": "Image ollama/ollama:latest is not pinned. Fix: pin a version."},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "stack/compose.yaml"},
                                                     "region": {"startLine": 3}}}]}]}]}

ISCOOKED_JSON = {"schema_version": 1, "scanner": {"name": "iscooked", "version": "1.9.0"}, "platform": "linux",
                 "completed": True,
                 "summary": {"status": "warming", "counts": {"total": 4, "critical": 1, "warning": 1, "passed": 1,
                                                             "unknown": 1, "skipped": 0},
                             "score": {"value": 14, "raw_value": 14, "maximum": 100, "kind": "heuristic",
                                       "includes_unknown": False}},
                 "coverage": {"areas_started": 3, "areas_with_observations": 3, "areas_with_unknown": 1, "areas_with_skips": 0},
                 "findings": [
                     {"check": {"id": "01", "title": "Network Exposure"}, "status": "critical",
                      "message": "Ollama listening on 0.0.0.0:11434", "points": 10, "remediation": "Set OLLAMA_HOST=127.0.0.1"},
                     {"check": {"id": "06", "title": "Telemetry / Phoning Home"}, "status": "warning",
                      "message": "DO_NOT_TRACK not set", "points": 4},
                     {"check": {"id": "07", "title": "Firewall Status"}, "status": "passed", "message": "ufw active", "points": 0},
                     {"check": {"id": "14", "title": "MCP Configuration"}, "status": "unknown",
                      "message": "Includes not followed", "points": 0}]}


def egress_lines() -> str:
    recs = [
        {"t": "2026-11-28T09:00:01", "proto": "tcp", "ip": "34.120.1.1", "port": 443, "pid": 812, "uid": 0, "comm": "python3",
         "name": "stats.vllm.ai", "container": "vllm", "image": "vllm/vllm-openai:v0.11.0", "skipped": 2},
        {"t": "2026-11-28T10:00:01", "proto": "tcp", "ip": "34.120.1.1", "port": 443, "pid": 812, "uid": 0, "comm": "python3",
         "name": "stats.vllm.ai", "container": "vllm"},
        {"t": "2026-11-28T09:30:00", "proto": "tcp", "ip": "104.18.2.2", "port": 443, "pid": 501, "uid": 999, "comm": "ollama",
         "name": "registry.ollama.ai", "unit": "ollama.service"},
        {"t": "2026-11-28T11:00:00", "proto": "udp", "ip": "93.184.215.14", "port": 3478, "pid": 77, "uid": 1000, "comm": "agent",
         "process": "my-agent"},
        {"t": "2026-11-28T11:00:00", "proto": "tcp", "ip": "10.0.0.8", "port": 8080, "pid": 77, "uid": 1000, "comm": "agent",
         "name": "nas.lan"},
    ]
    return "\n".join(json.dumps(r) for r in recs) + "\nnot json\n"


def cyclonedx_bom(model_sha256: str) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "cisco-aibom", "version": "0.3.0"}]}},
            "components": [
                {"type": "machine-learning-model", "name": "tiny", "version": "latest",
                 "hashes": [{"alg": "SHA-256", "content": model_sha256}],
                 "licenses": [{"license": {"name": "llama3.1-community"}}],
                 "purl": "pkg:huggingface/meta-llama/Llama-3.1-8B"},
                {"type": "machine-learning-model", "name": "Qwen2.5-7B-Instruct", "purl": "pkg:huggingface/Qwen/Qwen2.5-7B-Instruct",
                 "licenses": [{"expression": "Apache-2.0"}]},
                {"type": "machine-learning-model", "name": "mystery-model"},
                {"type": "library", "name": "transformers", "version": "4.57.0"},
            ],
            "services": [{"name": "OpenAI API", "provider": {"name": "OpenAI"}, "endpoints": ["https://api.openai.com/v1"]}]}
