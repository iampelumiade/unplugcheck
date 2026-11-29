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
