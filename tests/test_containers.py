import json
import subprocess

from conftest import docker_state

from unplugcheck.collectors import containers
from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Ledger
from unplugcheck.scan import run


def rows(body):
    return {r["id"]: r for r in body["ledger"]}


def test_state_files_inventory_and_runtime_switches(tmp_path):
    root = tmp_path / "h"
    docker_state(root)
    body = run(HostContext(root=root))
    names = {c["name"]: c for c in body["containers"]}
    assert names["ollama"]["image"] == "ollama/ollama:0.12.0" and names["ollama"]["registry"] == "docker.io"
    assert names["webui"]["running"] is False and names["webui"]["registry"] == "ghcr.io"
    r = rows(body)
    assert r["cloud_api:ollama:ollama.com"]["status"] == "disabled"
    assert r["cloud_api:ollama:ollama.com"]["evidence_grade"] == "configured"
    assert r["telemetry:vllm:stats.vllm.ai"]["status"] == "disabled"
    assert r["telemetry:open-webui:posthog"]["status"] == "disabled"
    otel = r["telemetry:open-webui:otel:otlp.example-observability.com"]
    assert otel["status"] == "enabled" and "external" in otel["tags"] and otel["breakers"] == []
    assert sorted(r["update_channel:containers:docker.io"]["attributes"]["images"]) == ["ollama/ollama:0.12.0", "vllm/vllm-openai:v0.11.0"]
    assert "topsecret-webui" not in json.dumps(body)
    assert {"ollama", "open-webui", "vllm"} <= set(body["inventory"])


def test_no_docker_flag(tmp_path):
    root = tmp_path / "h"
    docker_state(root)
    assert run(HostContext(root=root, docker=False))["containers"] == []


def test_cli_fallback_uses_local_socket_only(tmp_path):
    calls = []

    def fake(argv):
        calls.append(argv)
        if "ps" in argv:
            return json.dumps({"ID": "abc", "Image": "ollama/ollama:latest", "Names": "ollama", "State": "running"}) + "\n"
        return json.dumps({"Id": "abc", "Image": "sha256:" + "d" * 64, "Config": {"Env": ["OLLAMA_NO_CLOUD=1"], "Cmd": ["serve"]}}) + "\n"

    root = tmp_path / "h"
    root.mkdir()
    body = run(HostContext(root=root, docker_runner=fake))
    assert all(a[1:3] == ["--host", containers.DOCKER_SOCKET] for a in calls)
    assert body["containers"][0]["source"] == "docker ps (local socket)"
    assert rows(body)["cloud_api:ollama:ollama.com"]["status"] == "disabled"


def test_cli_failure_is_a_limitation():
    def boom(argv):
        raise subprocess.TimeoutExpired(argv, 10)

    ledger = Ledger()
    assert containers.from_cli(ledger, boom) is None
    assert any("docker ps" in x for x in ledger.limitations)


def test_one_instance_left_on_keeps_feature_enabled(host):
    # the host's systemd Ollama leaves cloud features on; the Ollama container switches them off
    docker_state(host)
    r = rows(run(HostContext(root=host)))["cloud_api:ollama:ollama.com"]
    assert r["status"] == "enabled" and "UC-B03" in r["breakers"]
    assert any(e["source"] == "other instances" and "container ollama" in e["detail"] for e in r["evidence"])
