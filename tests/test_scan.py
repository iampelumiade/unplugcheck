"""End-to-end scans of fake hosts."""

import json
from pathlib import Path

from unplugcheck import report
from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run


def rows_by_id(body):
    return {r["id"]: r for r in body["ledger"]}


def scan(root: Path, **kw):
    return run(HostContext(root=root, **kw))


def test_detects_runtimes(host):
    body = scan(host)
    assert set(body["inventory"]) == {"ollama", "vllm"}


def test_ollama_cloud_on_by_default_triggers_breaker(host):
    r = rows_by_id(scan(host))["cloud_api:ollama:ollama.com"]
    assert r["status"] == "enabled"
    assert "UC-B03" in r["breakers"]
    assert r["controller"]["id"] == "ollama" and r["jurisdiction"]["country"] == "US"


def test_vllm_usage_stats_disabled_by_env(host):
    r = rows_by_id(scan(host))["telemetry:vllm:stats.vllm.ai"]
    assert r["status"] == "disabled"
    assert r["breakers"] == []
    assert r["jurisdiction"]["country"] is None  # operator of stats server not stated


def test_hf_hub_offline_disables_hub_rows(host):
    rows = rows_by_id(scan(host))
    assert rows["telemetry:vllm:huggingface_hub"]["status"] == "disabled"
    assert rows["update_channel:vllm:huggingface.co"]["status"] == "disabled"


def test_external_ai_endpoint_and_secret_redaction(host):
    body = scan(host)
    r = rows_by_id(body)["cloud_api:vllm:api.openai.com"]
    assert "UC-B02" in r["breakers"]
    dumped = json.dumps(body)
    assert "sk-secret-value-should-never-appear" not in dumped
    assert "user:pw" not in dumped and "token=abc" not in dumped


def test_update_channels(host):
    rows = rows_by_id(scan(host))
    apt = rows["update_channel:apt:archive.ubuntu.com"]
    assert apt["controller"]["id"] == "canonical" and "UC-B05" in apt["breakers"]
    cuda = rows["update_channel:apt:developer.download.nvidia.com"]
    assert "gpu-driver" in cuda["tags"]
    mirror = rows["update_channel:apt:10.0.0.5"]
    assert "internal-mirror" in mirror["tags"] and mirror["breakers"] == []
    assert "update_channel:apt:ignored.example" not in rows
    assert "internal-mirror" in rows["update_channel:pip:pypi.internal.lan"]["tags"]
    assert rows["update_channel:containers:mirror.gcr.io"]["controller"] is None


def test_models_hashed_with_licence_and_origin(host):
    rows = rows_by_id(scan(host))
    om = rows["model:ollama:registry.ollama.ai/library/tiny:latest"]
    f = om["attributes"]["files"][0]
    assert f["sha256_source"] == "computed" and "sha256_mismatch_with_name" not in f
    assert om["attributes"]["licence"] == "llama3.1"
    assert om["controller"]["id"] == "meta" and om["jurisdiction"]["country"] == "US"
    assert om["breakers"] == []
    hf = rows["model:huggingface-cache:mistralai/Mistral-7B-v0.1"]
    assert hf["attributes"]["licence"] == "apache-2.0"
    assert hf["jurisdiction"]["country"] == "FR"
    assert rows["update_channel:ollama:registry.ollama.ai"]["evidence_grade"] == "observed"


def test_hash_skip_uses_filename_claim_and_caps(host):
    body = scan(host, hash_models=False)
    om = rows_by_id(body)["model:ollama:registry.ollama.ai/library/tiny:latest"]
    assert om["attributes"]["files"][0]["sha256_source"] == "file name (not verified)"
    assert "UC-B04" in om["breakers"]
    assert any("not hashed" in x for x in body["limitations"])


def test_weakest_link_level(host):
    s = scan(host)["summary"]
    assert s["level"] == "L1"
    assert {c["breaker"] for c in s["caps"]} >= {"UC-B02", "UC-B03", "UC-B05"}
    assert {n["breaker"] for n in s["not_assessed"]} == {"UC-B07"}


def test_compose_stack(tmp_path, compose):
    root = tmp_path / "empty"
    root.mkdir()
    body = run(HostContext(root=root, config_files=[compose]))
    rows = rows_by_id(body)
    assert rows["cloud_api:ollama:ollama.com"]["status"] == "disabled"
    assert rows["telemetry:open-webui:api.github.com"]["status"] == "disabled"
    assert "UC-B02" in rows["cloud_api:open-webui:api.mistral.ai"]["breakers"]
    assert rows["cloud_api:open-webui:ollama"]["jurisdiction"]["country"] == "local"
    assert rows["update_channel:containers:ghcr.io"]["controller"]["id"] == "github"
    assert rows["update_channel:containers:docker.io"]["controller"]["id"] == "docker"
    assert "topsecret" not in json.dumps(body)
    # runtimes but no models on this host
    assert body["summary"]["level"] == "L0"


def test_unreadable_env_is_unknown_and_counts_against(tmp_path):
    from conftest import fake_proc
    root = tmp_path / "h"
    fake_proc(root, 7, ["/usr/bin/python", "-m", "vllm.entrypoints.openai.api_server"], None)
    body = scan(root)
    r = rows_by_id(body)["telemetry:vllm:stats.vllm.ai"]
    assert r["status"] == "unknown" and "UC-B03" in r["breakers"]
    assert any("environment not readable" in x for x in body["limitations"])


def test_empty_host_not_applicable(tmp_path):
    body = scan(tmp_path)
    assert body["summary"]["level"] is None
    assert body["ledger"] == []


def test_lm_studio_and_llama_cpp(tmp_path):
    from conftest import fake_proc

    from unplugcheck.formats import gguf
    root = tmp_path / "h"
    home = root / "home" / "bob"
    (home / ".lmstudio" / "models" / "pub").mkdir(parents=True)
    gguf.write_minimal(home / ".lmstudio/models/pub/m.gguf", {"general.name": "M", "general.license": "mit"})
    (root / "srv").mkdir(parents=True)
    gguf.write_minimal(root / "srv/x.gguf", {"general.name": "X"})
    fake_proc(root, 9, ["/usr/local/bin/llama-server", "-m", "/srv/x.gguf", "-hf", "ggml-org/foo-GGUF"], {})
    rows = rows_by_id(scan(root))
    assert "UC-B03" in rows["telemetry:lm-studio:lmstudio.ai"]["breakers"]
    assert rows["model:lm-studio:~bob/.lmstudio/models/pub/m.gguf"]["attributes"]["licence"] == "mit"
    x = rows["model:llama.cpp:/srv/x.gguf"]
    assert "licence-unknown" in x["tags"] and "UC-B04" in x["breakers"]
    assert rows["update_channel:llama.cpp:huggingface.co"]["attributes"]["model_ids"] == ["ggml-org/foo-GGUF"]


def test_report_hash_is_deterministic(host):
    a = report.build(scan(host))
    b = report.build(scan(host))
    assert a["report_hash"] == b["report_hash"]
    assert a["report_hash"].startswith("sha256:")


def test_report_hash_changes_with_evidence(host):
    a = report.build(scan(host))["report_hash"]
    (host / "etc/apt/sources.list").write_text("deb http://deb.debian.org/debian bookworm main\n")
    b = report.build(scan(host))["report_hash"]
    assert a != b


def test_apt_credentials_stay_out_of_the_report(tmp_path):
    root = tmp_path / "h"
    (root / "etc/apt/sources.list.d").mkdir(parents=True)
    (root / "etc/apt/sources.list").write_text("deb https://user:pw@archive.example.com/ubuntu noble main\n")
    (root / "etc/apt/sources.list.d/private.sources").write_text(
        "Types: deb\nURIs: https://user:pw@packages.example.com/deb\nSuites: stable\n")
    body = scan(root, include_proc=False, docker=False, hash_models=False)
    dumped = json.dumps(body)
    assert "user:pw" not in dumped
    rows = rows_by_id(body)
    one_line = rows["update_channel:apt:archive.example.com"]["evidence"][0]["detail"]
    deb822 = rows["update_channel:apt:packages.example.com"]["evidence"][0]["detail"]
    assert one_line == "https://archive.example.com/ubuntu"
    assert deb822 == "https://packages.example.com/deb"


def test_fifo_in_a_model_cache_does_not_stall(tmp_path):
    import os
    import signal

    root = tmp_path / "h"
    snap = root / "home/alice/.cache/huggingface/hub/models--evil--demo/snapshots/abc"
    snap.mkdir(parents=True)
    os.mkfifo(snap / "model.gguf")
    (root / "etc/apt").mkdir(parents=True)
    os.mkfifo(root / "etc/apt/sources.list")

    def stalled(signum, frame):
        raise TimeoutError("scan stalled on a non-regular file")

    signal.signal(signal.SIGALRM, stalled)
    signal.alarm(5)
    try:
        body = scan(root, include_proc=False, docker=False)
    finally:
        signal.alarm(0)
    model = rows_by_id(body)["model:huggingface-cache:evil/demo"]
    assert model["attributes"]["files"][0]["sha256_source"] == "unreadable"
    assert any("not readable" in item for item in body["limitations"])


def test_unreadable_directories_are_limitations_not_crashes(host):
    import os

    import pytest

    if os.geteuid() == 0:
        pytest.skip("root can read everything")
    home = host / "home/alice"
    locked = [home / ".cache/lm-studio", home / ".ollama/models/manifests", home / ".cache/huggingface/hub",
              host / "etc/apt/sources.list.d"]
    (home / ".cache/lm-studio/models").mkdir(parents=True)
    (home / ".lmstudio/models/pub").mkdir(parents=True)
    (home / ".lmstudio/models/pub/m.gguf").write_bytes(b"GGUF")
    (home / ".lmstudio/models/pub/m.gguf").chmod(0)
    (home / ".lmstudio/models/locked").mkdir()
    locked.append(home / ".lmstudio/models/locked")
    for d in locked:
        d.chmod(0)
    try:
        body = run(HostContext(root=host))
    finally:
        for d in locked:
            d.chmod(0o755)
    assert body["summary"]["level"] is not None
    assert any("not readable" in x for x in body["limitations"])
