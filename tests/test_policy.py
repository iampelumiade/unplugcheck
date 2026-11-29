"""Guard-rails that keep the project honest."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "unplugcheck"


def test_scanner_makes_no_network_calls():
    banned = re.compile(r"^\s*(import|from)\s+(socket|urllib\.request|http\.client|requests|httpx|aiohttp)\b", re.M)
    for py in SRC.rglob("*.py"):
        assert not banned.search(py.read_text()), py


def test_only_the_container_inventory_runs_a_command():
    pattern = re.compile(r"^\s*(import|from)\s+(subprocess|os\.system)\b|os\.system\(|os\.popen\(", re.M)
    users = sorted(str(p.relative_to(SRC)) for p in SRC.rglob("*.py") if pattern.search(p.read_text()))
    assert users == ["collectors/containers.py"]
    text = (SRC / "collectors/containers.py").read_text()
    assert '"--host", DOCKER_SOCKET' in text and "timeout=TIMEOUT_S" in text and "shell=True" not in text


def test_sqlite_opened_read_only():
    text = (SRC / "collectors/hardware.py").read_text()
    assert "mode=ro&immutable=1" in text


def test_full_fixture_scan_is_fast(host):
    import time

    from conftest import docker_state, gpu_host, mcp_home

    from unplugcheck.hostctx import HostContext
    from unplugcheck.scan import run
    gpu_host(host)
    mcp_home(host / "home/alice")
    docker_state(host)
    t = time.monotonic()
    run(HostContext(root=host))
    assert time.monotonic() - t < 5


def test_rubric_is_labelled_as_own_and_credits_eu_csf():
    text = (SRC / "rubric" / "v0.yaml").read_text()
    assert "OWN method" in text and "not a standard" in text
    assert "EU Cloud Sovereignty Framework" in text
    doc = yaml.safe_load(text)
    assert [lv["id"] for lv in doc["levels"]] == ["L0", "L1", "L2", "L3", "L4"]
    for b in doc["breakers"]:
        assert re.fullmatch(r"UC-B\d{2}", b["id"]) and b["cap"] in {"L0", "L1", "L2", "L3"}


def test_no_forbidden_wording_in_docs():
    forbidden = re.compile(r"\b(continuous(ly)?|real-time|always-on|patent(ed)?|guarantee[sd]? compliance)\b", re.I)
    files = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]
    for f in files:
        if f.name == "CODE_OF_CONDUCT.md":
            continue
        hits = forbidden.findall(f.read_text())
        assert not hits, (f.name, hits)
