"""Disconnect drill tests.

The end-to-end tests start a fake server (tests/fixtures/fake_stack.py) inside an unprivileged
network namespace and are skipped where user namespaces are not available (macOS, or Linux with
them disabled). The fake server never sends a packet off the machine. The other tests use
synthetic drill runs.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
from importlib import resources
from pathlib import Path

import jsonschema
import pytest

from unplugcheck import cli, report
from unplugcheck.drill import probes, result, runner
from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.rubric import Rubric, evaluate
from unplugcheck.scan import run

FAKE = Path(__file__).parent / "fixtures" / "fake_stack.py"
DRILL_SCHEMA = json.loads(resources.files("unplugcheck").joinpath("schema/drill.schema.json").read_text())
REPORT_SCHEMA = json.loads(resources.files("unplugcheck").joinpath("schema/report.schema.json").read_text())


def _userns() -> bool:
    if not sys.platform.startswith("linux") or not shutil.which("unshare"):
        return False
    try:
        return subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--fork", "true"],
                              capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


needs_userns = pytest.mark.skipif(not _userns(), reason="unprivileged user and network namespaces not available")


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _opts(mode: str, api: str = "ollama", **kw) -> runner.Options:
    port = _free_port()
    rt = "ollama" if api == "ollama" else "openai"
    return runner.Options(runtime=rt, start=[sys.executable, str(FAKE), str(port), mode, api],
                          url=f"http://127.0.0.1:{port}", ready_timeout=20, probe_timeout=20, context="smoke-test", **kw)


def _drill(opts: runner.Options) -> dict:
    denied, control, facts = runner.run(opts)
    body, meta = result.build({**facts, "runtime": opts.runtime, "backend": opts.backend, "context": opts.context,
                               "label": "test", "base_url": opts.base_url}, denied, control)
    rep = result.to_report(body, meta)
    jsonschema.validate(json.loads(result.to_json(rep)), DRILL_SCHEMA)
    return rep


# --------------------------------------------------------------------------- end to end (namespaces)
@needs_userns
def test_drill_passes_for_offline_stack():
    rep = _drill(_opts("ok", embedding=True))
    b = rep["body"]
    run0 = b["runs"][0]
    assert run0["network"] == "denied"
    assert run0["isolation"]["interfaces"] == ["lo"] and run0["isolation"]["route_out"] is False
    assert run0["isolation"]["dns_logged"] is True
    assert [p["status"] for p in run0["probes"]] == ["pass", "pass", "pass", "pass"]
    assert b["verdict"]["result"] == "passed" and b["breakers"] == []
    assert b["stack"]["version"] == "9.9.9-fake"
    assert b["stack"]["executable_sha256"].startswith("sha256:")


@needs_userns
def test_drill_records_startup_dependency_and_maps_to_uc_b07():
    rep = _drill(_opts("needs-net"))
    b = rep["body"]
    assert b["runs"][0]["probes"][0]["id"] == "start" and b["runs"][0]["probes"][0]["status"] == "fail"
    assert {"name": "huggingface.co", "type": "A", "phase": "startup"} in b["runs"][0]["dns_queries"]
    assert b["verdict"]["result"] == "failed"
    assert b["verdict"]["findings"][0]["hosts"] == ["huggingface.co"]
    assert b["breakers"] == ["UC-B07"]
    assert any("Temporary failure" in s for s in b["runs"][0]["log_signs"])


@needs_userns
def test_control_run_separates_network_failures_from_broken_stacks():
    rep = _drill(_opts("needs-net", control=True))
    f = rep["body"]["verdict"]["findings"][0]
    assert f["attributed_to_network"] and "control run" in f["why"]
    assert [r["network"] for r in rep["body"]["runs"]] == ["denied", "allowed"]

    broken = _drill(_opts("broken", control=True))
    assert broken["body"]["verdict"]["result"] == "inconclusive"
    assert broken["body"]["breakers"] == []


@needs_userns
def test_optional_lookups_are_recorded_without_failing():
    rep = _drill(_opts("optional"))
    v = rep["body"]["verdict"]
    assert v["result"] == "passed"
    assert v["attempted_hosts"] == ["telemetry.example.com"]


@needs_userns
def test_failure_during_completion_is_attributed_to_that_probe():
    rep = _drill(_opts("slow-net", api="openai"))
    v = rep["body"]["verdict"]
    assert v["result"] == "failed"
    assert v["findings"] == [{"probe": "completion", "attributed_to_network": True, "hosts": ["huggingface.co"],
                              "why": "the stack tried to reach huggingface.co"}]
    lm = rep["body"]["runs"][0]["probes"][1]
    assert lm["id"] == "list_models" and lm["status"] == "pass"
    comp = rep["body"]["runs"][0]["probes"][2]
    assert comp["model"] == "tiny.gguf"  # a local path is reduced to its file name


@needs_userns
def test_smoke_command_runs_inside_the_sandbox(tmp_path):
    opts = _opts("ok", smoke=f"{sys.executable} -c \"import socket,sys; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
                            "s.connect(('192.0.2.1', 9))\"")
    rep = _drill(opts)
    smoke = rep["body"]["runs"][0]["probes"][-1]
    assert smoke["id"] == "smoke" and smoke["status"] == "fail"  # no route out inside the sandbox


@needs_userns
def test_cli_drill_writes_report_and_exit_status(tmp_path, capsys):
    port = _free_port()
    rc = cli.main(["drill", "--runtime", "ollama", "--start", f"{sys.executable} {FAKE} {port} needs-net",
                   "--url", f"http://127.0.0.1:{port}", "--ready-timeout", "20", "--context", "smoke-test",
                   "--env", "SOME_TOKEN=do-not-record-this", "--out", str(tmp_path)])
    assert rc == 5
    out = capsys.readouterr().out
    assert "FAILED" in out and "SMOKE TEST, not a lab finding" in out and "UC-B07" in out
    text = (tmp_path / "unplugcheck-drill.json").read_text()
    assert "do-not-record-this" not in text and "SOME_TOKEN" in text
    assert str(FAKE.parent) not in text  # no directory layout in the report


# --------------------------------------------------------------------------- analysis (synthetic)
def _run(network, probes_, dns=(), log_hosts=(), log_signs=()):
    return {"network": network, "isolation": {"interfaces": ["lo"], "route_out": False, "dns_logged": True},
            "probes": probes_, "dns_queries": [{"name": n, "type": "A", "phase": ph} for n, ph in dns],
            "log_signs": list(log_signs), "log_hosts": list(log_hosts), "notes": [], "version": "1.0"}


def _p(pid, status, detail=""):
    return {"id": pid, "status": status, "detail": detail, "http_status": None}


OK = [_p("start", "pass"), _p("list_models", "pass"), _p("completion", "pass")]


def test_analyse_unattributed_failure_is_inconclusive():
    v = result.analyse("ollama", _run("denied", [_p("start", "fail", "exited with status 1")]), None)
    assert v["result"] == "inconclusive" and not v["findings"][0]["attributed_to_network"]


def test_analyse_network_error_text_attributes_failure():
    v = result.analyse("ollama", _run("denied", [_p("start", "pass"), _p("list_models", "pass"),
                                                  _p("completion", "fail", "dial tcp: lookup registry.ollama.ai on 127.0.0.1:53")]), None)
    assert v["result"] == "failed" and v["findings"][0]["attributed_to_network"]


def test_analyse_control_overrides_hints():
    denied = _run("denied", [_p("start", "fail")], dns=[("huggingface.co", "startup")])
    control = _run("allowed", [_p("start", "fail")])
    v = result.analyse("vllm", denied, control)
    assert v["result"] == "inconclusive"
    assert v["findings"][0]["hosts"] == ["huggingface.co"]


def test_analyse_needs_an_inference_probe():
    v = result.analyse("open-webui", _run("denied", [_p("start", "pass"), _p("list_models", "skipped"),
                                                       _p("completion", "skipped")]), None)
    assert v["result"] == "inconclusive"


def test_analyse_ignores_local_names():
    denied = _run("denied", OK, dns=[("ollama", "startup"), ("db.internal", "startup"), ("1.0.0.127.in-addr.arpa", "startup")])
    assert result.analyse("ollama", denied, None)["attempted_hosts"] == []


def test_aborted_when_a_route_exists():
    v = result.analyse("ollama", {**_run("denied", []), "aborted": "a route to the Internet exists"}, None)
    assert v["result"] == "inconclusive"


# --------------------------------------------------------------------------- merge and rubric
def _report_file(tmp_path, runtime, denied, control=None, context="lab", name="d.json") -> Path:
    body, meta = result.build({"runtime": runtime, "backend": "unshare", "context": context, "label": "",
                               "base_url": "http://127.0.0.1:1"}, denied, control)
    rep = result.to_report(body, meta)
    jsonschema.validate(json.loads(result.to_json(rep)), DRILL_SCHEMA)
    path = tmp_path / name
    path.write_text(result.to_json(rep))
    return path


def _ledger_l3() -> Ledger:
    led = Ledger()
    led.add(Row(id="model:x", area="model", component="llama.cpp", target="x.gguf", description="m", tags=[],
                evidence=[Evidence("observed", "file", "")]))
    return led


def _evaluate(led, drills, names=frozenset({"llama.cpp"})):
    return evaluate(led, Rubric.load(), runtimes_found=True, models_found=1, drills=drills, runtime_names=set(names))


def test_level_l4_needs_passing_drill_for_every_runtime(tmp_path):
    led = _ledger_l3()
    assert _evaluate(led, None)["level"] == "L3"
    rep = result.load(_report_file(tmp_path, "llama.cpp", _run("denied", OK)))
    entry = result.apply(led, rep)
    s = _evaluate(led, [entry])
    assert s["level"] == "L4" and s["drill"]["l4_possible"]
    assert all(n["breaker"] != "UC-B07" for n in s["not_assessed"])
    s2 = _evaluate(_ledger_l3(), [entry], names={"llama.cpp", "ollama"})
    assert s2["level"] == "L3" and s2["drill"]["uncovered_runtimes"] == ["ollama"]


def test_failed_drill_caps_at_l1_with_rows(tmp_path):
    led = _ledger_l3()
    denied = _run("denied", [_p("start", "fail")], dns=[("huggingface.co", "startup"), ("t.example.org", "startup")])
    control = _run("allowed", OK)
    entry = result.apply(led, result.load(_report_file(tmp_path, "llama.cpp", denied, control)))
    s = _evaluate(led, [entry])
    assert s["level"] == "L1"
    assert s["caps"] == [{"breaker": "UC-B07", "cap": "L1",
                          "rows": ["egress:drill:llama.cpp:huggingface.co", "egress:drill:llama.cpp:t.example.org"]}]
    row = {r.id: r for r in led.rows}["egress:drill:llama.cpp:huggingface.co"]
    assert row.grade == "observed" and row.requirement == "runtime_required"


def test_attempted_host_contradicts_disabled_row(tmp_path):
    led = _ledger_l3()
    led.add(Row(id="telemetry:x:stats", area="telemetry", component="x", target="stats.example.com", description="t",
                status="disabled", tags=["vendor-outbound-default"], evidence=[Evidence("configured", "env", "")]))
    entry = result.apply(led, result.load(_report_file(tmp_path, "llama.cpp", _run("denied", OK, dns=[("stats.example.com", "startup")]))))
    rows = {r.id: r for r in led.rows}
    assert rows["telemetry:x:stats"].status == "enabled" and "contradicted-by-drill" in rows["telemetry:x:stats"].tags
    assert rows["egress:drill:llama.cpp:stats.example.com"].requirement == "runtime_optional"
    s = _evaluate(led, [entry])
    assert s["level"] == "L1" and s["caps"][0]["breaker"] == "UC-B03"


def test_edited_drill_report_is_refused(tmp_path):
    path = _report_file(tmp_path, "ollama", _run("denied", OK))
    doc = json.loads(path.read_text())
    doc["body"]["verdict"]["result"] = "passed" if doc["body"]["verdict"]["result"] != "passed" else "failed"
    path.write_text(json.dumps(doc))
    with pytest.raises(result.DrillError, match="hash"):
        result.load(path)


def test_scan_with_drill_validates_and_shows_section(host, tmp_path):
    good = _report_file(tmp_path, "ollama", _run("denied", OK), context="smoke-test", name="a.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    rep = report.build(run(HostContext(root=host, drills=[str(good), str(bad)])))
    jsonschema.validate(json.loads(report.to_json(rep)), REPORT_SCHEMA)
    dr = rep["body"]["summary"]["drill"]
    assert [d["runtime"] for d in dr["drills"]] == ["ollama"]
    assert dr["uncovered_runtimes"] == ["vllm"] and not dr["lab_only"]
    assert any("drill report not used" in x for x in rep["body"]["limitations"])
    md = report.to_markdown(rep)
    assert "## Disconnect drill" in md and "SMOKE TEST" in md


def test_scan_without_drill_lists_uc_b07_as_not_assessed(host):
    s = run(HostContext(root=host))["summary"]
    assert s["drill"] is None
    assert [n["breaker"] for n in s["not_assessed"]] == ["UC-B07"]


# --------------------------------------------------------------------------- safety helpers
def test_display_argv_masks_secrets_and_paths():
    shown = runner.display_argv(["/opt/bin/vllm", "serve", "--api-key", "sk-abc", "--hf-token=hf_x", "/srv/models/m.gguf",
                                 "--host", "127.0.0.1"])
    assert shown == ["vllm", "serve", "--api-key", "[redacted]", "--hf-token=[redacted]", "m.gguf", "--host", "127.0.0.1"]


def test_redact_log_lines():
    line = probes.redact("GET https://h.example/x?token=abc key=supersecret " + "A" * 40)
    assert "abc" not in line and "supersecret" not in line and "A" * 40 not in line


def test_docker_args_that_change_networking_are_refused():
    for bad in (["--network", "host"], ["--net=host"], ["-p", "80:80"], ["--privileged"], ["--cap-add", "NET_ADMIN"]):
        with pytest.raises(runner.DrillSetupError):
            runner.check_docker_args(bad)
    runner.check_docker_args(["-v", "ollama:/root/.ollama", "-e", "OLLAMA_NOPRUNE=1"])


def test_unshare_backend_needs_a_start_command():
    with pytest.raises(runner.DrillSetupError, match="--start"):
        runner.run(runner.Options(runtime="ollama"))


def test_logging_resolver_answers_servfail():
    q = bytes.fromhex("abcd01000001000000000000") + b"\x0bhuggingface\x02co\x00" + b"\x00\x01\x00\x01"
    reply = probes._record(q)
    assert reply[:2] == b"\xab\xcd" and reply[3] & 0x0F == 2 and reply[2] & 0x80
    assert probes._dns[-1]["name"] == "huggingface.co" and probes._dns[-1]["type"] == "A"


def test_url_must_be_loopback():
    with pytest.raises(runner.DrillSetupError, match="loopback"):
        runner.run(runner.Options(runtime="ollama", start=["true"], url="http://api.example.com:11434"))


def _fake_docker(tmp_path, monkeypatch) -> str:
    if not shutil.which("nsenter"):
        pytest.skip("nsenter not available")
    exe = tmp_path / "docker"
    exe.write_text(f"#!{sys.executable}\nimport runpy; runpy.run_path({str(FAKE.parent / 'fake_docker.py')!r}, run_name='__main__')\n")
    exe.chmod(0o755)
    monkeypatch.setenv("FAKE_DOCKER_STATE", str(tmp_path / "state"))
    return str(exe)


@needs_userns
def test_docker_backend_flow(tmp_path, monkeypatch):
    docker = _fake_docker(tmp_path, monkeypatch)
    port = _free_port()
    opts = runner.Options(runtime="ollama", backend="docker", image="ollama/ollama:0.0-fake", docker_bin=docker,
                          container_cmd=[sys.executable, str(FAKE), str(port), "ok"], url=f"http://127.0.0.1:{port}",
                          docker_args=["-v", "ollama:/root/.ollama"], smoke="exit 0", embedding=True,
                          ready_timeout=20, probe_timeout=20, context="smoke-test")
    rep = _drill(opts)
    b = rep["body"]
    assert b["verdict"]["result"] == "passed"
    assert [p["id"] for p in b["runs"][0]["probes"]] == ["start", "list_models", "completion", "embedding", "smoke"]
    assert b["runs"][0]["isolation"]["interfaces"] == ["lo"]
    assert b["stack"]["image_id"] == "sha256:" + "f" * 64
    calls = [json.loads(x) for x in (tmp_path / "state/calls.jsonl").read_text().splitlines()]
    probe = next(c for c in calls if c[0] == "run" and "-i" in c)
    for flag in ("--network", "--pull", "--cap-drop", "--read-only"):
        assert flag in probe
    assert probe[probe.index("--network") + 1] == "none" and probe[probe.index("--pull") + 1] == "never"
    stack = next(c for c in calls if c[0] == "run" and "-d" in c)
    assert stack[stack.index("--network") + 1].startswith("container:unplugcheck-drill-")
    assert any(a.endswith(":/etc/resolv.conf:ro") for a in stack)
    assert any(c[:2] == ["rm", "-f"] for c in calls)


@needs_userns
def test_docker_backend_reads_stack_logs_on_failure(tmp_path, monkeypatch):
    docker = _fake_docker(tmp_path, monkeypatch)
    port = _free_port()
    opts = runner.Options(runtime="ollama", backend="docker", image="x", docker_bin=docker, ready_timeout=8,
                          container_cmd=[sys.executable, str(FAKE), str(port), "needs-net"], url=f"http://127.0.0.1:{port}")
    b = _drill(opts)["body"]
    assert b["runs"][0]["probes"][0]["status"] == "fail"
    assert "huggingface.co" in b["runs"][0]["log_hosts"]
    assert b["verdict"]["result"] == "failed" and b["breakers"] == ["UC-B07"]
