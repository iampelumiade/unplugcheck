import json

from unplugcheck import cli, diff, report
from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run


def test_no_change_no_regression(host):
    a = report.build(run(HostContext(root=host)))
    d = diff.compare(a, report.build(run(HostContext(root=host))))
    assert not d["regression"] and d["rows_changed"] == [] and d["rows_added"] == []


def test_feature_switched_back_on_is_regression(host, tmp_path):
    before = report.build(run(HostContext(root=host)))
    env = host / "proc/4242/environ"
    env.write_bytes(env.read_bytes().replace(b"VLLM_NO_USAGE_STATS=1", b"VLLM_NO_USAGE_STATS=0"))
    after = report.build(run(HostContext(root=host)))
    d = diff.compare(before, after)
    assert d["regression"] and d["switched_back_on"] == ["telemetry:vllm:stats.vllm.ai"]
    ch = {c["id"]: c["changes"] for c in d["rows_changed"]}
    assert ch["telemetry:vllm:stats.vllm.ai"]["status"] == {"before": "disabled", "after": "enabled"}
    assert "REGRESSION" in diff.to_text(d)


def test_improvement_is_not_regression(host):
    before = report.build(run(HostContext(root=host)))
    (host / "etc/systemd/system/ollama.service.d/override.conf").write_text(
        '[Service]\nEnvironment="OLLAMA_NO_CLOUD=1"\n')
    d = diff.compare(before, report.build(run(HostContext(root=host))))
    assert not d["regression"]
    assert {c["id"] for c in d["rows_changed"]} >= {"cloud_api:ollama:ollama.com"}


def test_model_digest_change_detected(host):
    before = report.build(run(HostContext(root=host)))
    blob = next((host / "home/alice/.ollama/models/blobs").glob("sha256-*"))
    model_blob = max((host / "home/alice/.ollama/models/blobs").glob("sha256-*"), key=lambda p: p.stat().st_size)
    assert blob
    model_blob.write_bytes(model_blob.read_bytes() + b"\0")
    d = diff.compare(before, report.build(run(HostContext(root=host))))
    assert any("sha256" in c["changes"] for c in d["rows_changed"])


def test_cli_baseline_and_diff(host, tmp_path, capsys):
    out = tmp_path / "base"
    cli.main(["scan", "--root", str(host), "--out", str(out)])
    base = out / "unplugcheck-report.json"
    env = host / "proc/4242/environ"
    env.write_bytes(env.read_bytes().replace(b"VLLM_NO_USAGE_STATS=1", b"X=1"))
    capsys.readouterr()
    assert cli.main(["scan", "--root", str(host), "--baseline", str(base), "--fail-on-regression"]) == 4
    assert "REGRESSION" in capsys.readouterr().out
    out2 = tmp_path / "new"
    cli.main(["scan", "--root", str(host), "--baseline", str(base), "--out", str(out2)])
    rep = json.loads((out2 / "unplugcheck-report.json").read_text())
    assert rep["baseline_diff"]["regression"] is True
    assert "Change since baseline" in (out2 / "unplugcheck-report.md").read_text()
    capsys.readouterr()
    assert cli.main(["diff", str(base), str(out2 / "unplugcheck-report.json")]) == 4
    assert cli.main(["diff", str(base), str(base), "--format", "json"]) == 0


def test_diff_rejects_non_reports(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("{}")
    assert cli.main(["diff", str(p), str(p)]) == 2
