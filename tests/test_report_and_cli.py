import json
from importlib import resources

import jsonschema

from unplugcheck import cli, report
from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run

SCHEMA = json.loads(resources.files("unplugcheck").joinpath("schema/report.schema.json").read_text())


def test_report_validates_against_schema(host):
    rep = report.build(run(HostContext(root=host)))
    jsonschema.validate(json.loads(report.to_json(rep)), SCHEMA)


def test_empty_report_validates(tmp_path):
    rep = report.build(run(HostContext(root=tmp_path)))
    jsonschema.validate(json.loads(report.to_json(rep)), SCHEMA)


def test_markdown_has_disclaimer_and_table(host):
    md = report.to_markdown(report.build(run(HostContext(root=host))))
    assert "does not certify" in md
    assert "| Area | Component |" in md
    assert "sk-secret" not in md


def test_cli_scan_writes_reports(host, tmp_path, capsys):
    out = tmp_path / "out"
    rc = cli.main(["scan", "--root", str(host), "--out", str(out)])
    assert rc == 0
    printed = capsys.readouterr().out
    assert "level L1" in printed and "Not a certification" in printed
    data = json.loads((out / "unplugcheck-report.json").read_text())
    assert data["body"]["summary"]["level"] == "L1"
    assert (out / "unplugcheck-report.md").exists()


def test_cli_fail_below(host):
    assert cli.main(["scan", "--root", str(host), "--fail-below", "L2"]) == 3
    assert cli.main(["scan", "--root", str(host), "--fail-below", "L1"]) == 0


def test_cli_json_output(host, capsys):
    cli.main(["scan", "--root", str(host), "--format", "json", "--hash", "skip"])
    data = json.loads(capsys.readouterr().out)
    assert data["body"]["tool"]["name"] == "unplugcheck"


def test_cli_rubric(capsys):
    assert cli.main(["rubric"]) == 0
    out = capsys.readouterr().out
    assert "not a standard" in out and "UC-B07" in out
