import json
import os
from pathlib import Path

import jsonschema
import pytest
from conftest import DAVE_JSON, docker_state, gpu_host, mcp_home

from unplugcheck import report
from unplugcheck.exporters import cyclonedx, html, sarif
from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run

SCHEMAS = Path(__file__).parent / "schemas"


@pytest.fixture
def full_report(host, tmp_path):
    gpu_host(host)
    mcp_home(host / "home/alice")
    docker_state(host)
    (tmp_path / "dave.json").write_text(json.dumps(DAVE_JSON))
    return report.build(run(HostContext(root=host, imports=[str(tmp_path / "dave.json")])))


def cdx_validator():
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    resources = []
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        doc = json.loads((SCHEMAS / name).read_text())
        resources.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT7)))
    bom = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text())
    return jsonschema.Draft7Validator(bom, registry=Registry().with_resources(resources))


def test_cyclonedx_validates_against_official_schema(full_report):
    doc = json.loads(cyclonedx.render(full_report))
    errors = sorted(cdx_validator().iter_errors(doc), key=str)
    assert not errors, errors[:3]
    types = {c["type"] for c in doc["components"]}
    assert {"machine-learning-model", "device", "device-driver", "firmware", "platform", "application", "container"} <= types
    model = next(c for c in doc["components"] if c["type"] == "machine-learning-model" and c["name"].endswith("tiny:latest"))
    assert model["hashes"][0]["alg"] == "SHA-256" and model["supplier"]["name"] == "Meta Platforms"
    hf = next(c for c in doc["components"] if c.get("purl", "").startswith("pkg:huggingface/mistralai"))
    assert hf["licenses"] == [{"license": {"name": "apache-2.0"}}]
    svc = {s["bom-ref"]: s for s in doc["services"]}
    assert svc["uc:cloud_api:vllm:api.openai.com"]["x-trust-boundary"] is True
    assert svc["uc:update_channel:apt:10.0.0.5"]["x-trust-boundary"] is False


def test_cyclonedx_serial_is_deterministic(full_report):
    a = json.loads(cyclonedx.render(full_report))
    b = json.loads(cyclonedx.render(dict(full_report, meta={**full_report["meta"], "generated_at": "2030-01-01T00:00:00+00:00"})))
    assert a["serialNumber"] == b["serialNumber"]


def test_sarif_structure(full_report):
    doc = json.loads(sarif.render(full_report))
    assert doc["version"] == "2.1.0"
    run_ = doc["runs"][0]
    rule_ids = [r["id"] for r in run_["tool"]["driver"]["rules"]]
    assert {"UC-B02", "UC-B03", "UC-B05", "UC-B06"} <= set(rule_ids)
    for res in run_["results"]:
        assert run_["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning")
        assert res["partialFingerprints"]["unplugcheckRow/v1"]
    apt = next(r for r in run_["results"] if r["locations"][0]["logicalLocations"][0]["name"] == "update_channel:apt:archive.ubuntu.com")
    assert apt["locations"][0]["physicalLocation"]["artifactLocation"] == {"uri": "etc/apt/sources.list", "uriBaseId": "HOSTROOT"}
    assert run_["originalUriBaseIds"]["HOSTROOT"]["uri"] == "file:///"


@pytest.mark.skipif(not os.environ.get("UNPLUGCHECK_SARIF_SCHEMA"),
                    reason="set UNPLUGCHECK_SARIF_SCHEMA to validate (see tests/schemas/README.md)")
def test_sarif_validates_against_oasis_schema(full_report):
    schema = json.loads(Path(os.environ["UNPLUGCHECK_SARIF_SCHEMA"]).read_text())
    jsonschema.validate(json.loads(sarif.render(full_report)), schema)


def test_html_is_self_contained_and_escaped(full_report):
    rep = json.loads(json.dumps(full_report))
    rep["body"]["ledger"][0]["target"] = '<script>alert("x")</script>'
    page = html.render(rep)
    low = page.lower()
    assert "<script" not in low and "src=" not in low and "<link" not in low and "@import" not in low and "url(" not in low
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page
    assert "does not certify" in page and "Imported: dave" in page and "Containers" in page


def test_cli_out_writes_all_formats(host, tmp_path, capsys):
    from unplugcheck import cli
    out = tmp_path / "out"
    assert cli.main(["scan", "--root", str(host), "--out", str(out)]) == 0
    names = sorted(p.name for p in out.iterdir())
    assert names == ["unplugcheck-report.cdx.json", "unplugcheck-report.html", "unplugcheck-report.json",
                     "unplugcheck-report.md", "unplugcheck-report.sarif"]
    for fmt in ("html", "sarif", "cyclonedx"):
        cli.main(["scan", "--root", str(host), "--format", fmt, "--hash", "skip"])
        assert capsys.readouterr().out.strip()
