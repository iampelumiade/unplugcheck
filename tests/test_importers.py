import hashlib
import json

import pytest
from conftest import DAVE_JSON, DAVE_SARIF, ISCOOKED_JSON, cyclonedx_bom, docker_state, egress_lines

from unplugcheck import importers
from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run


def rows(body):
    return {r["id"]: r for r in body["ledger"]}


def dump(path, obj):
    path.write_text(json.dumps(obj) if not isinstance(obj, str) else obj)
    return path


def test_detect_kinds(tmp_path):
    assert importers.detect(dump(tmp_path / "d.json", DAVE_JSON)) == "dave"
    assert importers.detect(dump(tmp_path / "d.sarif", DAVE_SARIF)) == "sarif"
    assert importers.detect(dump(tmp_path / "i.json", ISCOOKED_JSON)) == "iscooked"
    assert importers.detect(dump(tmp_path / "c.json", cyclonedx_bom("0" * 64))) == "cyclonedx"
    assert importers.detect(dump(tmp_path / "e.jsonl", egress_lines())) == "egress"
    with pytest.raises(importers.ImportError_):
        importers.detect(dump(tmp_path / "x.json", {"hello": 1}))


def test_dave_and_sarif_findings_do_not_change_level(host, tmp_path):
    base = run(HostContext(root=host))
    body = run(HostContext(root=host, imports=[str(dump(tmp_path / "d.json", DAVE_JSON)),
                                               "sarif:" + str(dump(tmp_path / "d.sarif", DAVE_SARIF))]))
    assert body["summary"] == base["summary"]
    imps = {i["kind"]: i for i in body["imports"]}
    assert imps["dave"]["findings_by_severity"] == {"high": 1, "medium": 1}
    assert imps["dave"]["findings"][0]["location"] == "compose.yaml:7 [ollama]"
    assert "Dave's own grade: C (52/100)" in imps["dave"]["notes"]
    assert imps["sarif"]["findings"][0]["severity"] == "low"  # level from the rule's defaultConfiguration
    assert imps["sarif"]["findings"][0]["location"] == "stack/compose.yaml:3"
    assert imps["dave"]["file"] == "d.json"
    assert imps["dave"]["sha256"] == "sha256:" + hashlib.sha256((tmp_path / "d.json").read_bytes()).hexdigest()
    assert "sk-thisisaverysecret" not in json.dumps(body)


def test_iscooked_keeps_problem_states_only(tmp_path):
    body = run(HostContext(root=tmp_path / "r", imports=["iscooked:" + str(dump(tmp_path / "i.json", ISCOOKED_JSON))]))
    imp = body["imports"][0]
    assert [f["source_status"] for f in imp["findings"]] == ["critical", "warning", "unknown"]
    assert imp["findings"][0]["severity"] == "critical"
    assert any("higher means more exposed" in n for n in imp["notes"])


def test_iscooked_incomplete_rejected(tmp_path):
    bad = dict(ISCOOKED_JSON, completed=False)
    body = run(HostContext(root=tmp_path / "r", imports=[str(dump(tmp_path / "i.json", bad))]))
    assert body["imports"] == []
    assert any("incomplete" in x for x in body["limitations"])


def test_egress_contradicts_configuration(tmp_path):
    root = tmp_path / "h"
    docker_state(root)
    logs = tmp_path / "logs"
    logs.mkdir()
    dump(logs / "2026-11-28.jsonl", egress_lines())
    body = run(HostContext(root=root, imports=["egress:" + str(logs)]))
    r = rows(body)
    stats = r["telemetry:vllm:stats.vllm.ai"]
    assert stats["status"] == "enabled" and "contradicted-by-egress" in stats["tags"]
    assert "UC-B03" in stats["breakers"]
    eg = r["egress:vllm:stats.vllm.ai"]
    assert eg["attributes"]["connections"] == 4 and eg["evidence_grade"] == "observed"
    assert eg["attributes"]["first_seen"] == "2026-11-28T09:00:01" and eg["attributes"]["last_seen"] == "2026-11-28T10:00:01"
    assert eg["attributes"]["matches_rows"] == ["telemetry:vllm:stats.vllm.ai"]
    assert eg["jurisdiction"]["country"] is None and eg["controller"]["id"] == "vllm-project"
    assert r["egress:ollama:registry.ollama.ai"]["controller"]["id"] == "ollama"
    assert "no-dns-name" in r["egress:my-agent:93.184.215.14"]["tags"]
    assert not any(k.endswith("nas.lan") for k in r)  # private destinations are not rows
    assert any("not llm-egress-watch records" in n for n in body["imports"][0]["notes"])


def test_cyclonedx_matches_host_digest_and_adds_declared_models(host, tmp_path):
    from unplugcheck.hostctx import HostContext as H
    first = rows(run(H(root=host)))
    digest = first["model:ollama:registry.ollama.ai/library/tiny:latest"]["attributes"]["files"][0]["sha256"]
    bom = dump(tmp_path / "bom.json", cyclonedx_bom(digest.removeprefix("sha256:")))
    body = run(H(root=host, imports=[str(bom)]))
    r = rows(body)
    tiny = r["model:ollama:registry.ollama.ai/library/tiny:latest"]
    assert any(e["grade"] == "declared" and "SHA-256 matches" in e["detail"] for e in tiny["evidence"])
    qwen = r["model:cyclonedx:Qwen/Qwen2.5-7B-Instruct"]
    assert qwen["attributes"]["licence"] == "Apache-2.0" and qwen["controller"]["id"] == "alibaba-group"
    assert qwen["evidence_grade"] == "declared" and "not-found-on-host" in qwen["tags"]
    mystery = r["model:cyclonedx:mystery-model"]
    assert {"licence-unknown", "origin-unknown"} <= set(mystery["tags"]) and mystery["breakers"] == []
    assert "UC-B02" not in r["cloud_api:cyclonedx:api.openai.com"]["breakers"]  # declared service, not known to be AI config
    assert body["imports"][0]["tool"] == "cisco-aibom"
    assert any("non-model component" in n for n in body["imports"][0]["notes"])


def test_cyclonedx_fills_missing_licence(tmp_path):
    from unplugcheck.formats import gguf
    root = tmp_path / "h"
    (root / "srv").mkdir(parents=True)
    gguf.write_minimal(root / "srv/m.gguf", {"general.name": "M"})
    d = hashlib.sha256((root / "srv/m.gguf").read_bytes()).hexdigest()
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "machine-learning-model", "name": "m", "hashes": [{"alg": "SHA-256", "content": d}],
         "licenses": [{"license": {"id": "MIT"}}], "purl": "pkg:huggingface/acme/m"}]}
    body = run(HostContext(root=root, extra_model_dirs=[root / "srv"], imports=[str(dump(tmp_path / "b.json", bom))]))
    m = next(r for r in body["ledger"] if r["area"] == "model")
    assert m["attributes"]["licence"] == "MIT" and "licence-unknown" not in m["tags"]
    assert "origin-unknown" not in m["tags"]


def test_missing_file_is_a_limitation(tmp_path):
    body = run(HostContext(root=tmp_path, imports=["dave:/nonexistent/x.json"]))
    assert any("import failed" in x for x in body["limitations"])


def test_scrub():
    assert "[redacted]" in importers.scrub("token sk-abcdefghijklmnopqrstuv here")
    assert importers.scrub("word " * 100).endswith("…")
    assert importers.scrub("/home/alice/projects/some/long/path/to/a/config/file.yaml") == \
        "/home/alice/projects/some/long/path/to/a/config/file.yaml"
