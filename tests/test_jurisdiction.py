import re

import pytest

from unplugcheck.jurisdiction import Dataset

DATA = Dataset.load()


def test_dataset_size_and_sources():
    assert 30 <= len(DATA.orgs) <= 60
    for org in DATA.orgs.values():
        assert org["sources"], org["id"]
        assert org["reviewed"]
        assert org.get("basis"), org["id"]
        assert org["country"] is None or re.fullmatch(r"[A-Z]{2}", org["country"]), org["id"]
        for s in org["sources"]:
            assert s["url"].startswith("https://") and s["supports"]
        for d in org["domains"]:
            assert d["source"].startswith("https://") and d["supports"], d
        for h in org["hf_orgs"]:
            assert h["source"].startswith("https://"), h
        if org.get("parent"):
            assert org["parent"] in DATA.orgs, org["id"]


@pytest.mark.parametrize("host,org,country", [
    ("registry.ollama.ai", "ollama", "US"),
    ("huggingface.co", "hugging-face", "US"),
    ("api.mistral.ai", "mistral-ai", "FR"),
    ("archive.ubuntu.com", "canonical", "GB"),
    ("stats.vllm.ai", "vllm-project", None),
    ("api.deepseek.com", "deepseek", "CN"),
])
def test_resolve_known_hosts(host, org, country):
    ctrl, jur = DATA.resolve_host(host)
    assert ctrl["id"] == org
    assert jur["country"] == country


def test_unknown_host_is_unknown_not_guessed():
    assert DATA.resolve_host("example.org") == (None, None)


def test_local_host_is_operator():
    ctrl, jur = DATA.resolve_host("10.0.0.5")
    assert ctrl["id"] == "operator" and jur["country"] == "local"


def test_parent_chain():
    ctrl = DATA.controller("deepseek")
    assert ctrl["parents"][0]["id"] == "high-flyer"


def test_hf_namespace_lookup_case_insensitive():
    assert DATA.org_for_hf_namespace("Meta-Llama") == "meta"
    assert DATA.org_for_hf_namespace("bartowski") is None
