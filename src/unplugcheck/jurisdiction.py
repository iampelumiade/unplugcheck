"""Resolve hosts and model namespaces to a controlling organisation and jurisdiction.

The data comes from the bundled, sourced dataset (data/jurisdiction). When a
lookup fails the answer is ``None`` and the report says "unknown"; nothing is
guessed.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources

import yaml

from unplugcheck.netutil import is_local_host


@dataclass
class Dataset:
    version: str
    orgs: dict
    domains: dict  # domain suffix -> org id
    hf_orgs: dict  # lower-case namespace -> org id

    @classmethod
    def load(cls, text: str | None = None) -> Dataset:
        if text is None:
            text = resources.files("unplugcheck").joinpath("data/jurisdiction/v0.yaml").read_text(encoding="utf-8")
        doc = yaml.safe_load(text)
        orgs = {o["id"]: o for o in doc["organisations"]}
        domains: dict = {}
        hf: dict = {}
        for o in doc["organisations"]:
            for d in o.get("domains", []):
                domains[d["name"].lower()] = o["id"]
            for h in o.get("hf_orgs", []):
                hf[h["name"].lower()] = o["id"]
        return cls(version=str(doc["version"]), orgs=orgs, domains=domains, hf_orgs=hf)

    # ------------------------------------------------------------------
    def org_for_host(self, host: str) -> str | None:
        host = (host or "").lower().rstrip(".")
        best = None
        for suffix, org in self.domains.items():
            if host == suffix or host.endswith("." + suffix):
                if best is None or len(suffix) > len(best[0]):
                    best = (suffix, org)
        return best[1] if best else None

    def org_for_hf_namespace(self, namespace: str) -> str | None:
        return self.hf_orgs.get((namespace or "").lower())

    def controller(self, org_id: str | None) -> dict | None:
        if not org_id or org_id not in self.orgs:
            return None
        o = self.orgs[org_id]
        chain = []
        parent = o.get("parent")
        seen = {org_id}
        while parent and parent in self.orgs and parent not in seen:
            seen.add(parent)
            p = self.orgs[parent]
            chain.append({"id": parent, "name": p["name"], "country": p.get("country")})
            parent = p.get("parent")
        return {"id": org_id, "name": o["name"], "parents": chain}

    def jurisdiction(self, org_id: str | None) -> dict | None:
        if not org_id or org_id not in self.orgs:
            return None
        o = self.orgs[org_id]
        return {
            "country": o.get("country"),
            "basis": o.get("basis"),
            "also": sorted(c["country"] for c in o.get("other_countries", [])),
            "dataset_record": org_id,
        }

    def resolve_host(self, host: str) -> tuple[dict | None, dict | None]:
        """Return (controller, jurisdiction) for a host name."""
        if is_local_host(host):
            return (
                {"id": "operator", "name": "this operator (local or private address)", "parents": []},
                {"country": "local", "basis": "loopback, private or single-label address", "also": [], "dataset_record": None},
            )
        org = self.org_for_host(host)
        return self.controller(org), self.jurisdiction(org)
