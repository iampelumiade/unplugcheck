#!/usr/bin/env python3
"""Maintainer tool: check that every source URL in the jurisdiction dataset resolves.

This makes network requests, so it is NOT part of the scanner and is never run by
`unplugcheck scan`. Run it before tagging a dataset release.
"""
import sys
import urllib.request
from pathlib import Path

import yaml

DATA = Path(__file__).resolve().parents[1] / "src/unplugcheck/data/jurisdiction/v0.yaml"


def urls(doc):
    for org in doc["organisations"]:
        for s in org.get("sources", []):
            yield org["id"], s["url"]
        for d in org.get("domains", []):
            yield org["id"], d["source"]
        for h in org.get("hf_orgs", []):
            yield org["id"], h["source"]


def main() -> int:
    doc = yaml.safe_load(DATA.read_text())
    bad = 0
    for org_id, url in sorted(set(urls(doc))):
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (unplugcheck source check)"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                code = r.status
        except Exception as exc:  # noqa: BLE001 - report every failure
            code = getattr(exc, "code", str(exc))
        ok = code == 200
        bad += not ok
        print(f"{'ok ' if ok else 'BAD'} {code} {org_id:20} {url}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
