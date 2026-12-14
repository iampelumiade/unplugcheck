"""CycloneDX JSON BOMs (1.4 to 1.6), including ML-BOMs from AI-BOM tools.

``machine-learning-model`` components become model rows with the BOM's claims as
``declared`` evidence: licence, supplier or publisher, hashes and a Hugging Face
package URL (``pkg:huggingface/<namespace>/<name>``) when present. When a declared
SHA-256 equals a digest unplugcheck computed for a model file on this host, the claim
is attached to that model row instead, and fills in its licence if none was found.
``services`` with endpoints become cloud_api rows (declared). Other components are
counted, not imported.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import unquote

from unplugcheck.importers import MAX_BYTES, ImportError_, ImportResult, file_digest, scrub
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import host_of, is_local_host, safe_url
from unplugcheck.readfiles import open_regular


def _licence(comp: dict) -> str | None:
    for item in comp.get("licenses") or []:
        if not isinstance(item, dict):
            continue
        if item.get("expression"):
            return str(item["expression"])
        lic = item.get("license") or {}
        if lic.get("id") or lic.get("name"):
            return str(lic.get("id") or lic.get("name"))
    return None


def _sha256(comp: dict) -> str | None:
    for h in comp.get("hashes") or []:
        if isinstance(h, dict) and str(h.get("alg", "")).upper() in ("SHA-256", "SHA256"):
            return str(h.get("content", "")).lower() or None
    return None


def _hf_namespace(purl: str) -> tuple[str | None, str | None]:
    if not purl.startswith("pkg:huggingface/"):
        return None, None
    rest = unquote(purl[len("pkg:huggingface/"):].split("?")[0].split("#")[0])
    name = rest.split("@")[0]
    parts = name.split("/")
    return (parts[0], name) if len(parts) >= 2 else (None, name)


def _walk(components):
    for c in components or []:
        if isinstance(c, dict):
            yield c
            yield from _walk(c.get("components"))


def load(path: Path, ledger: Ledger) -> ImportResult:
    try:
        with open_regular(path) as fh:
            doc = json.loads(fh.read(MAX_BYTES).decode("utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ImportError_(f"{path}: not readable JSON") from exc
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ImportError_(f"{path}: not a CycloneDX JSON BOM")
    tools = (doc.get("metadata") or {}).get("tools")
    tname = ""
    if isinstance(tools, dict):
        tc = tools.get("components") or []
        tname = ", ".join(str(t.get("name")) for t in tc if isinstance(t, dict))
    elif isinstance(tools, list):
        tname = ", ".join(str(t.get("name")) for t in tools if isinstance(t, dict))
    res = ImportResult("cyclonedx", tname or "unknown", f"CycloneDX {doc.get('specVersion', '?')}", str(path), file_digest([path]))
    label = f"CycloneDX BOM {path.name}"

    # digests computed on this host
    by_digest: dict[str, Row] = {}
    for r in ledger.rows:
        if r.area == "model":
            for f in r.attributes.get("files") or []:
                if f.get("sha256") and f.get("sha256_source") == "computed":
                    by_digest[f["sha256"].removeprefix("sha256:").lower()] = r

    others = 0
    for comp in _walk(doc.get("components")):
        if comp.get("type") != "machine-learning-model":
            others += 1
            continue
        name = scrub(comp.get("name"), 120)
        version = scrub(comp.get("version") or "", 60)
        lic = _licence(comp)
        digest = _sha256(comp)
        ns, hf_name = _hf_namespace(str(comp.get("purl") or ""))
        supplier = ((comp.get("supplier") or {}).get("name") or comp.get("publisher") or comp.get("group") or "")
        claims = [f"name {name}{'@' + version if version else ''}"]
        if lic:
            claims.append(f"licence {lic}")
        if hf_name:
            claims.append(f"Hugging Face {hf_name}")
        if supplier:
            claims.append(f"supplier {scrub(supplier, 80)}")
        ev = Evidence("declared", label, "; ".join(claims))
        target_row = by_digest.get(digest) if digest else None
        if target_row is not None:
            target_row.evidence.append(Evidence("declared", label, f"SHA-256 matches BOM component {name}"))
            target_row.evidence.append(ev)
            if lic and "licence-unknown" in target_row.tags:
                target_row.attributes["licence"] = lic
                target_row.attributes["licence_source"] = label
                target_row.tags = [t for t in target_row.tags if t != "licence-unknown"]
            if ns and "origin-unknown" in target_row.tags:
                target_row.attributes["origin_namespaces"] = [ns]
                target_row.tags = [t for t in target_row.tags if t != "origin-unknown"]
            continue
        tags = ["imported", "not-found-on-host"]
        if not lic:
            tags.append("licence-unknown")
        if not ns and not supplier:
            tags.append("origin-unknown")
        attrs = {"licence": lic, "declared_sha256": digest, "purl": comp.get("purl")}
        if ns:
            attrs["origin_namespaces"] = [ns]
            attrs["publisher_namespace"] = ns
        ledger.add(Row(id=f"model:cyclonedx:{hf_name or name}{'@' + version if version else ''}", area="model",
                       component="cyclonedx", target=hf_name or name,
                       description="Model declared in an imported BOM and not matched to a file on this host",
                       status="present", requirement="unknown", tags=tags, attributes=attrs, evidence=[ev]))
        res.rows_added += 1

    for svc in doc.get("services") or []:
        if not isinstance(svc, dict):
            continue
        provider = (svc.get("provider") or {}).get("name") or ""
        for ep in svc.get("endpoints") or []:
            host = host_of(str(ep))
            if not host:
                continue
            local = is_local_host(host)
            ledger.add(Row(id=f"cloud_api:cyclonedx:{host}", area="cloud_api", component="cyclonedx", target=host,
                           description=f"Service declared in an imported BOM: {scrub(svc.get('name'), 80)}",
                           status="present", requirement="unknown", tags=["imported", "endpoint", "local" if local else "external"],
                           evidence=[Evidence("declared", label, f"endpoint {safe_url(str(ep))}"
                                              + (f", provider {scrub(provider, 80)}" if provider else ""))]))
            res.rows_added += 1
    if others:
        res.notes.append(f"{others} non-model component(s) counted, not imported")
    return res
