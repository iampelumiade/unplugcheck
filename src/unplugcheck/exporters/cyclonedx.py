"""CycloneDX 1.6 JSON export.

- Models become ``machine-learning-model`` components with computed SHA-256 hashes,
  licence (as a name, since detected strings are not always SPDX ids) and a
  ``pkg:huggingface`` purl when the origin is a Hugging Face repository.
- GPUs, drivers, firmware and toolkits become ``device``, ``device-driver``,
  ``firmware`` and ``platform`` components.
- AI runtimes become ``application`` components and containers ``container`` components.
- Telemetry, cloud APIs, update channels and observed egress become ``services``
  with their endpoint host, provider (controller) and ``unplugcheck:*`` properties.

The serial number is derived from the report hash, so the same evidence gives the
same BOM apart from the timestamp.
"""

from __future__ import annotations

import json
import uuid

HW_TYPES = {"gpu": "device", "driver": "device-driver", "firmware": "firmware", "toolkit": "platform",
            "platform": "platform", "nvidia-gridd": "application"}
NS = uuid.UUID("6f1c3b0e-4d3a-5b8e-9a51-0e2f2c7d9a10")


def _props(row: dict) -> list[dict]:
    p = [{"name": "unplugcheck:ledger_id", "value": row["id"]},
         {"name": "unplugcheck:area", "value": row["area"]},
         {"name": "unplugcheck:status", "value": row["status"]},
         {"name": "unplugcheck:requirement", "value": row["requirement"]},
         {"name": "unplugcheck:evidence_grade", "value": row["evidence_grade"]},
         {"name": "unplugcheck:jurisdiction", "value": (row["jurisdiction"] or {}).get("country") or "unknown"}]
    if row["controller"]:
        p.append({"name": "unplugcheck:controller", "value": row["controller"]["name"]})
    for bid in row["breakers"]:
        p.append({"name": "unplugcheck:breaker", "value": bid})
    for t in row["tags"]:
        p.append({"name": "unplugcheck:tag", "value": t})
    return p


def _ref(row_id: str) -> str:
    return "uc:" + row_id


def render(rep: dict) -> str:
    b = rep["body"]
    components, services = [], []
    for row in b["ledger"]:
        a = row["attributes"] or {}
        if row["area"] == "model":
            if "not-found-on-host" in row["tags"]:
                continue
            c = {"type": "machine-learning-model", "bom-ref": _ref(row["id"]), "name": row["target"],
                 "description": row["description"], "properties": _props(row)}
            hashes = [{"alg": "SHA-256", "content": f["sha256"].removeprefix("sha256:")}
                      for f in a.get("files") or [] if f.get("sha256_source") == "computed" and f.get("sha256")]
            if hashes:
                c["hashes"] = hashes[:1] if len(hashes) == 1 else hashes
            if a.get("licence"):
                c["licenses"] = [{"license": {"name": str(a["licence"])}}]
            ns = (a.get("origin_namespaces") or [None])[0]
            if row["controller"]:
                c["supplier"] = {"name": row["controller"]["name"]}
            hf = next((m for m in a.get("base_models") or [] if isinstance(m, str) and m.count("/") == 1), None)
            if row["component"] == "huggingface-cache" and "/" in row["target"]:
                c["purl"] = f"pkg:huggingface/{row['target']}"
            elif hf:
                c["purl"] = f"pkg:huggingface/{hf}"
            elif ns and row["component"] == "huggingface-cache":
                c["purl"] = f"pkg:huggingface/{ns}"
            components.append(c)
        elif row["area"] == "hardware":
            c = {"type": HW_TYPES.get(row["component"], "device"), "bom-ref": _ref(row["id"]),
                 "name": f"{row['target']} {row['component']}".strip(), "description": row["description"],
                 "properties": _props(row)}
            version = a.get("version") or (", ".join(a.get("versions") or []) or None)
            if version:
                c["version"] = str(version)
            if row["controller"]:
                c["manufacturer"] = {"name": row["controller"]["name"]}
            components.append(c)
        else:
            s = {"bom-ref": _ref(row["id"]), "name": f"{row['component']} → {row['target']}",
                 "description": row["description"], "endpoints": [row["target"]],
                 "x-trust-boundary": "local" not in row["tags"] and (row["jurisdiction"] or {}).get("country") != "local",
                 "properties": _props(row)}
            if row["controller"]:
                s["provider"] = {"name": row["controller"]["name"]}
            services.append(s)
    for name in b["inventory"]:
        if name.startswith("mcp:"):
            continue
        components.append({"type": "application", "bom-ref": f"uc:runtime:{name}", "name": name,
                           "properties": [{"name": "unplugcheck:detected_by", "value": d} for d in b["inventory"][name]["detected_by"]]})
    for c in b.get("containers") or []:
        comp = {"type": "container", "bom-ref": f"uc:container:{c['name']}", "name": c["image"] or c["name"],
                "properties": [{"name": "unplugcheck:container_name", "value": c["name"]},
                               {"name": "unplugcheck:running", "value": str(c["running"]).lower()}]}
        if c["image_id"].startswith("sha256:"):
            comp["hashes"] = [{"alg": "SHA-256", "content": c["image_id"].removeprefix("sha256:")}]
        components.append(comp)
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(NS, rep['report_hash'])}", "version": 1,
        "metadata": {
            "timestamp": rep["meta"]["generated_at"],
            "tools": {"components": [{"type": "application", "name": "unplugcheck", "version": b["tool"]["version"]}]},
            "properties": [{"name": "unplugcheck:report_hash", "value": rep["report_hash"]},
                           {"name": "unplugcheck:level", "value": b["summary"]["level"] or "n/a"},
                           {"name": "unplugcheck:rubric", "value": f"v{b['rubric_version']} (project's own draft)"},
                           {"name": "unplugcheck:disclaimer", "value": rep["disclaimer"]}],
        },
        "components": components,
        "services": services,
    }
    return json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
