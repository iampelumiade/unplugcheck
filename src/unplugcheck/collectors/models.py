"""Inventory model artefacts on the host: digests, format metadata, licence and origin.

Locations searched in v0.1: Ollama model stores, the Hugging Face cache, LM Studio
model folders, folders passed with --models and model paths named on llama.cpp
command lines. Only file headers and small text files are read, apart from SHA-256
hashing (which reads whole files and can be skipped with --hash skip).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import yaml

from unplugcheck.formats import gguf, safetensors
from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import host_of
from unplugcheck.readfiles import open_regular

MAX_WALK_DEPTH = 6
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

LICENCE_PATTERNS = [
    (re.compile(r"LLAMA 3\.3 COMMUNITY LICENSE", re.I), "llama3.3"),
    (re.compile(r"LLAMA 3\.2 COMMUNITY LICENSE", re.I), "llama3.2"),
    (re.compile(r"LLAMA 3\.1 COMMUNITY LICENSE", re.I), "llama3.1"),
    (re.compile(r"META LLAMA 3 COMMUNITY LICENSE", re.I), "llama3"),
    (re.compile(r"LLAMA 2 COMMUNITY LICENSE", re.I), "llama2"),
    (re.compile(r"Gemma Terms of Use", re.I), "gemma"),
    (re.compile(r"Apache License\s+Version 2\.0", re.I), "apache-2.0"),
    (re.compile(r"\bMIT License\b", re.I), "mit"),
    (re.compile(r"Attribution-NonCommercial 4\.0", re.I), "cc-by-nc-4.0"),
    (re.compile(r"Tongyi Qianwen LICENSE AGREEMENT|Qwen LICENSE AGREEMENT", re.I), "qwen"),
    (re.compile(r"Mistral AI Research License", re.I), "mrl"),
]


def detect_licence(text: str) -> str | None:
    head = (text or "")[:4000]
    for pattern, name in LICENCE_PATTERNS:
        if pattern.search(head):
            return name
    return None


def front_matter(text: str) -> dict:
    if not text or not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    try:
        doc = yaml.safe_load(text[3:end])
    except yaml.YAMLError:
        return {}
    return doc if isinstance(doc, dict) else {}


def hf_namespace_from_url(url: str) -> str | None:
    host = host_of(url)
    if host not in ("huggingface.co", "hf.co"):
        return None
    path = url.split(host, 1)[1].strip("/").split("/")
    return path[0] if path and path[0] else None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open_regular(path) as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelCollector:
    def __init__(self, ctx: HostContext, ledger: Ledger):
        self.ctx = ctx
        self.ledger = ledger
        self.seen_files: set[Path] = set()
        self.count = 0

    # ------------------------------------------------------------------
    def _file_record(self, path: Path, claimed: str | None = None) -> dict:
        self.seen_files.add(path.resolve())
        try:
            size = path.stat().st_size
        except OSError:
            size = None
        rec = {"path": self.ctx.display(path), "size": size}
        if self.ctx.hash_models:
            try:
                digest = sha256_file(path)
                rec["sha256"] = digest
                rec["sha256_source"] = "computed"
                if claimed and claimed != digest:
                    rec["sha256_mismatch_with_name"] = claimed
            except OSError:
                self.ctx.unreadable.add(self.ctx.display(path))
                rec["sha256_source"] = "unreadable"
        elif claimed:
            rec["sha256"] = claimed
            rec["sha256_source"] = "file name (not verified)"
        else:
            rec["sha256_source"] = "not hashed (--hash skip)"
        return rec

    def _gguf_meta(self, path: Path) -> dict:
        try:
            meta = gguf.read_metadata(path)["general"]
        except (gguf.GGUFError, OSError) as exc:
            self.ledger.limit(f"GGUF metadata not readable for {self.ctx.display(path)}: {exc}")
            return {}
        return meta

    def _model_row(self, *, rid: str, component: str, target: str, files: list[dict], fmt: str,
                   licence: str | None, licence_source: str | None, publisher: str | None,
                   origins: list[str], extra: dict, evidence: list[Evidence]) -> None:
        attrs = {
            "format": fmt,
            "files": sorted(files, key=lambda f: f["path"]),
            "licence": licence,
            "licence_source": licence_source,
            "publisher_namespace": publisher,
            "origin_namespaces": sorted(set(o for o in origins if o)),
        }
        attrs.update({k: v for k, v in extra.items() if v not in (None, "", [], {})})
        tags = []
        if not licence:
            tags.append("licence-unknown")
        if not attrs["origin_namespaces"] and not publisher:
            tags.append("origin-unknown")
        if any(f.get("sha256_source") != "computed" for f in files):
            tags.append("digest-not-verified")
        self.ledger.add(Row(id=rid, area="model", component=component, target=target,
                            description="Model artefact stored on this host", status="present",
                            requirement="runtime_required", tags=tags, attributes=attrs, evidence=evidence))
        self.count += 1

    # ----- Ollama ------------------------------------------------------
    def ollama(self, models_dir: Path) -> None:
        manifests = models_dir / "manifests"
        if not self.ctx.exists(manifests):
            return
        for mf in self.ctx.glob(manifests, "*/*/*/*"):
            if not self.ctx.is_file(mf):
                continue
            registry, namespace, model, tag = mf.relative_to(manifests).parts
            self.ledger.add(Row(id=f"update_channel:ollama:{registry}", area="update_channel", component="ollama",
                                target=registry, description="Model registry that stored models were pulled from",
                                status="present", requirement="update_time", tags=["model-registry"],
                                evidence=[Evidence("observed", self.ctx.display(manifests / registry), "manifests on disk")]))
            text = self.ctx.read_text(mf)
            try:
                doc = json.loads(text or "")
            except json.JSONDecodeError:
                self.ledger.limit(f"Ollama manifest not readable: {self.ctx.display(mf)}")
                continue
            files, meta, licence, lic_src = [], {}, None, None
            for layer in doc.get("layers", []):
                digest = str(layer.get("digest", ""))
                blob = models_dir / "blobs" / digest.replace(":", "-")
                media = layer.get("mediaType", "")
                if media.endswith(".model") and self.ctx.exists(blob):
                    files.append(self._file_record(blob, claimed=digest.split(":", 1)[-1]))
                    if gguf.is_gguf(blob):
                        meta = self._gguf_meta(blob)
                elif media.endswith(".license") and self.ctx.exists(blob):
                    licence = detect_licence(self.ctx.read_text(blob) or "")
                    lic_src = "Ollama licence layer (text match)" if licence else None
            if not licence and meta.get("general.license"):
                licence, lic_src = meta["general.license"], "GGUF general.license"
            origins = self._gguf_origins(meta)
            self._model_row(
                rid=f"model:ollama:{registry}/{namespace}/{model}:{tag}", component="ollama",
                target=f"{registry}/{namespace}/{model}:{tag}", files=files, fmt="gguf" if meta else "unknown",
                licence=licence, licence_source=lic_src,
                publisher=None if namespace == "library" else namespace, origins=origins,
                extra=self._gguf_extra(meta),
                evidence=[Evidence("observed", self.ctx.display(mf), "Ollama manifest")])

    @staticmethod
    def _gguf_origins(meta: dict) -> list[str]:
        out = []
        for k, v in meta.items():
            if k.endswith("repo_url") and isinstance(v, str):
                ns = hf_namespace_from_url(v)
                if ns:
                    out.append(ns)
        return out

    @staticmethod
    def _gguf_extra(meta: dict) -> dict:
        keep = ("general.name", "general.architecture", "general.organization", "general.basename",
                "general.base_model.0.name", "general.base_model.0.organization", "general.base_model.0.repo_url",
                "general.source.repo_url", "general.repo_url", "general.license.name")
        return {"gguf": {k: meta[k] for k in keep if k in meta}} if meta else {}

    # ----- Hugging Face cache -----------------------------------------
    def hf_cache(self, hub: Path) -> None:
        for repo in self.ctx.glob(hub, "models--*"):
            parts = repo.name.split("--")
            if len(parts) < 3:
                continue
            namespace, name = parts[1], "--".join(parts[2:])
            snaps = self.ctx.glob(repo / "snapshots", "*")
            if not snaps:
                continue
            snap = snaps[-1]
            files, fmt, meta = [], None, {}
            for f in self.ctx.glob(snap, "**/*"):
                if f.suffix == ".gguf":
                    blob_claim = os.path.basename(os.path.realpath(f))
                    files.append(self._file_record(f, claimed=blob_claim if _HEX64.match(blob_claim) else None))
                    fmt = "gguf"
                    meta = meta or self._gguf_meta(f)
                elif f.suffix == ".safetensors":
                    blob_claim = os.path.basename(os.path.realpath(f))
                    files.append(self._file_record(f, claimed=blob_claim if _HEX64.match(blob_claim) else None))
                    fmt = fmt or "safetensors"
            if not files:
                continue
            fm = front_matter(self.ctx.read_text(snap / "README.md") or "")
            licence = fm.get("license_name") or fm.get("license")
            base = fm.get("base_model") or []
            base = [base] if isinstance(base, str) else [str(b) for b in base]
            origins = [b.split("/")[0] for b in base if "/" in b] or [namespace]
            origins += self._gguf_origins(meta)
            self._model_row(
                rid=f"model:huggingface-cache:{namespace}/{name}", component="huggingface-cache",
                target=f"{namespace}/{name}", files=files, fmt=fmt or "unknown",
                licence=str(licence) if licence else (meta.get("general.license") or None),
                licence_source="model card front matter" if licence else ("GGUF general.license" if meta.get("general.license") else None),
                publisher=namespace, origins=origins, extra={"base_models": base, **self._gguf_extra(meta)},
                evidence=[Evidence("observed", self.ctx.display(repo), "Hugging Face cache entry")])
            self.ledger.add(Row(id="update_channel:huggingface-cache:huggingface.co", area="update_channel",
                                component="huggingface-cache", target="huggingface.co",
                                description="Hub that cached models were downloaded from (unless HF_ENDPOINT pointed elsewhere)",
                                status="present", requirement="update_time", tags=["model-hub"],
                                evidence=[Evidence("observed", self.ctx.display(hub), "Hugging Face cache present")]))

    # ----- loose files (LM Studio folders, --models, llama.cpp -m) -----
    def loose(self, directory: Path, component: str) -> None:
        if self.ctx.is_file(directory):
            self._loose_file(directory, component)
            return
        if not self.ctx.exists(directory):
            return
        base_depth = len(directory.parts)
        groups: dict[Path, list[Path]] = {}
        for dirpath, dirnames, filenames in os.walk(directory, onerror=self.ctx.walk_error):
            d = Path(dirpath)
            if len(d.parts) - base_depth >= MAX_WALK_DEPTH:
                dirnames[:] = []
            dirnames.sort()
            for fn in sorted(filenames):
                p = d / fn
                if p.resolve() in self.seen_files:
                    continue
                if fn.endswith(".gguf"):
                    self._loose_file(p, component)
                elif fn.endswith(".safetensors"):
                    groups.setdefault(d, []).append(p)
        for d, files in sorted(groups.items()):
            self._safetensors_dir(d, files, component)

    def _loose_file(self, p: Path, component: str) -> None:
        if p.resolve() in self.seen_files or not gguf.is_gguf(p):
            return
        meta = self._gguf_meta(p)
        rec = self._file_record(p)
        self._model_row(rid=f"model:{component}:{self.ctx.display(p)}", component=component,
                        target=meta.get("general.name") or p.name, files=[rec], fmt="gguf",
                        licence=meta.get("general.license"), licence_source="GGUF general.license" if meta.get("general.license") else None,
                        publisher=None, origins=self._gguf_origins(meta), extra=self._gguf_extra(meta),
                        evidence=[Evidence("observed", self.ctx.display(p), "GGUF file")])

    def _safetensors_dir(self, d: Path, files: list[Path], component: str) -> None:
        recs, meta = [], {}
        for f in files:
            recs.append(self._file_record(f))
            try:
                meta = meta or safetensors.read_metadata(f)["metadata"]
            except (safetensors.SafetensorsError, OSError) as exc:
                self.ledger.limit(f"safetensors header not readable for {self.ctx.display(f)}: {exc}")
        fm = front_matter(self.ctx.read_text(d / "README.md") or "")
        licence = fm.get("license_name") or fm.get("license") or meta.get("license")
        base = fm.get("base_model") or []
        base = [base] if isinstance(base, str) else [str(b) for b in base]
        origins = [b.split("/")[0] for b in base if "/" in b]
        cfg = self.ctx.read_text(d / "config.json")
        name_or_path = None
        if cfg:
            try:
                name_or_path = json.loads(cfg).get("_name_or_path")
            except (json.JSONDecodeError, AttributeError):
                pass
        if name_or_path and "/" in str(name_or_path) and not str(name_or_path).startswith(("/", ".")):
            origins.append(str(name_or_path).split("/")[0])
        self._model_row(rid=f"model:{component}:{self.ctx.display(d)}", component=component, target=d.name,
                        files=recs, fmt="safetensors", licence=str(licence) if licence else None,
                        licence_source=("model card front matter" if (fm.get("license") or fm.get("license_name"))
                                        else ("safetensors __metadata__" if licence else None)),
                        publisher=None, origins=origins,
                        extra={"base_models": base, "safetensors_metadata": meta},
                        evidence=[Evidence("observed", self.ctx.display(d), "safetensors files")])


def collect(ctx: HostContext, ledger: Ledger, ollama_dirs_env: list[str], extra_paths: list[str]) -> int:
    mc = ModelCollector(ctx, ledger)
    ollama_dirs = [h / ".ollama" / "models" for h in (ctx.homes or [])]
    ollama_dirs.append(ctx.p("/usr/share/ollama/.ollama/models"))
    ollama_dirs += [ctx.p(p) for p in ollama_dirs_env]
    for d in dict.fromkeys(ollama_dirs):
        mc.ollama(d)
    for hub in ctx.home_paths(".cache/huggingface/hub"):
        mc.hf_cache(hub)
    for rel in (".cache/lm-studio/models", ".lmstudio/models"):
        for d in ctx.home_paths(rel):
            mc.loose(d, "lm-studio")
    for d in ctx.extra_model_dirs:
        mc.loose(Path(d), "files")
    for p in extra_paths:
        mc.loose(ctx.p(p) if os.path.isabs(p) else Path(p), "llama.cpp")
    return mc.count
