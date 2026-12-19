"""Inventory the channels a host updates software from.

Covered in v0.1: apt (one-line and deb822 formats), dnf/yum repositories, pip
indexes, Docker registry mirrors and containers registries.conf. Each channel is
recorded with its host so it can be resolved to a controller and jurisdiction.
Whether a channel is an internal mirror is judged from its address only.
"""

from __future__ import annotations

import configparser
import json

from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import find_urls, host_of, is_local_host, safe_url

GPU_HINTS = ("nvidia", "radeon", "rocm", "cuda", "intel-gpu", "oneapi")
SRC_PIP_DEFAULT = "https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-i"


def _detail(detail: str) -> str:
    """Remove credentials, query strings and fragments from URLs in an evidence line.

    Apt one-line and deb822 sources store the URI itself as the evidence detail.
    ``host_of`` already keeps only the host on the row target. The detail must
    not keep a password or a token that was embedded in that URI.
    """
    for url in find_urls(detail):
        detail = detail.replace(url, safe_url(url))
    return detail


def _row(ledger: Ledger, component: str, url_or_host: str, source: str, detail: str, tags=(), grade="configured"):
    host = host_of(url_or_host) if "://" in url_or_host else url_or_host.lower()
    if not host:
        return
    t = list(tags) + (["internal-mirror"] if is_local_host(host) else ["external"])
    if any(h in host for h in GPU_HINTS):
        t.append("gpu-driver")
    ledger.add(Row(id=f"update_channel:{component}:{host}", area="update_channel", component=component, target=host,
                   description=f"{component} package or image source", status="present", requirement="update_time",
                   tags=t, evidence=[Evidence(grade, source, _detail(detail))]))


def _apt(ctx: HostContext, ledger: Ledger) -> None:
    base = ctx.p("/etc/apt")
    files = [base / "sources.list"] + ctx.glob(base / "sources.list.d", "*.list")
    for f in files:
        text = ctx.read_text(f)
        if not text:
            continue
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line.startswith(("deb ", "deb-src ")):
                continue
            parts = line.split()
            # skip an optional [options] block
            rest = parts[1:]
            if rest and rest[0].startswith("["):
                while rest and not rest[0].endswith("]"):
                    rest = rest[1:]
                rest = rest[1:]
            if rest:
                _row(ledger, "apt", rest[0], ctx.display(f), rest[0])
    for f in ctx.glob(base / "sources.list.d", "*.sources"):
        text = ctx.read_text(f)
        if not text:
            continue
        for stanza in text.split("\n\n"):
            fields = {}
            for line in stanza.splitlines():
                if ":" in line and not line.startswith((" ", "\t", "#")):
                    k, v = line.split(":", 1)
                    fields[k.strip().lower()] = v.strip()
            if fields.get("enabled", "yes").lower() == "no":
                continue
            for uri in fields.get("uris", "").split():
                _row(ledger, "apt", uri, ctx.display(f), uri)


def _dnf(ctx: HostContext, ledger: Ledger) -> None:
    for f in ctx.glob(ctx.p("/etc/yum.repos.d"), "*.repo"):
        text = ctx.read_text(f)
        if not text:
            continue
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read_string(text)
        except configparser.Error:
            ledger.limit(f"could not parse {ctx.display(f)}")
            continue
        for section in cp.sections():
            if cp.get(section, "enabled", fallback="1").strip() == "0":
                continue
            for key in ("baseurl", "mirrorlist", "metalink"):
                for url in cp.get(section, key, fallback="").split():
                    if "://" in url:
                        _row(ledger, "dnf", url, ctx.display(f), f"[{section}] {key}")


def _pip(ctx: HostContext, ledger: Ledger, python_runtimes: bool) -> None:
    files = [ctx.p("/etc/pip.conf"), ctx.p("/etc/xdg/pip/pip.conf")]
    files += ctx.home_paths(".config/pip/pip.conf") + ctx.home_paths(".pip/pip.conf")
    found_index = False
    for f in files:
        text = ctx.read_text(f)
        if not text:
            continue
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read_string(text)
        except configparser.Error:
            ledger.limit(f"could not parse {ctx.display(f)}")
            continue
        for section in cp.sections():
            for key in ("index-url", "extra-index-url", "index_url", "extra_index_url"):
                for url in cp.get(section, key, fallback="").split():
                    if "://" in url:
                        found_index = found_index or key.startswith("index")
                        _row(ledger, "pip", url, ctx.display(f), f"[{section}] {key}")
    if python_runtimes and not found_index:
        _row(ledger, "pip", "pypi.org", SRC_PIP_DEFAULT, "no index-url configured; pip defaults to PyPI",
             grade="vendor_documented")


def _containers(ctx: HostContext, ledger: Ledger) -> None:
    dj = ctx.p("/etc/docker/daemon.json")
    text = ctx.read_text(dj)
    if text:
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            ledger.limit(f"could not parse {ctx.display(dj)}")
            doc = {}
        for url in doc.get("registry-mirrors", []) or []:
            _row(ledger, "containers", url, ctx.display(dj), "registry-mirrors", tags=["container-registry"])
    rc = ctx.p("/etc/containers/registries.conf")
    text = ctx.read_text(rc)
    if text:
        try:
            import tomllib
        except ModuleNotFoundError:  # Python 3.10
            ledger.limit("registries.conf not parsed on Python 3.10 (needs tomllib)")
            return
        try:
            doc = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            ledger.limit(f"could not parse {ctx.display(rc)}")
            return
        for reg in doc.get("unqualified-search-registries", []) or []:
            _row(ledger, "containers", reg, ctx.display(rc), "unqualified-search-registries", tags=["container-registry"])
        for entry in doc.get("registry", []) or []:
            for m in entry.get("mirror", []) or []:
                loc = m.get("location", "")
                if loc:
                    _row(ledger, "containers", loc.split("/")[0], ctx.display(rc), "registry mirror",
                         tags=["container-registry"])


def collect(ctx: HostContext, ledger: Ledger, runtime_names: set[str]) -> None:
    _apt(ctx, ledger)
    _dnf(ctx, ledger)
    _pip(ctx, ledger, python_runtimes=bool(runtime_names & {"vllm", "open-webui"}))
    _containers(ctx, ledger)
