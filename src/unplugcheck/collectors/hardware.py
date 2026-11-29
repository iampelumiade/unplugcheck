"""GPU, driver, firmware, toolkit and licence-daemon inventory (Linux).

Everything is read from files: sysfs, procfs, toolkit version files, the NVIDIA
licensing client configuration and the fwupd state database (opened read-only and
immutable). No command is run. Client configuration tokens are counted, never read.
This collector is what lets breaker UC-B06 (online-licence-validation) be assessed.
"""

from __future__ import annotations

import configparser
import json
import os
import re
import sqlite3
from pathlib import Path

from unplugcheck.hostctx import HostContext
from unplugcheck.ledger import Evidence, Ledger, Row
from unplugcheck.netutil import host_of, is_local_host

SRC_PCI_IDS = "https://pci-ids.ucw.cz/read/PC/"
SRC_NVIDIA_PROC = "https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/README/procinterface.html"
SRC_NVIDIA_OPEN = "https://github.com/NVIDIA/open-gpu-kernel-modules"
SRC_NVIDIA_GSP = "https://download.nvidia.com/XFree86/Linux-x86_64/620.73.04/README/gsp.html"
SRC_CUDA_INSTALL = "https://docs.nvidia.com/cuda/cuda-installation-guide-linux/"
SRC_ROCM = "https://rocm.docs.amd.com/projects/install-on-linux/en/latest/"
SRC_NLS = "https://docs.nvidia.com/license-system/latest/nvidia-license-system-user-guide/index.html"
SRC_FWUPD_HISTORY = "https://github.com/fwupd/fwupd/blob/main/src/fu-history.c"
SRC_FWUPD_HSI = "https://fwupd.github.io/libfwupdplugin/hsi.html"
SRC_FWUPD_REMOTE = "https://github.com/fwupd/fwupd/blob/main/data/remotes.d/lvfs.conf"

NLS_CLS_HOST = "api.cls.licensing.nvidia.com"

# PCI vendor ids (pci-ids database) -> dataset organisation id and display name
VENDORS = {"0x10de": ("nvidia", "NVIDIA"), "0x1002": ("amd", "AMD"), "0x8086": ("intel", "Intel")}


def _read(ctx: HostContext, path: Path) -> str | None:
    text = ctx.read_text(path)
    return text.strip() if text is not None else None


def _gpus(ctx: HostContext, ledger: Ledger) -> list[str]:
    vendors: list[str] = []
    for dev in ctx.glob(ctx.p("/sys/bus/pci/devices"), "*"):
        cls = _read(ctx, dev / "class") or ""
        if not cls.startswith("0x03"):  # display controllers (VGA, XGA, 3D, other)
            continue
        vendor_id = (_read(ctx, dev / "vendor") or "").lower()
        device_id = (_read(ctx, dev / "device") or "").lower()
        org, vname = VENDORS.get(vendor_id, (None, f"vendor {vendor_id or 'unknown'}"))
        driver = None
        try:
            driver = os.path.basename(os.readlink(dev / "driver"))
        except OSError:
            pass
        attrs = {"pci_address": dev.name, "vendor_id": vendor_id, "device_id": device_id, "driver": driver}
        vbios = _read(ctx, dev / "vbios_version")
        if vbios:
            attrs["vbios_version"] = vbios
        if org:
            attrs["org"] = org
            vendors.append(org)
        ledger.add(Row(id=f"hardware:gpu:{dev.name}", area="hardware", component="gpu", target=vname,
                       description=f"{vname} display or compute device {device_id}", status="present",
                       requirement="runtime_required", tags=["gpu"], attributes=attrs,
                       evidence=[Evidence("observed", ctx.display(dev), f"PCI class {cls}, vendor {vendor_id}"),
                                 Evidence("vendor_documented", SRC_PCI_IDS, "PCI vendor id assignment")]))
    return vendors


def _nvidia(ctx: HostContext, ledger: Ledger) -> None:
    text = _read(ctx, ctx.p("/proc/driver/nvidia/version"))
    mod_version = _read(ctx, ctx.p("/sys/module/nvidia/version"))
    if text or mod_version:
        version = mod_version
        m = re.search(r"Kernel Module(?: for \S+)?\s+([0-9][0-9.]+)", text or "")
        if m:
            version = m.group(1)
        open_km = "Open Kernel Module" in (text or "")
        tags = ["gpu-driver", "open-kernel-module" if open_km else "proprietary-kernel-module"] if text else ["gpu-driver"]
        ev = [Evidence("observed", "/proc/driver/nvidia/version" if text else "/sys/module/nvidia/version",
                       f"kernel module {version}")]
        if open_km:
            ev.append(Evidence("vendor_documented", SRC_NVIDIA_OPEN, "open kernel modules"))
        else:
            ev.append(Evidence("vendor_documented", SRC_NVIDIA_PROC, "procfs interface of the NVIDIA driver"))
        ledger.add(Row(id="hardware:driver:nvidia", area="hardware", component="driver", target="NVIDIA",
                       description="NVIDIA GPU kernel driver", status="present", requirement="runtime_required",
                       tags=tags, attributes={"org": "nvidia", "version": version, "open_kernel_module": open_km if text else None},
                       evidence=ev))
    # per-GPU video BIOS versions
    for info in ctx.glob(ctx.p("/proc/driver/nvidia/gpus"), "*/information"):
        t = _read(ctx, info) or ""
        model = re.search(r"^Model:\s*(.+)$", t, re.M)
        vbios = re.search(r"^Video BIOS:\s*(.+)$", t, re.M)
        if not vbios:
            continue
        bus = info.parent.name
        ledger.add(Row(id=f"hardware:firmware:nvidia-vbios:{bus}", area="hardware", component="firmware", target="NVIDIA",
                       description=f"Video BIOS of {model.group(1).strip() if model else 'NVIDIA GPU'}", status="present",
                       requirement="runtime_required", tags=["firmware"],
                       attributes={"org": "nvidia", "version": vbios.group(1).strip(), "bus": bus},
                       evidence=[Evidence("observed", ctx.display(info), f"Video BIOS {vbios.group(1).strip()}")]))
    gsp = sorted({p.parent.name for p in ctx.glob(ctx.p("/lib/firmware/nvidia"), "*/gsp*.bin")})
    if gsp:
        ledger.add(Row(id="hardware:firmware:nvidia-gsp", area="hardware", component="firmware", target="NVIDIA",
                       description="NVIDIA GSP firmware files installed", status="present", requirement="runtime_required",
                       tags=["firmware"], attributes={"org": "nvidia", "versions": gsp},
                       evidence=[Evidence("observed", "/lib/firmware/nvidia", ", ".join(gsp)),
                                 Evidence("vendor_documented", SRC_NVIDIA_GSP, "GSP firmware loaded by the driver")]))


def _other_drivers(ctx: HostContext, ledger: Ledger) -> None:
    for mod, org, name in (("amdgpu", "amd", "AMD"), ("i915", "intel", "Intel"), ("xe", "intel", "Intel")):
        d = ctx.p(f"/sys/module/{mod}")
        if not ctx.exists(d):
            continue
        version = _read(ctx, d / "version")
        ledger.add(Row(id=f"hardware:driver:{mod}", area="hardware", component="driver", target=name,
                       description=f"{name} GPU kernel driver ({mod})", status="present", requirement="runtime_required",
                       tags=["gpu-driver"], attributes={"org": org, "version": version},
                       evidence=[Evidence("observed", f"/sys/module/{mod}", f"module loaded{', version ' + version if version else ''}")]))


def _toolkits(ctx: HostContext, ledger: Ledger) -> None:
    cuda_versions: dict[str, str] = {}
    for base in [ctx.p("/usr/local/cuda"), *ctx.glob(ctx.p("/usr/local"), "cuda-*")]:
        vj = ctx.read_text(base / "version.json")
        version = None
        if vj:
            try:
                version = json.loads(vj).get("cuda", {}).get("version")
            except (json.JSONDecodeError, AttributeError):
                version = None
        if not version:
            vt = _read(ctx, base / "version.txt") or ""
            m = re.search(r"CUDA Version\s+([0-9.]+)", vt)
            version = m.group(1) if m else None
        if version:
            cuda_versions[version] = ctx.display(base)
    if cuda_versions:
        ledger.add(Row(id="hardware:toolkit:cuda", area="hardware", component="toolkit", target="NVIDIA",
                       description="CUDA toolkit installed", status="present", requirement="runtime_required",
                       tags=["gpu-toolkit"], attributes={"org": "nvidia", "versions": sorted(cuda_versions)},
                       evidence=[Evidence("observed", p, f"CUDA {v}") for v, p in sorted(cuda_versions.items())]
                       + [Evidence("vendor_documented", SRC_CUDA_INSTALL, "CUDA toolkit")]))
    rocm = _read(ctx, ctx.p("/opt/rocm/.info/version"))
    if rocm:
        ledger.add(Row(id="hardware:toolkit:rocm", area="hardware", component="toolkit", target="AMD",
                       description="ROCm installed", status="present", requirement="runtime_required",
                       tags=["gpu-toolkit"], attributes={"org": "amd", "versions": [rocm]},
                       evidence=[Evidence("observed", "/opt/rocm/.info/version", f"ROCm {rocm}"),
                                 Evidence("vendor_documented", SRC_ROCM, "ROCm install")]))


def _nvidia_licensing(ctx: HostContext, ledger: Ledger) -> None:
    """NVIDIA License System client (nvidia-gridd), used by vGPU and NVIDIA AI Enterprise."""
    ev: list[Evidence] = []
    conf = ctx.p("/etc/nvidia/gridd.conf")
    text = ctx.read_text(conf)
    server = None
    if text is not None:
        ev.append(Evidence("configured", "/etc/nvidia/gridd.conf", "licensing client configuration present"))
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line.lower().startswith("serveraddress="):
                server = line.split("=", 1)[1].strip().strip('"') or None
    tokens = ctx.glob(ctx.p("/etc/nvidia/ClientConfigToken"), "*.tok")
    if tokens:
        ev.append(Evidence("observed", "/etc/nvidia/ClientConfigToken", f"{len(tokens)} client configuration token(s); contents not read"))
    for unit in ("/etc/systemd/system/nvidia-gridd.service", "/lib/systemd/system/nvidia-gridd.service",
                 "/usr/lib/systemd/system/nvidia-gridd.service"):
        if ctx.exists(ctx.p(unit)):
            ev.append(Evidence("observed", unit, "nvidia-gridd service installed"))
    for p in ctx.processes():
        if p.exe == "nvidia-gridd":
            ev.append(Evidence("observed", "running process", "nvidia-gridd"))
            break
    if not ev:
        return
    ev.append(Evidence("vendor_documented", SRC_NLS, "licences are served by a CLS instance (NVIDIA-hosted, "
                                                      f"{NLS_CLS_HOST}) or a DLS instance (on-premises)"))
    tags = ["licence-daemon", "online-licence-validation"]
    if server and is_local_host(host_of(server) if "://" in server else server):
        target = host_of(server) if "://" in server else server
        tags.append("local-licence-server")
        desc = "NVIDIA licensing client served by a licence server on the operator's network"
    else:
        target = NLS_CLS_HOST
        desc = ("NVIDIA licensing client (nvidia-gridd). Whether it uses the NVIDIA-hosted CLS or an on-premises DLS "
                "is set in the client configuration token, which is not read, so it is treated as external")
    ledger.add(Row(id="hardware:licence:nvidia-gridd", area="hardware", component="nvidia-gridd", target=target,
                   description=desc, status="enabled", requirement="runtime_required", tags=tags,
                   attributes={"org": "nvidia", "legacy_server_address": bool(server), "tokens": len(tokens)},
                   evidence=ev))


def _fwupd(ctx: HostContext, ledger: Ledger) -> None:
    db = ctx.p("/var/lib/fwupd/pending.db")
    if ctx.exists(db):
        try:
            con = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
            try:
                row = con.execute("SELECT timestamp, hsi_score FROM hsi_history ORDER BY timestamp DESC LIMIT 1").fetchone()
            finally:
                con.close()
        except sqlite3.Error:
            row = None
            ledger.limit("fwupd: pending.db not readable or has no HSI history (run as root, or run fwupdmgr security once)")
        if row and row[1]:
            ledger.add(Row(id="hardware:platform:fwupd-hsi", area="hardware", component="platform", target="platform firmware",
                           description="Host Security ID last recorded by fwupd", status="present", requirement="unknown",
                           tags=["firmware", "hsi"], attributes={"hsi": str(row[1]), "recorded_at": str(row[0])},
                           evidence=[Evidence("observed", "/var/lib/fwupd/pending.db", f"hsi_history: {row[1]}"),
                                     Evidence("vendor_documented", SRC_FWUPD_HISTORY, "fwupd stores HSI results in hsi_history"),
                                     Evidence("vendor_documented", SRC_FWUPD_HSI, "meaning of HSI levels")]))
    # firmware metadata remotes (LVFS by default)
    seen: set[str] = set()
    for d in ("/etc/fwupd/remotes.d", "/var/lib/fwupd/remotes.d"):
        for f in ctx.glob(ctx.p(d), "*.conf"):
            if f.name in seen:
                continue
            seen.add(f.name)
            cp = configparser.ConfigParser(interpolation=None, strict=False)
            try:
                cp.read_string(ctx.read_text(f) or "")
            except configparser.Error:
                ledger.limit(f"could not parse {ctx.display(f)}")
                continue
            sec = cp["fwupd Remote"] if cp.has_section("fwupd Remote") else None
            if not sec:
                continue
            uri = sec.get("MetadataURI", "")
            host = host_of(uri)
            if not host or sec.get("Enabled", "false").strip().lower() != "true":
                continue
            ledger.add(Row(id=f"update_channel:fwupd:{host}", area="update_channel", component="fwupd", target=host,
                           description="Firmware metadata and update source", status="present", requirement="update_time",
                           tags=["firmware"] + (["internal-mirror"] if is_local_host(host) else ["external"]),
                           evidence=[Evidence("configured", ctx.display(f), f"Enabled=true, MetadataURI host {host}"),
                                     Evidence("vendor_documented", SRC_FWUPD_REMOTE, "default LVFS remote")]))


def collect(ctx: HostContext, ledger: Ledger) -> None:
    if not ctx.exists(ctx.p("/sys/bus/pci")) and not ctx.exists(ctx.p("/proc/driver")):
        ledger.limit("hardware: no Linux sysfs or procfs under the scanned root; GPU and driver inventory skipped")
    _gpus(ctx, ledger)
    _nvidia(ctx, ledger)
    _other_drivers(ctx, ledger)
    _toolkits(ctx, ledger)
    _nvidia_licensing(ctx, ledger)
    _fwupd(ctx, ledger)
