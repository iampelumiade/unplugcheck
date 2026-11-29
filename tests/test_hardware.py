import json

from conftest import gpu_host

from unplugcheck.hostctx import HostContext
from unplugcheck.scan import run


def rows(body):
    return {r["id"]: r for r in body["ledger"]}


def test_gpus_drivers_firmware_toolkits(tmp_path):
    root = gpu_host(tmp_path / "h")
    body = run(HostContext(root=root))
    r = rows(body)
    nv = r["hardware:gpu:0000:01:00.0"]
    assert nv["attributes"]["driver"] == "nvidia" and nv["attributes"]["device_id"] == "0x2684"
    assert nv["controller"]["id"] == "nvidia" and nv["jurisdiction"]["country"] == "US"
    assert r["hardware:gpu:0000:03:00.0"]["attributes"]["vbios_version"] == "113-D7020100-102"
    assert "hardware:gpu:0000:05:00.0" not in r  # network card is not a display device
    drv = r["hardware:driver:nvidia"]
    assert drv["attributes"]["version"] == "560.35.03" and drv["attributes"]["open_kernel_module"] is True
    assert "open-kernel-module" in drv["tags"]
    assert r["hardware:driver:amdgpu"]["controller"]["id"] == "amd"
    assert r["hardware:firmware:nvidia-vbios:0000:01:00.0"]["attributes"]["version"] == "95.02.18.80.5f"
    assert r["hardware:firmware:nvidia-gsp"]["attributes"]["versions"] == ["560.35.03"]
    assert r["hardware:toolkit:cuda"]["attributes"]["versions"] == ["11.8.89", "12.6.2"]
    assert r["hardware:toolkit:rocm"]["attributes"]["versions"] == ["6.2.4-120"]


def test_licence_daemon_triggers_uc_b06_and_token_not_read(tmp_path):
    root = gpu_host(tmp_path / "h")
    body = run(HostContext(root=root))
    lic = rows(body)["hardware:licence:nvidia-gridd"]
    assert lic["target"] == "api.cls.licensing.nvidia.com"
    assert "UC-B06" in lic["breakers"]
    assert lic["controller"]["role"] == "licence service operator"
    assert "SECRET-TOKEN-CONTENT" not in json.dumps(body)
    assert "UC-B06" not in {n["breaker"] for n in body["summary"]["not_assessed"]}


def test_local_legacy_licence_server_does_not_break(tmp_path):
    root = gpu_host(tmp_path / "h", gridd_server="10.1.2.3")
    lic = rows(run(HostContext(root=root)))["hardware:licence:nvidia-gridd"]
    assert "local-licence-server" in lic["tags"] and lic["breakers"] == []
    assert lic["jurisdiction"]["country"] == "local"


def test_fwupd_hsi_and_lvfs_remote(tmp_path):
    root = gpu_host(tmp_path / "h")
    r = rows(run(HostContext(root=root)))
    hsi = r["hardware:platform:fwupd-hsi"]
    assert hsi["attributes"]["hsi"] == "HSI:2! (v2.0.2)"
    lvfs = r["update_channel:fwupd:cdn.fwupd.org"]
    assert lvfs["controller"]["id"] == "lvfs" and lvfs["jurisdiction"]["country"] == "GB"
    assert "US" in lvfs["jurisdiction"]["also"]
    assert "UC-B05" in lvfs["breakers"]
    assert not any("firmware-testing" in e["detail"] for e in lvfs["evidence"])


def test_fwupd_db_is_not_modified(tmp_path):
    root = gpu_host(tmp_path / "h")
    db = root / "var/lib/fwupd/pending.db"
    before = db.read_bytes()
    run(HostContext(root=root))
    assert db.read_bytes() == before
    assert sorted(p.name for p in db.parent.iterdir()) == ["pending.db"]  # no -journal or -wal files


def test_no_sysfs_is_a_limitation(tmp_path):
    body = run(HostContext(root=tmp_path))
    assert any("hardware:" in x for x in body["limitations"])
