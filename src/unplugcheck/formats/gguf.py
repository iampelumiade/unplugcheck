"""Minimal, read-only GGUF metadata reader.

Only the header and key/value section are read; tensor data is never loaded.
Only scalar ``general.*`` keys are kept. Format reference:
https://github.com/ggml-org/ggml/blob/master/docs/gguf.md
"""

from __future__ import annotations

import struct
from typing import BinaryIO

from unplugcheck.readfiles import open_regular

MAGIC = b"GGUF"

# value type ids from the GGUF specification
_UINT8, _INT8, _UINT16, _INT16, _UINT32, _INT32, _FLOAT32, _BOOL, _STRING, _ARRAY, _UINT64, _INT64, _FLOAT64 = range(13)
_SCALAR = {
    _UINT8: "<B", _INT8: "<b", _UINT16: "<H", _INT16: "<h", _UINT32: "<I", _INT32: "<i",
    _FLOAT32: "<f", _BOOL: "<?", _UINT64: "<Q", _INT64: "<q", _FLOAT64: "<d",
}

MAX_KV = 100_000
MAX_STRING = 1 << 20
MAX_ARRAY = 1 << 24


class GGUFError(ValueError):
    pass


def is_gguf(path) -> bool:
    try:
        with open_regular(path) as fh:
            return fh.read(4) == MAGIC
    except OSError:
        return False


def _read(fh: BinaryIO, fmt: str):
    size = struct.calcsize(fmt)
    data = fh.read(size)
    if len(data) != size:
        raise GGUFError("unexpected end of file")
    return struct.unpack(fmt, data)[0]


def _read_string(fh: BinaryIO) -> str:
    n = _read(fh, "<Q")
    if n > MAX_STRING:
        raise GGUFError("string too long")
    data = fh.read(n)
    if len(data) != n:
        raise GGUFError("unexpected end of file")
    return data.decode("utf-8", errors="replace")


def _skip_value(fh: BinaryIO, vtype: int) -> None:
    if vtype in _SCALAR:
        fh.seek(struct.calcsize(_SCALAR[vtype]), 1)
    elif vtype == _STRING:
        n = _read(fh, "<Q")
        if n > MAX_STRING:
            raise GGUFError("string too long")
        fh.seek(n, 1)
    elif vtype == _ARRAY:
        etype = _read(fh, "<I")
        count = _read(fh, "<Q")
        if count > MAX_ARRAY:
            raise GGUFError("array too long")
        if etype in _SCALAR:
            fh.seek(struct.calcsize(_SCALAR[etype]) * count, 1)
        else:
            for _ in range(count):
                _skip_value(fh, etype)
    else:
        raise GGUFError(f"unknown value type {vtype}")


def read_metadata(path) -> dict:
    """Return {"version": int, "general": {key: scalar}} for a GGUF file."""
    with open_regular(path) as fh:
        if fh.read(4) != MAGIC:
            raise GGUFError("not a GGUF file")
        version = _read(fh, "<I")
        if version < 2:
            raise GGUFError(f"unsupported GGUF version {version}")
        _tensor_count = _read(fh, "<Q")
        kv_count = _read(fh, "<Q")
        if kv_count > MAX_KV:
            raise GGUFError("too many keys")
        general: dict = {}
        for _ in range(kv_count):
            key = _read_string(fh)
            vtype = _read(fh, "<I")
            if key.startswith("general.") and (vtype in _SCALAR or vtype == _STRING):
                general[key] = _read_string(fh) if vtype == _STRING else _read(fh, _SCALAR[vtype])
            else:
                _skip_value(fh, vtype)
    return {"version": version, "general": general}


def write_minimal(path, kv: dict, version: int = 3) -> None:
    """Write a tiny GGUF file with string/int metadata and no tensors (test helper)."""
    def s(x: str) -> bytes:
        b = x.encode()
        return struct.pack("<Q", len(b)) + b

    body = b""
    for k, v in kv.items():
        if isinstance(v, bool):
            body += s(k) + struct.pack("<I", _BOOL) + struct.pack("<?", v)
        elif isinstance(v, int):
            body += s(k) + struct.pack("<I", _UINT32) + struct.pack("<I", v)
        elif isinstance(v, list):
            body += s(k) + struct.pack("<I", _ARRAY) + struct.pack("<I", _STRING) + struct.pack("<Q", len(v))
            body += b"".join(s(x) for x in v)
        else:
            body += s(k) + struct.pack("<I", _STRING) + s(str(v))
    with open(path, "wb") as fh:
        fh.write(MAGIC + struct.pack("<I", version) + struct.pack("<Q", 0) + struct.pack("<Q", len(kv)) + body)
