"""Minimal, read-only safetensors header reader (the JSON header only)."""

from __future__ import annotations

import json
import struct

from unplugcheck.readfiles import open_regular

MAX_HEADER = 100 * 1024 * 1024


class SafetensorsError(ValueError):
    pass


def read_metadata(path) -> dict:
    """Return the ``__metadata__`` mapping and the tensor count of a safetensors file."""
    with open_regular(path) as fh:
        raw = fh.read(8)
        if len(raw) != 8:
            raise SafetensorsError("file too short")
        (n,) = struct.unpack("<Q", raw)
        if n > MAX_HEADER:
            raise SafetensorsError("header too large")
        header = fh.read(n)
    if len(header) != n:
        raise SafetensorsError("truncated header")
    try:
        obj = json.loads(header)
    except json.JSONDecodeError as exc:
        raise SafetensorsError("header is not JSON") from exc
    if not isinstance(obj, dict):
        raise SafetensorsError("header is not an object")
    meta = obj.get("__metadata__") or {}
    if not isinstance(meta, dict):
        meta = {}
    return {"metadata": {str(k): str(v) for k, v in meta.items()}, "tensors": len([k for k in obj if k != "__metadata__"])}


def write_minimal(path, metadata: dict | None = None) -> None:
    """Write a tiny safetensors file with one zero-length tensor (test helper)."""
    header = {"t": {"dtype": "F32", "shape": [0], "data_offsets": [0, 0]}}
    if metadata:
        header["__metadata__"] = metadata
    raw = json.dumps(header).encode()
    with open(path, "wb") as fh:
        fh.write(struct.pack("<Q", len(raw)) + raw)
