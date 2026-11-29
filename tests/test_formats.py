import struct

import pytest

from unplugcheck.formats import gguf, safetensors


def test_gguf_reads_general_scalars_and_skips_arrays(tmp_path):
    p = tmp_path / "m.gguf"
    gguf.write_minimal(p, {"general.name": "Tiny", "general.license": "apache-2.0",
                           "tokenizer.ggml.tokens": ["a", "b", "c"], "general.file_type": 7,
                           "general.tags": ["x", "y"], "llama.context_length": 4096})
    meta = gguf.read_metadata(p)
    assert meta["version"] == 3
    assert meta["general"] == {"general.name": "Tiny", "general.license": "apache-2.0", "general.file_type": 7}


def test_gguf_rejects_non_gguf(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"NOPE" + b"\0" * 20)
    assert not gguf.is_gguf(p)
    with pytest.raises(gguf.GGUFError):
        gguf.read_metadata(p)


def test_gguf_truncated_file_raises(tmp_path):
    p = tmp_path / "t.gguf"
    p.write_bytes(b"GGUF" + struct.pack("<I", 3) + struct.pack("<Q", 0) + struct.pack("<Q", 5))
    with pytest.raises(gguf.GGUFError):
        gguf.read_metadata(p)


def test_gguf_huge_string_rejected(tmp_path):
    p = tmp_path / "h.gguf"
    key = b"general.name"
    p.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", len(key)) + key
                  + struct.pack("<I", 8) + struct.pack("<Q", 1 << 40))
    with pytest.raises(gguf.GGUFError):
        gguf.read_metadata(p)


def test_safetensors_metadata(tmp_path):
    p = tmp_path / "m.safetensors"
    safetensors.write_minimal(p, {"license": "mit"})
    meta = safetensors.read_metadata(p)
    assert meta == {"metadata": {"license": "mit"}, "tensors": 1}


def test_safetensors_bad_header(tmp_path):
    p = tmp_path / "bad.safetensors"
    p.write_bytes(struct.pack("<Q", 5) + b"notjs")
    with pytest.raises(safetensors.SafetensorsError):
        safetensors.read_metadata(p)
