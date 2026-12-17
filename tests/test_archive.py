"""APK archive limits and integration checks using small synthetic files."""

import io
import struct
import zipfile

import pytest

from apkfit import archive
from apkfit.apk import inspect_apk
from apkfit.axml import AxmlError
from apkfit.certs import (
    ID_V2_SIGNATURE, ID_V3_SIGNATURE, SIGNING_BLOCK_MAGIC,
    certificate_fingerprints, sha256_hex, signing_block_certs,
)
from axml_builder import sample_manifest


def make_apk(tmp_path, *, extra=(), comment=b"", compression=zipfile.ZIP_DEFLATED):
    path = tmp_path / "demo.apk"
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        zf.writestr("AndroidManifest.xml", sample_manifest())
        for name, data in extra:
            zf.writestr(name, data)
        zf.comment = comment
    return path


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_normal_archive(tmp_path, compression):
    path = make_apk(tmp_path, compression=compression, comment=b"build 42",
                    extra=[("lib/arm64-v8a/libdemo.so", b"")])
    info = inspect_apk(path)
    assert info.size_bytes == path.stat().st_size
    assert info.package == "com.example.demo"
    assert info.abis == ["arm64-v8a"]
    assert info.fingerprint is None


def test_missing_manifest(tmp_path):
    path = tmp_path / "empty.apk"
    with zipfile.ZipFile(path, "w"):
        pass
    with pytest.raises(AxmlError, match="missing"):
        inspect_apk(path)


def test_duplicate_manifest(tmp_path):
    with pytest.warns(UserWarning, match="Duplicate"):
        path = make_apk(tmp_path, extra=[("AndroidManifest.xml", sample_manifest())])
    with pytest.raises(ValueError, match="duplicate"):
        inspect_apk(path)


@pytest.mark.parametrize("name", ["../outside", "/absolute", "a/../b", "a\\b"])
def test_invalid_path(tmp_path, name):
    path = make_apk(tmp_path, extra=[(name, b"")])
    with pytest.raises(ValueError, match="path"):
        inspect_apk(path)


def test_checked_before_zipfile_loads_directory(tmp_path, monkeypatch):
    path = make_apk(tmp_path, extra=[("assets/file", b"")])
    monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: pytest.fail("too late"))
    monkeypatch.setattr(archive, "MAX_ENTRIES", 1)
    with pytest.raises(ValueError, match="entries"):
        inspect_apk(path)
    monkeypatch.setattr(archive, "MAX_ENTRIES", 2)
    monkeypatch.setattr(archive, "MAX_DIRECTORY_BYTES", 1)
    with pytest.raises(ValueError, match="directory"):
        inspect_apk(path)


def test_manifest_limit(tmp_path, monkeypatch):
    path = make_apk(tmp_path)
    size = len(sample_manifest())
    monkeypatch.setattr(archive, "MAX_MANIFEST_BYTES", size)
    assert inspect_apk(path).min_sdk == 26
    monkeypatch.setattr(archive, "MAX_MANIFEST_BYTES", size - 1)
    with pytest.raises(ValueError, match="AndroidManifest.xml"):
        inspect_apk(path)


@pytest.mark.parametrize("limit", ["MAX_V1_BYTES", "MAX_V1_TOTAL_BYTES", "MAX_V1_FILES"])
def test_v1_limits(tmp_path, monkeypatch, limit):
    path = make_apk(tmp_path, extra=[("META-INF/A.RSA", b"abc"),
                                     ("META-INF/B.EC", b"def")],
                    compression=zipfile.ZIP_STORED)
    monkeypatch.setattr(archive, limit, 4 if limit == "MAX_V1_TOTAL_BYTES" else 1)
    for read in (certificate_fingerprints, inspect_apk):
        with pytest.raises(ValueError, match="v1"):
            read(path)


@pytest.mark.parametrize("field, fmt, value", [
    (8, "HH", (0, 0)),       # entry count disagrees with directory
    (16, "I", (0,)),         # incorrect directory offset
    (20, "H", (3,)),         # missing ZIP comment
    (12, "I", (0xffffffff,)),  # ZIP64 sentinel
])
def test_inconsistent_directory(tmp_path, field, fmt, value):
    path = make_apk(tmp_path)
    data = bytearray(path.read_bytes())
    struct.pack_into("<" + fmt, data, len(data) - 22 + field, *value)
    path.write_bytes(data)
    with pytest.raises(ValueError, match="ZIP"):
        inspect_apk(path)


def test_no_whole_apk_read(tmp_path, monkeypatch):
    path = make_apk(tmp_path, extra=[("assets/padding", bytes(256 * 1024))],
                    compression=zipfile.ZIP_STORED)

    class CheckedFile(io.BytesIO):
        def read(self, size=-1):
            remaining = len(original) - self.tell()
            assert (remaining if size < 0 else size) <= 65535 + 22
            return super().read(size)

    original = path.read_bytes()
    monkeypatch.setattr("builtins.open", lambda *a, **k: CheckedFile(original))
    assert inspect_apk(path).package == "com.example.demo"


def _lp(data):
    return struct.pack("<I", len(data)) + data


def _add_block(path, pairs, *, size_delta=0):
    data = path.read_bytes()
    offset = struct.unpack_from("<I", data, len(data) - 6)[0]
    size = struct.pack("<Q", 24 + len(pairs))
    block = size + pairs + struct.pack("<Q", 24 + len(pairs) + size_delta)
    block += SIGNING_BLOCK_MAGIC
    result = bytearray(data[:offset] + block + data[offset:])
    struct.pack_into("<I", result, len(result) - 6, offset + len(block))
    path.write_bytes(result)


@pytest.mark.parametrize("scheme, block_id", [("v2", ID_V2_SIGNATURE), ("v3", ID_V3_SIGNATURE)])
def test_bounded_signing_block(tmp_path, scheme, block_id):
    path = make_apk(tmp_path)
    sdk = struct.pack("<II", 28, 35) if scheme == "v3" else b""
    signed = _lp(b"") + _lp(_lp(b"CERT")) + sdk + _lp(b"")
    signer = _lp(signed) + sdk + _lp(b"") + _lp(b"key")
    pair = struct.pack("<I", block_id) + _lp(_lp(signer))
    _add_block(path, struct.pack("<Q", len(pair)) + pair)
    assert inspect_apk(path).fingerprints[scheme] == [sha256_hex(b"CERT")]
    assert signing_block_certs(path.read_bytes()) == [b"CERT"]


@pytest.mark.parametrize("pairs, delta", [
    (b"", 1), (b"", 100000), (struct.pack("<Q", 5000) + b"abcd", 0),
])
def test_invalid_signing_block(tmp_path, pairs, delta):
    path = make_apk(tmp_path)
    _add_block(path, pairs, size_delta=delta)
    with pytest.raises(ValueError, match="signing block"):
        inspect_apk(path)


def test_signing_block_limit(tmp_path, monkeypatch):
    path = make_apk(tmp_path)
    _add_block(path, struct.pack("<QI", 4, 42))
    monkeypatch.setattr(archive, "MAX_BLOCK_BYTES", 32)
    with pytest.raises(ValueError, match="signing block"):
        inspect_apk(path)


@pytest.mark.parametrize("compression", [zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED])
def test_inconsistent_local_size(tmp_path, compression):
    path = make_apk(tmp_path, compression=compression)
    data = bytearray(path.read_bytes())
    struct.pack_into("<I", data, 22, len(sample_manifest()) - 1)
    path.write_bytes(data)
    with pytest.raises(ValueError, match="ZIP"):
        inspect_apk(path)


def test_truncated_deflate_stream(tmp_path):
    path = make_apk(tmp_path)
    data = bytearray(path.read_bytes())
    offset = struct.unpack_from("<I", data, len(data) - 6)[0]
    length = struct.unpack_from("<I", data, 18)[0]
    struct.pack_into("<I", data, 18, length - 1)
    struct.pack_into("<I", data, offset + 20, length - 1)
    path.write_bytes(data)
    with pytest.raises(ValueError, match="ZIP"):
        inspect_apk(path)


def test_entry_with_data_descriptor(tmp_path):
    class NonSeekable(io.BytesIO):
        def seek(self, *args):
            raise io.UnsupportedOperation

    buf = NonSeekable()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", sample_manifest())
    path = tmp_path / "descriptor.apk"
    path.write_bytes(buf.getvalue())
    assert inspect_apk(path).min_sdk == 26


def test_too_many_signing_block_records(tmp_path, monkeypatch):
    from apkfit import certs

    path = make_apk(tmp_path)
    _add_block(path, struct.pack("<QI", 4, 42) * 2)
    monkeypatch.setattr(certs, "MAX_BLOCK_RECORDS", 1)
    with pytest.raises(ValueError, match="too many"):
        inspect_apk(path)


def test_unsupported_metadata_compression(tmp_path):
    path = make_apk(tmp_path, compression=zipfile.ZIP_BZIP2)
    with pytest.raises(ValueError, match="compression"):
        inspect_apk(path)


def test_eocd_marker_in_comment_fails_closed(tmp_path):
    path = make_apk(tmp_path, comment=b"PK\x05\x06")
    with pytest.raises(ValueError, match="ZIP"):
        inspect_apk(path)


def test_invalid_second_signer_discards_entire_result(tmp_path):
    path = make_apk(tmp_path)
    signed = _lp(b"") + _lp(_lp(b"CERT")) + _lp(b"")
    signer = _lp(signed) + _lp(b"") + _lp(b"key")
    pair = struct.pack("<I", ID_V2_SIGNATURE) + _lp(_lp(signer) + _lp(b""))
    _add_block(path, struct.pack("<Q", len(pair)) + pair)
    with pytest.raises(ValueError, match="signing block"):
        inspect_apk(path)
