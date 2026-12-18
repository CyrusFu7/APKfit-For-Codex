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
from apk_builder import write_apk
from axml_builder import sample_manifest
from pkcs7_builder import PUBLIC_KEY, certificate, fake_pkcs7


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


def test_abi_requires_a_direct_native_library(tmp_path):
    path = make_apk(tmp_path, extra=[
        ("lib/x86/", b""),
        ("lib/x86/README.txt", b"notes"),
        ("lib/x86_64/sub/libnested.so", b""),
        ("lib/armeabi/notes.so.txt", b""),
        ("lib/arm64-v8a/libdemo.so", b""),
        ("lib/arm64-v8a/libother.so", b""),
    ])
    assert inspect_apk(path).abis == ["arm64-v8a"]


def test_generated_multi_abi_sample_is_reproducible(tmp_path):
    options = dict(utf8=True, abis=("x86", "arm64-v8a"), signature=fake_pkcs7())
    first, second = tmp_path / "first.apk", tmp_path / "second.apk"
    write_apk(first, **options)
    write_apk(second, **options)
    assert first.read_bytes() == second.read_bytes()
    assert inspect_apk(first).abis == ["arm64-v8a", "x86"]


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


def _signer(chain, *, sdk=b"", outer_sdk=None, key=PUBLIC_KEY, attrs=b""):
    record = _lp(struct.pack("<I", 0x0103) + _lp(b"dummy"))
    certs = b"".join(_lp(c) for c in chain)
    signed = _lp(record) + _lp(certs) + sdk + _lp(attrs)
    outer = sdk if outer_sdk is None else outer_sdk
    return _lp(signed) + outer + _lp(record) + _lp(key)


def _pair(block_id, *signers):
    pair = struct.pack("<I", block_id) + _lp(b"".join(_lp(s) for s in signers))
    return struct.pack("<Q", len(pair)) + pair


@pytest.mark.parametrize("scheme, block_id", [("v2", ID_V2_SIGNATURE), ("v3", ID_V3_SIGNATURE)])
def test_bounded_signing_block(tmp_path, scheme, block_id):
    path = make_apk(tmp_path)
    sdk = struct.pack("<II", 28, 35) if scheme == "v3" else b""
    leaf = certificate()
    signer = _signer([leaf, certificate(serial=2)], sdk=sdk)
    _add_block(path, _pair(block_id, signer))
    assert inspect_apk(path).fingerprints[scheme] == [sha256_hex(leaf)]
    assert signing_block_certs(path.read_bytes()) == [leaf]


def test_v2_multiple_signers(tmp_path):
    path = make_apk(tmp_path)
    first, second = certificate(), certificate(serial=2)
    pair = _pair(ID_V2_SIGNATURE, _signer([first]), _signer([second]))
    _add_block(path, pair)
    assert inspect_apk(path).fingerprints["v2"] == sorted(map(sha256_hex, (first, second)))


@pytest.mark.parametrize("signer", [
    _signer([certificate()])[:-1],
    _signer([certificate()]) + b"extra",
    _signer([certificate()], key=b"other"),
    _signer([b"not DER"]),
    _signer([certificate()], attrs=_lp(b"")),
], ids=["short-key", "trailing", "wrong-key", "invalid-der", "short-attribute"])
def test_bad_signer_does_not_fall_back_to_v1(tmp_path, signer):
    path = make_apk(tmp_path, extra=[("META-INF/TEST.RSA", fake_pkcs7())])
    _add_block(path, _pair(ID_V2_SIGNATURE, signer))
    with pytest.raises(ValueError, match="signing block"):
        inspect_apk(path)


@pytest.mark.parametrize("inner, outer", [((35, 28), (35, 28)), ((28, 33), (28, 35))])
def test_v3_sdk_ranges(tmp_path, inner, outer):
    path = make_apk(tmp_path)
    signer = _signer([certificate()], sdk=struct.pack("<II", *inner),
                     outer_sdk=struct.pack("<II", *outer))
    _add_block(path, _pair(ID_V3_SIGNATURE, signer))
    with pytest.raises(ValueError, match="SDK"):
        inspect_apk(path)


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
    _add_block(path, _pair(ID_V2_SIGNATURE, _signer([certificate()]), b""))
    with pytest.raises(ValueError, match="signing block"):
        inspect_apk(path)


def test_chain_certificates_still_count_towards_block_limit(tmp_path, monkeypatch):
    from apkfit import certs

    path = make_apk(tmp_path)
    chain = _signer([certificate(), certificate(serial=2)])
    _add_block(path, _pair(ID_V2_SIGNATURE, chain, chain))
    monkeypatch.setattr(certs, "MAX_BLOCK_RECORDS", 3)
    with pytest.raises(ValueError, match="too many"):
        inspect_apk(path)


@pytest.mark.parametrize("marker", [0x3BA06F8C, 0x559F8B02, 0x1B93AD61])
def test_unverified_rotation_cannot_pass_compare(tmp_path, marker):
    from apkfit.verdict import compare_upgrade

    path = make_apk(tmp_path, extra=[("META-INF/ONE.RSA", fake_pkcs7())])
    old = inspect_apk(path)
    if marker == 0x1B93AD61:
        pair = struct.pack("<QI", 4, marker)  # unsupported v3.1 block
    else:
        attr = _lp(struct.pack("<II", marker, 33))
        signer = _signer([certificate()], sdk=struct.pack("<II", 28, 35), attrs=attr)
        pair = _pair(ID_V3_SIGNATURE, signer)
    _add_block(path, pair)
    new = inspect_apk(path)
    assert old.fingerprint == new.fingerprint
    assert new.signer_evidence_incomplete
    assert compare_upgrade(old, new).status == "unknown"


def test_different_schemes_remain_visible(tmp_path):
    from apkfit.verdict import compare_upgrade

    path = make_apk(tmp_path, extra=[("META-INF/ONE.RSA", fake_pkcs7())])
    _add_block(path, _pair(ID_V2_SIGNATURE, _signer([certificate(serial=2)])))
    info = inspect_apk(path)
    assert info.to_dict()["certificate_sha256_by_scheme"] == {
        "v1": [sha256_hex(certificate())],
        "v2": [sha256_hex(certificate(serial=2))],
        "v3": [],
    }
    assert info.fingerprint == info.fingerprints["v2"][0]
    assert compare_upgrade(info, info).status == "unknown"


def test_repeated_scheme_id_rejected(tmp_path):
    path = make_apk(tmp_path)
    pair = _pair(ID_V2_SIGNATURE, _signer([certificate()]))
    _add_block(path, pair + pair)
    with pytest.raises(ValueError, match="duplicate"):
        inspect_apk(path)
