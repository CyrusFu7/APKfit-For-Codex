"""Tests for the binary AndroidManifest.xml parser."""

import struct

import pytest

from apkfit.axml import AxmlError, parse_manifest
from axml_builder import ManifestBuilder, sample_manifest, ANDROID_NS


def test_sample_manifest_parses():
    info = parse_manifest(sample_manifest())
    assert info["package"] == "com.example.demo"
    assert info["version_code"] == 3
    assert info["version_name"] == "1.2"
    assert info["min_sdk"] == 26
    assert info["target_sdk"] == 34
    assert info["permissions"] == [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
    ]
    assert info["debuggable"] is True
    assert info["uses_cleartext_traffic"] is False


def test_missing_values_are_none():
    b = ManifestBuilder()
    b.element("manifest", [("", "package", "com.example.bare")])
    info = parse_manifest(b.build())
    assert info["package"] == "com.example.bare"
    assert info["version_code"] is None
    assert info["version_name"] is None
    assert info["min_sdk"] is None
    assert info["permissions"] == []


def test_garbage_is_rejected():
    with pytest.raises(AxmlError):
        parse_manifest(b"this is not an AXML file at all")


def test_empty_is_rejected():
    with pytest.raises(AxmlError):
        parse_manifest(b"")


def test_version_code_is_int_not_string():
    # A versionCode stored as a string must not be mistaken for a number.
    b = ManifestBuilder()
    b.element(
        "manifest",
        [
            ("", "package", "com.example.str"),
            (ANDROID_NS, "versionCode", "7"),  # string, not int
        ],
    )
    info = parse_manifest(b.build())
    assert info["version_code"] is None  # string is ignored, not coerced


# ---- APK-01：AXML 严格解析 ----

def _chunk_offsets(data: bytes) -> list[tuple[int, int]]:
    """按声明的 chunk size 走一遍文件，返回 [(offset, size), ...]。"""
    offs = []
    off = 8
    while off + 8 <= len(data):
        size = struct.unpack_from("<I", data, off + 4)[0]
        offs.append((off, size))
        if size < 8:
            break
        off += size
    return offs


def _with_u32(data: bytes, off: int, value: int) -> bytes:
    out = bytearray(data)
    struct.pack_into("<I", out, off, value)
    return bytes(out)


def _with_u16(data: bytes, off: int, value: int) -> bytes:
    out = bytearray(data)
    struct.pack_into("<H", out, off, value)
    return bytes(out)


def test_short_header_is_rejected():
    with pytest.raises(AxmlError):
        parse_manifest(b"\x03\x00\x08\x00\x10\x00")


def test_bad_magic_is_rejected():
    data = _with_u16(sample_manifest(), 0, 0x0004)
    with pytest.raises(AxmlError):
        parse_manifest(data)


@pytest.mark.parametrize("size_delta", [-1, 1])
def test_mismatched_file_size_is_rejected(size_delta):
    data = sample_manifest()
    with pytest.raises(AxmlError):
        parse_manifest(_with_u32(data, 4, len(data) + size_delta))


def test_truncation_before_uses_sdk_is_rejected():
    data = sample_manifest()
    uses_sdk_off, _ = _chunk_offsets(data)[2]
    # Every remaining chunk is complete, but the file header promises more.
    with pytest.raises(AxmlError):
        parse_manifest(data[:uses_sdk_off])


def test_truncated_after_manifest_is_rejected():
    # Keep the file size consistent to exercise the inner chunk check.
    data = sample_manifest()
    offs = _chunk_offsets(data)
    uses_sdk_off, uses_sdk_size = offs[2]  # <uses-sdk> 元素
    cut = uses_sdk_off + uses_sdk_size // 2
    assert cut < len(data)
    with pytest.raises(AxmlError):
        parse_manifest(_with_u32(data[:cut], 4, cut))


def test_chunk_size_beyond_data_is_rejected():
    data = sample_manifest()
    offs = _chunk_offsets(data)
    uses_sdk_off, _ = offs[2]  # <uses-sdk> 元素
    bad = _with_u32(data, uses_sdk_off + 4, 0xFFFFFF00)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_chunk_size_zero_is_rejected():
    data = sample_manifest()
    offs = _chunk_offsets(data)
    manifest_off, _ = offs[1]
    bad = _with_u32(data, manifest_off + 4, 0)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_chunk_size_smaller_than_header_is_rejected():
    data = sample_manifest()
    offs = _chunk_offsets(data)
    manifest_off, _ = offs[1]
    bad = _with_u32(data, manifest_off + 4, 4)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_chunk_header_size_invalid_is_rejected():
    data = sample_manifest()
    offs = _chunk_offsets(data)
    manifest_off, _ = offs[1]
    bad = _with_u16(data, manifest_off + 2, 0)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_trailing_bytes_are_rejected():
    data = sample_manifest() + b"\x01\x02\x03"
    with pytest.raises(AxmlError):
        parse_manifest(_with_u32(data, 4, len(data)))


def test_string_pool_offset_out_of_range_is_rejected():
    data = sample_manifest()
    # 字符串池在偏移 8 处；偏移表在池头 +28，第一个表项指向第 0 个字符串。
    bad = _with_u32(data, 8 + 28, 0x00FFFF00)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_string_pool_truncated_string_is_rejected():
    data = sample_manifest()
    # 字符串数据区起点 = 池偏移 + strings_start（池头 +20 处的值）。
    strings_start = struct.unpack_from("<I", data, 8 + 20)[0]
    first_string_off = 8 + strings_start
    # 把第 0 个字符串的 UTF-16 长度改成远超剩余字节。
    bad = _with_u16(data, first_string_off, 0x7FFF)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_string_pool_count_too_large_is_rejected():
    data = sample_manifest()
    bad = _with_u32(data, 8 + 8, 0xFFFFFF00)  # 字符串数量字段
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_element_attribute_count_overflow_is_rejected():
    data = sample_manifest()
    offs = _chunk_offsets(data)
    manifest_off, _ = offs[1]
    bad = _with_u16(data, manifest_off + 28, 0xFFFF)  # attribute_count
    with pytest.raises(AxmlError):
        parse_manifest(bad)


def test_string_index_out_of_range_is_rejected():
    # <manifest> 元素的 name 索引指向池外：旧实现会静默读成空串。
    data = sample_manifest()
    offs = _chunk_offsets(data)
    manifest_off, _ = offs[1]
    bad = _with_u32(data, manifest_off + 20, 0x0000FFFF)
    with pytest.raises(AxmlError):
        parse_manifest(bad)


@pytest.mark.parametrize("budget", ["MAX_POOL_STRINGS", "MAX_POOL_CHARS", "MAX_PERMISSION_CHARS"])
def test_manifest_expansion_budget(monkeypatch, budget):
    from apkfit import axml

    monkeypatch.setattr(axml, budget, 1)
    with pytest.raises(AxmlError, match="limit"):
        parse_manifest(sample_manifest())


# ---- APK-05：权限解析 ----

def test_duplicate_permissions_are_deduplicated():
    b = ManifestBuilder()
    b.element("manifest", [("", "package", "com.example.dup")])
    b.element(
        "uses-permission",
        [(ANDROID_NS, "name", "android.permission.CAMERA")],
    )
    b.element(
        "uses-permission",
        [(ANDROID_NS, "name", "android.permission.CAMERA")],
    )
    info = parse_manifest(b.build())
    assert info["permissions"] == ["android.permission.CAMERA"]


def test_uses_permission_sdk_23_is_collected():
    b = ManifestBuilder()
    b.element("manifest", [("", "package", "com.example.sdk23")])
    b.element(
        "uses-permission-sdk-23",
        [(ANDROID_NS, "name", "android.permission.CAMERA")],
    )
    b.element(
        "uses-permission-sdk-m",
        [(ANDROID_NS, "name", "android.permission.RECORD_AUDIO")],
    )
    info = parse_manifest(b.build())
    assert info["permissions"] == [
        "android.permission.CAMERA",
        "android.permission.RECORD_AUDIO",
    ]
    assert info["permission_limits"]["android.permission.CAMERA"] == (23, None)
    assert info["permission_limits"]["android.permission.RECORD_AUDIO"] == (23, None)


def test_permission_max_sdk_is_recorded():
    b = ManifestBuilder()
    b.element("manifest", [("", "package", "com.example.maxsdk")])
    b.element(
        "uses-permission",
        [
            (ANDROID_NS, "name", "android.permission.CAMERA"),
            (ANDROID_NS, "maxSdkVersion", 32),
        ],
    )
    info = parse_manifest(b.build())
    assert info["permission_limits"]["android.permission.CAMERA"] == (None, 32)


def test_permission_limits_merge_across_declarations():
    b = ManifestBuilder()
    b.element("manifest", [("", "package", "com.example.merge")])
    b.element(
        "uses-permission",
        [
            (ANDROID_NS, "name", "android.permission.CAMERA"),
            (ANDROID_NS, "maxSdkVersion", 32),
        ],
    )
    b.element(
        "uses-permission",
        [(ANDROID_NS, "name", "android.permission.CAMERA")],
    )
    info = parse_manifest(b.build())
    assert info["permissions"] == ["android.permission.CAMERA"]
    # One declaration has no maxSdkVersion, so the permission can apply
    # on any API level.
    assert info["permission_limits"]["android.permission.CAMERA"] == (None, None)


# APK-07: code points, UTF-16 code units and UTF-8 bytes have different lengths.
@pytest.mark.parametrize("name", ["版本🚀", "🚀" * 16384], ids=["short", "long"])
def test_utf16_non_bmp_version(name):
    builder = ManifestBuilder()
    builder.element("manifest", [(ANDROID_NS, "versionName", name)])
    assert parse_manifest(builder.build())["version_name"] == name


@pytest.mark.parametrize("name", ["a" * 127, "a" * 128, "汉" * 43, "版本🚀" * 40],
                         ids=["short", "long", "long-bytes", "long-both"])
def test_utf8_pool_length_boundaries(name):
    builder = ManifestBuilder(utf8=True)
    builder.element("manifest", [(ANDROID_NS, "versionName", name)])
    data = builder.build()
    assert struct.unpack_from("<I", data, 8 + 16)[0] & 0x100
    assert parse_manifest(data)["version_name"] == name


def test_utf8_pool_counts_units_and_bytes_separately():
    builder = ManifestBuilder(utf8=True)
    builder.element("manifest", [(ANDROID_NS, "versionName", "🚀")])
    data = builder.build()
    # One emoji occupies two UTF-16 units and four UTF-8 bytes.
    encoded = b"\x02\x04" + "🚀".encode("utf-8") + b"\0"
    assert encoded in data
    broken = data.replace(encoded, b"\x02\x04\xff" + encoded[3:], 1)
    with pytest.raises(AxmlError, match="invalid UTF-8"):
        parse_manifest(broken)
