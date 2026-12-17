"""Minimal parser for binary AndroidManifest.xml (AXML).

Android stores ``AndroidManifest.xml`` inside an APK in a binary format
(``AXML``).  This module decodes it with only the Python standard library:
no Android SDK, no ``aapt`` / ``apkanalyzer`` needed.

The format (little-endian) is a stream of chunks::

    file header:  type=0x0003, header_size=8, size
    chunk:        type, header_size, size, payload...

Chunk types we care about:

* ``0x0001`` string pool -- all strings in the file live here.
* ``0x0102`` start element -- an XML tag with attributes.
* ``0x0100`` / ``0x0101`` start/end namespace (skipped).
* ``0x0103`` end element, ``0x0104`` text (skipped).

Only the manifest facts apkfit needs are extracted: package name,
versionCode / versionName, minSdk / targetSdk, permissions, the
``debuggable`` / ``usesCleartextTraffic`` flags, and (for ``uses-sdk``)
the SDK levels.  Everything else is ignored, which keeps the parser
small and easy to read.
"""

from __future__ import annotations

import struct

# Chunk types in a binary Android XML file.
CHUNK_STRING_POOL = 0x0001
CHUNK_START_NAMESPACE = 0x0100
CHUNK_END_NAMESPACE = 0x0101
CHUNK_START_ELEMENT = 0x0102
CHUNK_END_ELEMENT = 0x0103
CHUNK_CDATA = 0x0104

# Typed-value data types (from android.util.TypedValue).
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# String pool flag: strings are stored as UTF-8 instead of UTF-16.
FLAG_UTF8 = 0x100

# The namespace URI Android uses for manifest attributes.
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# A "no value" marker used by AXML for missing indexes.
NO_ENTRY = 0xFFFFFFFF

# Reused offsets and permission references can expand far beyond the XML bytes.
MAX_POOL_STRINGS = 262_144
MAX_POOL_CHARS = 8 * 1024 * 1024
MAX_PERMISSION_CHARS = 1024 * 1024


class AxmlError(ValueError):
    """Raised when the bytes are not a valid binary AndroidManifest."""


def _u16(data: bytes, off: int, what: str = "uint16",
         limit: int | None = None) -> int:
    """Read a little-endian uint16, raising AxmlError outside the bounds."""
    end = len(data) if limit is None else limit
    if off < 0 or off + 2 > end:
        raise AxmlError(f"{what} is outside the input (offset {off})")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int, what: str = "uint32",
         limit: int | None = None) -> int:
    """Read a little-endian uint32, raising AxmlError outside the bounds."""
    end = len(data) if limit is None else limit
    if off < 0 or off + 4 > end:
        raise AxmlError(f"{what} is outside the input (offset {off})")
    return struct.unpack_from("<I", data, off)[0]


def _read_utf8_length(data: bytes, off: int,
                      limit: int | None = None) -> tuple[int, int]:
    """Read one length field of a UTF-8 string. Returns (length, new offset).

    AXML encodes lengths in 1 byte, or 2 bytes when the high bit is set.
    """
    end = len(data) if limit is None else limit
    if off >= end:
        raise AxmlError("string length is outside the input")
    first = data[off]
    if first & 0x80:
        if off + 1 >= end:
            raise AxmlError("string length is outside the input")
        return ((first & 0x7F) << 8) | data[off + 1], off + 2
    return first, off + 1


class StringPool:
    """The string table at the start of an AXML file."""

    def __init__(self, data: bytes, chunk_off: int, chunk_size: int):
        self.strings: list[str] = []
        chunk_end = chunk_off + chunk_size
        if chunk_size < 28:
            raise AxmlError("string pool chunk is too small")
        if chunk_end > len(data):
            raise AxmlError("string pool chunk extends beyond the input")
        count = _u32(data, chunk_off + 8, "string pool count")
        style_count = _u32(data, chunk_off + 12, "string pool style count")
        flags = _u32(data, chunk_off + 16, "string pool flags")
        strings_start = _u32(data, chunk_off + 20, "string pool strings_start")
        # styles_start = _u32(data, chunk_off + 24)  # unused
        is_utf8 = bool(flags & FLAG_UTF8)
        offsets_base = chunk_off + 28  # header size of a string-pool chunk
        # 偏移表（字符串 + 样式）必须完整落在 chunk 内，否则 count 就是假的。
        if 28 + 4 * count + 4 * style_count > chunk_size:
            raise AxmlError("string pool offset table extends beyond its chunk")
        if strings_start < 28 + 4 * count + 4 * style_count:
            raise AxmlError("string pool strings_start is too small")
        if strings_start > chunk_size:
            raise AxmlError("string pool strings_start is outside its chunk")
        strings_base = chunk_off + strings_start
        if count > MAX_POOL_STRINGS:
            raise AxmlError("string pool entry limit exceeded")
        chars = 0
        for i in range(count):
            rel = _u32(data, offsets_base + 4 * i, "string offset")
            if strings_base + rel > chunk_end:
                raise AxmlError(f"string {i} offset is outside the string pool")
            value = self._read_string(data, strings_base + rel, chunk_end, is_utf8)
            chars += len(value)
            if chars > MAX_POOL_CHARS:
                raise AxmlError("decoded string pool character limit exceeded")
            self.strings.append(value)

    @staticmethod
    def _read_string(data: bytes, off: int, limit: int, is_utf8: bool) -> str:
        if is_utf8:
            # Two lengths: UTF-16 length, then UTF-8 length. We only need
            # the second one (the byte length of what follows).
            _utf16_len, off = _read_utf8_length(data, off, limit)
            byte_len, off = _read_utf8_length(data, off, limit)
            if off + byte_len > limit:
                raise AxmlError("UTF-8 string extends beyond the string pool")
            raw = data[off : off + byte_len]
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AxmlError(f"invalid UTF-8 in string pool: {exc}") from exc
        # UTF-16: length is a uint16 (or two uint16s when the high bit is set).
        length = _u16(data, off, "UTF-16 string length", limit)
        off += 2
        if length & 0x8000:
            length = ((length & 0x7FFF) << 16) | _u16(
                data, off, "UTF-16 string length", limit
            )
            off += 2
        if off + length * 2 > limit:
            raise AxmlError("UTF-16 string extends beyond the string pool")
        raw = data[off : off + length * 2]
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise AxmlError(f"invalid UTF-16 in string pool: {exc}") from exc

    def get(self, index: int) -> str:
        if index == NO_ENTRY:
            return ""
        if index >= len(self.strings):
            raise AxmlError(
                f"string index {index} is out of range "
                f"({len(self.strings)} strings in pool)"
            )
        return self.strings[index]


class Attribute:
    """One attribute of a start-element chunk."""

    __slots__ = ("ns", "name", "value")

    def __init__(self, ns: str, name: str, value: object):
        self.ns = ns          # namespace URI ("" when none)
        self.name = name      # attribute name, e.g. "versionCode"
        self.value = value    # decoded Python value (str / int / bool)


def _decode_typed_value(pool: StringPool, data: bytes, off: int,
                        limit: int) -> object:
    """Decode the 8-byte typed value at ``off`` into a Python value.

    ``limit`` is the end of the enclosing chunk: the 8 bytes must fit.
    """
    # Layout: size:u16, res0:u8, data_type:u8, data:u32.
    if off + 8 > limit:
        raise AxmlError("typed value extends beyond its chunk")
    data_type = data[off + 3]
    raw = _u32(data, off + 4, "typed value data", limit)
    if data_type == TYPE_STRING:
        return pool.get(raw)
    if data_type == TYPE_INT_DEC:
        # Signed 32-bit integer.
        return struct.unpack("<i", struct.pack("<I", raw))[0]
    if data_type == TYPE_INT_HEX:
        return raw
    if data_type == TYPE_INT_BOOLEAN:
        return bool(raw)
    # References, dimensions, colors, ... : fall back to the raw number.
    return raw


def parse_manifest(data: bytes) -> dict:
    """Parse binary AndroidManifest.xml bytes into a plain dict.

    Returns keys like ``package``, ``version_code``, ``version_name``,
    ``min_sdk``, ``target_sdk``, ``permissions`` (list), ``debuggable``,
    ``uses_cleartext_traffic``.  Missing values are ``None`` (or ``[]``).

    Strict: any truncated or corrupt chunk raises :class:`AxmlError`.
    A damaged file never yields a partial result that looks successful.
    """
    if len(data) < 8:
        raise AxmlError("not a binary Android XML file (too short)")
    if _u16(data, 0, "file type") != 0x0003:
        raise AxmlError("not a binary Android XML file (bad magic)")
    if _u16(data, 2, "file header size") != 8:
        raise AxmlError("not a binary Android XML file (bad header size)")
    # A file truncated between chunks can still pass every per-chunk check.
    declared_size = _u32(data, 4, "file size")
    if declared_size != len(data):
        raise AxmlError(
            f"AndroidManifest.xml declares {declared_size} bytes, got {len(data)}"
        )

    pool: StringPool | None = None
    out: dict = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "permissions": [],
        "permission_limits": {},
        "debuggable": None,
        "uses_cleartext_traffic": None,
    }

    off = 8  # skip the file header
    while off < len(data):
        if off + 8 > len(data):
            raise AxmlError(f"truncated chunk header at offset {off}")
        chunk_type = _u16(data, off, "chunk type")
        header_size = _u16(data, off + 2, "chunk header size")
        chunk_size = _u32(data, off + 4, "chunk size")
        if header_size < 8:
            raise AxmlError(
                f"chunk header size {header_size} is too small at offset {off}"
            )
        if chunk_size < header_size:
            raise AxmlError(
                f"chunk size {chunk_size} is smaller than its header "
                f"{header_size} at offset {off}"
            )
        if off + chunk_size > len(data):
            raise AxmlError(
                f"chunk at offset {off} extends beyond the input"
            )
        chunk_end = off + chunk_size  # >= off + 8: offset strictly advances

        try:
            if chunk_type == CHUNK_STRING_POOL and pool is None:
                pool = StringPool(data, off, chunk_size)
            elif chunk_type == CHUNK_START_ELEMENT and pool is not None:
                _read_element(pool, data, off, chunk_end, out)
        except (struct.error, IndexError, UnicodeDecodeError) as exc:
            raise AxmlError(
                f"cannot parse chunk at offset {off}: {exc}"
            ) from exc

        off = chunk_end

    if pool is None:
        raise AxmlError("no string pool found in AndroidManifest.xml")
    if sum(map(len, out["permissions"])) > MAX_PERMISSION_CHARS:
        raise AxmlError("permission name character limit exceeded")
    return out


def _record_permission(
    out: dict, name: str, min_api: int | None, max_sdk: int | None
) -> None:
    """Record a permission once (order-preserving) and merge its limits.

    A permission declared twice applies on an API level if *any*
    declaration applies there, so limits merge outward: the lowest
    min_api and the highest max_sdk win, and an unbounded declaration
    removes that bound entirely.
    """
    if name not in out["permissions"]:
        out["permissions"].append(name)
    limits = out["permission_limits"]
    if name in limits:
        old_min, old_max = limits[name]
        merged_min = (
            None
            if old_min is None or min_api is None
            else min(old_min, min_api)
        )
        merged_max = (
            None
            if old_max is None or max_sdk is None
            else max(old_max, max_sdk)
        )
        limits[name] = (merged_min, merged_max)
    else:
        limits[name] = (min_api, max_sdk)


def _read_element(
    pool: StringPool, data: bytes, off: int, chunk_end: int, out: dict
) -> None:
    """Read one start-element chunk and copy the facts we need into ``out``."""
    # Start-element layout (all offsets from the chunk start ``off``):
    #   chunk header: type(2) header_size(2) size(4)
    #   line_number(4) comment(4) ns(4) name(4)
    #   attribute_start(2) attribute_size(2) attribute_count(2)
    #   id_index(2) class_index(2) style_index(2)
    # attribute_start is relative to the element body, which begins
    # after the 16-byte node header (chunk header + line + comment).
    # The fixed element header is 36 bytes and must fit in the chunk.
    if off + 36 > chunk_end:
        raise AxmlError("start element chunk is too small")
    name_index = _u32(data, off + 20, "element name index", chunk_end)
    attr_start = _u16(data, off + 24, "attribute start", chunk_end)
    attr_size = _u16(data, off + 26, "attribute size", chunk_end)
    attr_count = _u16(data, off + 28, "attribute count", chunk_end)

    # Each attribute is 20 bytes (ns/name/raw_value + 8-byte typed value).
    if attr_size < 20:
        raise AxmlError(f"attribute size {attr_size} is too small")
    if attr_start < 20:
        raise AxmlError(f"attribute start {attr_start} is too small")
    attrs_base = off + 16 + attr_start  # attributes start after the header
    if attrs_base + attr_count * attr_size > chunk_end:
        raise AxmlError("attributes extend beyond the element chunk")

    tag = pool.get(name_index)
    attrs: list[Attribute] = []
    for i in range(attr_count):
        a_off = attrs_base + i * attr_size
        a_ns = pool.get(_u32(data, a_off, "attribute namespace index", chunk_end))
        a_name = pool.get(_u32(data, a_off + 4, "attribute name index", chunk_end))
        # The typed value starts right after ns/name/raw_value (12 bytes).
        value = _decode_typed_value(pool, data, a_off + 12, chunk_end)
        attrs.append(Attribute(a_ns, a_name, value))

    def get(name: str, namespace: str = "") -> object:
        for attr in attrs:
            if attr.name == name and attr.ns == namespace:
                return attr.value
        return None

    if tag == "manifest":
        out["package"] = get("package")
        code = get("versionCode", ANDROID_NS)
        out["version_code"] = code if isinstance(code, int) else None
        out["version_name"] = get("versionName", ANDROID_NS)
    elif tag == "uses-sdk":
        min_sdk = get("minSdkVersion", ANDROID_NS)
        target_sdk = get("targetSdkVersion", ANDROID_NS)
        out["min_sdk"] = min_sdk if isinstance(min_sdk, int) else None
        out["target_sdk"] = (
            target_sdk if isinstance(target_sdk, int) else None
        )
    elif tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
        name = get("name", ANDROID_NS)
        if isinstance(name, str) and name:
            # uses-permission-sdk-23/m only applies on API 23 and up.
            min_api = 23 if tag != "uses-permission" else None
            max_sdk = get("maxSdkVersion", ANDROID_NS)
            max_sdk = max_sdk if isinstance(max_sdk, int) else None
            _record_permission(out, name, min_api, max_sdk)
    elif tag == "application":
        dbg = get("debuggable", ANDROID_NS)
        out["debuggable"] = dbg if isinstance(dbg, bool) else None
        clear = get("usesCleartextTraffic", ANDROID_NS)
        out["uses_cleartext_traffic"] = (
            clear if isinstance(clear, bool) else None
        )
