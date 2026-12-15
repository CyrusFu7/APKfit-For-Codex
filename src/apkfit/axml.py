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


class AxmlError(ValueError):
    """Raised when the bytes are not a valid binary AndroidManifest."""


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _read_utf8_length(data: bytes, off: int) -> tuple[int, int]:
    """Read one length field of a UTF-8 string. Returns (length, new offset).

    AXML encodes lengths in 1 byte, or 2 bytes when the high bit is set.
    """
    first = data[off]
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[off + 1], off + 2
    return first, off + 1


class StringPool:
    """The string table at the start of an AXML file."""

    def __init__(self, data: bytes, chunk_off: int, chunk_size: int):
        self.strings: list[str] = []
        count = _u32(data, chunk_off + 8)
        # style_count = _u32(data, chunk_off + 12)  # unused
        flags = _u32(data, chunk_off + 16)
        strings_start = _u32(data, chunk_off + 20)
        # styles_start = _u32(data, chunk_off + 24)  # unused
        is_utf8 = bool(flags & FLAG_UTF8)
        offsets_base = chunk_off + 28  # header size of a string-pool chunk
        strings_base = chunk_off + strings_start
        for i in range(count):
            str_off = strings_base + _u32(data, offsets_base + 4 * i)
            self.strings.append(
                self._read_string(data, str_off, is_utf8)
            )

    @staticmethod
    def _read_string(data: bytes, off: int, is_utf8: bool) -> str:
        if is_utf8:
            # Two lengths: UTF-16 length, then UTF-8 length. We only need
            # the second one (the byte length of what follows).
            _utf16_len, off = _read_utf8_length(data, off)
            byte_len, off = _read_utf8_length(data, off)
            raw = data[off : off + byte_len]
            return raw.decode("utf-8", errors="replace")
        # UTF-16: length is a uint16 (or two uint16s when the high bit is set).
        length = _u16(data, off)
        off += 2
        if length & 0x8000:
            length = ((length & 0x7FFF) << 16) | _u16(data, off)
            off += 2
        raw = data[off : off + length * 2]
        return raw.decode("utf-16-le", errors="replace")

    def get(self, index: int) -> str:
        if index == NO_ENTRY or index >= len(self.strings):
            return ""
        return self.strings[index]


class Attribute:
    """One attribute of a start-element chunk."""

    __slots__ = ("ns", "name", "value")

    def __init__(self, ns: str, name: str, value: object):
        self.ns = ns          # namespace URI ("" when none)
        self.name = name      # attribute name, e.g. "versionCode"
        self.value = value    # decoded Python value (str / int / bool)


def _decode_typed_value(pool: StringPool, data: bytes, off: int) -> object:
    """Decode the 8-byte typed value at ``off`` into a Python value."""
    # Layout: size:u16, res0:u8, data_type:u8, data:u32.
    data_type = data[off + 3]
    raw = _u32(data, off + 4)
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
    """
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        raise AxmlError("not a binary Android XML file (bad magic)")

    pool: StringPool | None = None
    out: dict = {
        "package": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "permissions": [],
        "debuggable": None,
        "uses_cleartext_traffic": None,
    }

    off = 8  # skip the file header
    while off + 8 <= len(data):
        chunk_type = _u16(data, off)
        chunk_size = _u32(data, off + 4)
        if chunk_size < 8 or off + chunk_size > len(data):
            break  # truncated / corrupt chunk: stop, keep what we have

        if chunk_type == CHUNK_STRING_POOL and pool is None:
            pool = StringPool(data, off, chunk_size)
        elif chunk_type == CHUNK_START_ELEMENT and pool is not None:
            _read_element(pool, data, off, out)

        off += chunk_size

    if pool is None:
        raise AxmlError("no string pool found in AndroidManifest.xml")
    return out


def _read_element(
    pool: StringPool, data: bytes, off: int, out: dict
) -> None:
    """Read one start-element chunk and copy the facts we need into ``out``."""
    # Start-element layout (all offsets from the chunk start ``off``):
    #   chunk header: type(2) header_size(2) size(4)
    #   line_number(4) comment(4) ns(4) name(4)
    #   attribute_start(2) attribute_size(2) attribute_count(2)
    #   id_index(2) class_index(2) style_index(2)
    # attribute_start is relative to the element body, which begins
    # after the 16-byte node header (chunk header + line + comment).
    name_index = _u32(data, off + 20)
    attr_start = _u16(data, off + 24)
    attr_size = _u16(data, off + 26)
    attr_count = _u16(data, off + 28)

    tag = pool.get(name_index)
    attrs_base = off + 16 + attr_start  # attributes start after the header
    attrs: list[Attribute] = []
    for i in range(attr_count):
        a_off = attrs_base + i * attr_size
        a_ns = pool.get(_u32(data, a_off))
        a_name = pool.get(_u32(data, a_off + 4))
        # The typed value starts right after ns/name/raw_value (12 bytes).
        value = _decode_typed_value(pool, data, a_off + 12)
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
    elif tag == "uses-permission":
        name = get("name", ANDROID_NS)
        if isinstance(name, str) and name:
            out["permissions"].append(name)
    elif tag == "application":
        dbg = get("debuggable", ANDROID_NS)
        out["debuggable"] = dbg if isinstance(dbg, bool) else None
        clear = get("usesCleartextTraffic", ANDROID_NS)
        out["uses_cleartext_traffic"] = (
            clear if isinstance(clear, bool) else None
        )
