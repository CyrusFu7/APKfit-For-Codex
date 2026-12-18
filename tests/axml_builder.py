"""Build tiny synthetic binary AndroidManifest.xml files for tests.

This lets the parser tests run on any machine (including CI) without
needing a real APK on disk.  The builder writes the same chunk layout
a real ``aapt`` output uses, just much smaller:

    file header (magic 0x0003)
    string pool chunk (UTF-16 or UTF-8 strings)
    start-element chunks for <manifest>, <uses-sdk>, ...
    end-element chunks

Only the pieces apkfit reads are produced; attribute values use the
same typed-value encoding Android uses (string / int / boolean).
"""

from __future__ import annotations

import struct

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_BOOLEAN = 0x12

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _utf8_length(n: int) -> bytes:
    """Encode a 15-bit AXML length in one or two bytes."""
    if n > 0x7FFF:
        raise ValueError("string too long for a UTF-8 pool")
    if n < 128:
        return bytes([n])
    return bytes([0x80 | (n >> 8), n & 0xFF])


class ManifestBuilder:
    """Collect strings and elements, then emit one AXML byte string."""

    def __init__(self, *, utf8: bool = False):
        self.utf8 = utf8
        self.strings: list[str] = []
        self._index: dict[str, int] = {}
        self.elements: list[tuple[str, list[tuple[str, str, object]]]] = []

    def s(self, value: str) -> int:
        """Add a string to the pool (deduped) and return its index."""
        if value not in self._index:
            self._index[value] = len(self.strings)
            self.strings.append(value)
        return self._index[value]

    def element(
        self,
        tag: str,
        attrs: list[tuple[str, str, object]] | None = None,
    ) -> None:
        """Add one start element. ``attrs`` are (namespace, name, value)
        with value a str, int, or bool."""
        self.elements.append((tag, attrs or []))

    # -- chunk writers ------------------------------------------------

    def _string_pool(self) -> bytes:
        # String pool header: type, header_size, size, string_count,
        # style_count, flags, strings_start, styles_start.
        offsets: list[int] = []
        body = b""
        for text in self.strings:
            offsets.append(len(body))
            utf16 = text.encode("utf-16-le")
            units = len(utf16) // 2
            if self.utf8:
                raw = text.encode("utf-8")
                body += _utf8_length(units) + _utf8_length(len(raw)) + raw + b"\0"
            else:
                if units >= 0x8000:
                    body += struct.pack("<HH", 0x8000 | (units >> 16), units & 0xFFFF)
                else:
                    body += struct.pack("<H", units)
                body += utf16 + b"\0\0"
        body += bytes(-len(body) % 4)
        header_size = 28
        strings_start = header_size + 4 * len(self.strings)
        size = strings_start + len(body)
        out = struct.pack(
            "<HHIIIIII",
            0x0001,
            header_size,
            size,
            len(self.strings),
            0,  # style_count
            0x100 if self.utf8 else 0,
            strings_start,
            0,  # styles_start
        )
        for off in offsets:
            out += struct.pack("<I", off)
        return out + body

    def _typed_value(self, value: object) -> bytes:
        # 8 bytes: size(u16) res0(u8) data_type(u8) data(u32).
        if isinstance(value, bool):
            return struct.pack("<HBBI", 8, 0, TYPE_INT_BOOLEAN, int(value))
        if isinstance(value, int):
            return struct.pack("<HBBi", 8, 0, TYPE_INT_DEC, value)
        return struct.pack(
            "<HBBI", 8, 0, TYPE_STRING, self.s(str(value))
        )

    def _element(self, tag: str, attrs: list) -> bytes:
        attr_bytes = b""
        for ns, name, value in attrs:
            ns_index = self.s(ns) if ns else 0xFFFFFFFF
            attr_bytes += struct.pack("<III", ns_index, self.s(name), 0xFFFFFFFF)
            attr_bytes += self._typed_value(value)
        # attributeStart is 20 (size of the attrExt fields after the
        # 16-byte node header); attributes are 20 bytes each.
        header = struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102,  # start element
            16,  # header_size
            16 + 20 + len(attr_bytes),  # chunk size
            0,  # line number
            0xFFFFFFFF,  # comment
            0xFFFFFFFF,  # ns (none)
            self.s(tag),  # name
            20,  # attribute_start
            20,  # attribute_size
            len(attrs),  # attribute_count
            0xFFFF,  # id_index
            0xFFFF,  # class_index
            0xFFFF,  # style_index
        )
        return header + attr_bytes

    def _end_element(self, tag: str) -> bytes:
        return struct.pack(
            "<HHIIIII",
            0x0103,  # end element
            16,
            24,
            0,
            0xFFFFFFFF,
            0xFFFFFFFF,
            self.s(tag),
        )

    def build(self) -> bytes:
        # Strings must all be registered before the pool is written, so
        # pre-scan the elements first.
        for tag, attrs in self.elements:
            self.s(tag)
            for ns, name, value in attrs:
                if ns:
                    self.s(ns)
                self.s(name)
                if isinstance(value, str):
                    self.s(value)
        out = struct.pack("<HHI", 0x0003, 8, 0)  # file header (size patched below)
        out += self._string_pool()
        # The first element is the root. All remaining elements are its children.
        if self.elements:
            root, attrs = self.elements[0]
            out += self._element(root, attrs)
            for tag, attrs in self.elements[1:]:
                out += self._element(tag, attrs)
                out += self._end_element(tag)
            out += self._end_element(root)
        # Patch the file size into the header.
        out = out[:4] + struct.pack("<I", len(out)) + out[8:]
        return out


def sample_manifest() -> bytes:
    """A minimal manifest like a real small app would have."""
    b = ManifestBuilder()
    b.element(
        "manifest",
        [
            ("", "package", "com.example.demo"),
            (ANDROID_NS, "versionCode", 3),
            (ANDROID_NS, "versionName", "1.2"),
        ],
    )
    b.element(
        "uses-sdk",
        [
            (ANDROID_NS, "minSdkVersion", 26),
            (ANDROID_NS, "targetSdkVersion", 34),
        ],
    )
    b.element(
        "uses-permission",
        [(ANDROID_NS, "name", "android.permission.INTERNET")],
    )
    b.element(
        "uses-permission",
        [(ANDROID_NS, "name", "android.permission.CAMERA")],
    )
    b.element(
        "application",
        [
            (ANDROID_NS, "debuggable", True),
            (ANDROID_NS, "usesCleartextTraffic", False),
        ],
    )
    return b.build()
