"""Bounded ZIP access shared by APK metadata and certificate inspection."""

from __future__ import annotations

import os
import struct
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from typing import BinaryIO, Iterator

# Inspection budgets, not Android format limits. Leave room for large manifests
# and certificate chains without allocating in proportion to assets or DEX files.
MIB = 1024 * 1024
MAX_MANIFEST_BYTES = 8 * MIB
MAX_V1_BYTES = MIB
MAX_V1_TOTAL_BYTES = 8 * MIB
MAX_V1_FILES = 32
MAX_BLOCK_BYTES = 16 * MIB
MAX_DIRECTORY_BYTES = 16 * MIB
MAX_ENTRIES = 65_534  # 0xffff is also the ZIP64 sentinel.
_EOCD = struct.Struct("<4s4H2IH")
_CENTRAL_HEADER = struct.Struct("<4s16xII4H6xI")
_LOCAL_HEADER = struct.Struct("<4s2xHH4xIIIHH")


def read_at(stream: BinaryIO, offset: int, length: int) -> bytes:
    if offset < 0 or length < 0:
        raise ValueError("invalid ZIP range")
    stream.seek(offset)
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("truncated ZIP structure")
    return data


def directory_offset(stream: BinaryIO, size: int) -> int:
    """Check the directory budget before ZipFile allocates its entry list."""
    # The final record can be followed by at most a uint16-sized comment.
    start = max(0, size - _EOCD.size - 65535)
    tail = read_at(stream, start, size - start)
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or pos + _EOCD.size > len(tail):
        raise ValueError("missing or truncated ZIP end record")
    _, disk, first, local, count, length, offset, comment = _EOCD.unpack_from(tail, pos)
    end = start + pos
    if pos + _EOCD.size + comment != len(tail):
        raise ValueError("invalid ZIP comment length")
    has_locator = end >= 20 and read_at(stream, end - 20, 4) == b"PK\x06\x07"
    if count == 0xFFFF or 0xFFFFFFFF in (length, offset) or has_locator:
        raise ValueError("ZIP64 archives are unsupported")
    if disk or first or local != count:
        raise ValueError("multi-disk or inconsistent ZIP archive")
    if count > MAX_ENTRIES:
        raise ValueError(f"too many ZIP entries (limit {MAX_ENTRIES})")
    if length > MAX_DIRECTORY_BYTES or offset + length != end:
        raise ValueError("invalid or oversized ZIP central directory")

    # A forged count must not let ZipFile construct more entries than allowed.
    cursor = offset
    for _ in range(count):
        if cursor + _CENTRAL_HEADER.size > end:
            raise ValueError("truncated ZIP directory")
        header = read_at(stream, cursor, _CENTRAL_HEADER.size)
        (magic, packed, raw, name, extra, note, volume,
         local_offset) = _CENTRAL_HEADER.unpack(header)
        if 0xFFFFFFFF in (packed, raw, local_offset):
            raise ValueError("ZIP64 entries are unsupported")
        if magic != b"PK\x01\x02" or volume or local_offset >= offset:
            raise ValueError("invalid ZIP directory entry")
        cursor += _CENTRAL_HEADER.size + name + extra + note
    if cursor != end:
        raise ValueError("inconsistent ZIP directory size or entry count")
    return offset


@dataclass
class ApkArchive:
    stream: BinaryIO
    zip: zipfile.ZipFile
    directory: int
    size: int
    entry_ends: dict[int, int]

    def read_entry(self, entry: zipfile.ZipInfo, limit: int, label: str) -> bytes:
        """Read only stored or deflated metadata with bounded input and output."""
        if entry.flag_bits & 1 or entry.compress_type not in (
            zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED
        ):
            raise ValueError(f"unsupported ZIP encryption or compression for {label}")
        if max(entry.file_size, entry.compress_size) > limit:
            raise ValueError(f"{label} exceeds the {limit}-byte limit")
        header = read_at(self.stream, entry.header_offset, _LOCAL_HEADER.size)
        magic, flags, method, crc, packed, raw, name, extra = _LOCAL_HEADER.unpack(header)
        if magic != b"PK\x03\x04" or flags != entry.flag_bits or method != entry.compress_type:
            raise ValueError(f"inconsistent ZIP header for {label}")
        if 0xFFFFFFFF in (packed, raw):
            raise ValueError("ZIP64 entries are unsupported")
        # With bit 3 set, the final sizes and CRC are written after the data.
        expected = (entry.CRC, entry.compress_size, entry.file_size)
        if not flags & 8 and (crc, packed, raw) != expected:
            raise ValueError(f"inconsistent ZIP metadata for {label}")
        pos = entry.header_offset + _LOCAL_HEADER.size
        start = pos + name + extra
        if start + entry.compress_size > self.entry_ends[entry.header_offset]:
            raise ValueError(f"overlapping ZIP entries near {label}")
        encoding = "utf-8" if flags & 0x800 else "cp437"
        if read_at(self.stream, pos, name).decode(encoding) != entry.orig_filename:
            raise ValueError(f"inconsistent ZIP name for {label}")

        # ZipExtFile can stop at the declared output size even if the DEFLATE
        # stream has no end marker. Check the actual end and one extra byte.
        data = read_at(self.stream, start, entry.compress_size)
        if method == zipfile.ZIP_DEFLATED:
            decoder = zlib.decompressobj(-zlib.MAX_WBITS)
            data = decoder.decompress(data, entry.file_size + 1)
            if not decoder.eof or decoder.unused_data:
                raise ValueError(f"invalid ZIP compressed stream for {label}")
        if len(data) != entry.file_size or zlib.crc32(data) != entry.CRC:
            raise ValueError(f"incorrect ZIP size or checksum for {label}")
        return data


@contextmanager
def open_archive(path: str) -> Iterator[ApkArchive]:
    """Keep all metadata reads on the same file descriptor."""
    with open(path, "rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        offset = directory_offset(stream, size)
        try:
            with zipfile.ZipFile(stream) as zf:
                seen = set()
                for entry in zf.infolist():
                    name = entry.filename
                    if (not name or name.startswith("/") or "\\" in name
                            or "\0" in entry.orig_filename or ".." in name.split("/")):
                        raise ValueError("invalid ZIP entry path")
                    if name in seen:
                        raise ValueError("duplicate ZIP entry")
                    seen.add(name)
                ends = {}
                end = offset
                ordered = sorted(zf.infolist(), key=lambda e: e.header_offset)
                for item in reversed(ordered):
                    if item.header_offset >= end:
                        raise ValueError("overlapping ZIP entries")
                    ends[item.header_offset] = end
                    end = item.header_offset
                yield ApkArchive(stream, zf, offset, size, ends)
        except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError,
                NotImplementedError, struct.error, OverflowError) as exc:
            raise ValueError("damaged or unsupported ZIP archive") from exc
