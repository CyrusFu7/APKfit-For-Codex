"""Extract signing certificates from an APK, without any SDK tool.

Android verifies an update by comparing signing certificates, so apkfit
needs the certificate fingerprint of each APK.  Two places can hold it:

* **v1 (JAR signing):** ``META-INF/*.RSA`` (or ``*.DSA`` / ``*.EC``) is a
  PKCS#7 ``SignedData`` blob.  The X.509 certificate sits inside it as
  DER bytes; apkfit hashes those exact bytes with SHA-256.
* **v2 / v3 signing block:** a block just before the ZIP central
  directory, identified by the magic ``APK Sig Block 42``.  Each signer
  entry carries length-prefixed certificate blobs; the extracted blobs
  are hashed the same way.

Only the certificate *bytes* are hashed -- never a private key, and no
file is ever uploaded anywhere.  Everything runs locally.
"""

from __future__ import annotations

import hashlib
import io
import struct
from typing import BinaryIO, Iterator

from . import archive

SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"
ID_V2_SIGNATURE = 0x7109871A
ID_V3_SIGNATURE = 0xF05368C0


def sha256_hex(data: bytes) -> str:
    """SHA-256 fingerprint, lowercase hex (the format Android tools use)."""
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Minimal DER reader (just enough to find a certificate inside PKCS#7)
# ---------------------------------------------------------------------------

def _der_tlv(data: bytes, off: int) -> tuple[int, int, int, int]:
    """Read one DER tag-length-value at ``off``.

    Returns ``(tag, content_start, content_end, total_end)``.
    Raises ValueError on malformed input.
    """
    if off >= len(data):
        raise ValueError("DER data ends unexpectedly")
    tag = data[off]
    off += 1
    # Multi-byte tag (rare here, but handle it so we never mis-parse).
    if tag & 0x1F == 0x1F:
        while True:
            byte = data[off]
            off += 1
            if not byte & 0x80:
                break
    if off >= len(data):
        raise ValueError("DER length missing")
    first_len = data[off]
    off += 1
    if first_len & 0x80:
        n_bytes = first_len & 0x7F
        if n_bytes == 0 or n_bytes > 4:
            raise ValueError("unsupported DER length form")
        length = int.from_bytes(data[off : off + n_bytes], "big")
        off += n_bytes
    else:
        length = first_len
    content_start = off
    content_end = off + length
    if content_end > len(data):
        raise ValueError("DER value runs past the end of the data")
    return tag, content_start, content_end, content_end


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    """Split a constructed DER value into ``(tag, start, end)`` children."""
    children = []
    off = start
    while off < end:
        tag, c_start, c_end, total_end = _der_tlv(data, off)
        children.append((tag, c_start, c_end))
        off = total_end
    return children


def cert_from_pkcs7(blob: bytes) -> bytes | None:
    """Return the first X.509 certificate's DER bytes from a PKCS#7 blob.

    Layout: ContentInfo SEQUENCE -> [0] SignedData -> certificates [0]
    (context tag 0xA0) -> first SEQUENCE is the certificate.
    Returns None when the structure is not what we expect.
    """
    try:
        tag, c_start, c_end, _ = _der_tlv(blob, 0)
        if tag != 0x30:  # ContentInfo must be a SEQUENCE
            return None
        # ContentInfo children: OID, then [0] containing SignedData.
        signed_data = None
        for child_tag, s, e in _der_children(blob, c_start, c_end):
            if child_tag == 0xA0:
                signed_data = (s, e)
        if signed_data is None:
            return None
        # The [0] holds the SignedData SEQUENCE itself, so unwrap it
        # before looking for the certificates set inside.
        inner = _der_children(blob, *signed_data)
        if len(inner) == 1 and inner[0][0] == 0x30:
            signed_data = (inner[0][1], inner[0][2])
        # SignedData children: version, digestAlgorithms, contentInfo,
        # certificates [0], ... -- find the [0] certificates set.
        certs = None
        for child_tag, s, e in _der_children(blob, *signed_data):
            if child_tag == 0xA0:
                certs = (s, e)
                break
        if certs is None:
            return None
        # Inside the [0]: each certificate is a SEQUENCE. Take the first.
        for child_tag, s, e in _der_children(blob, *certs):
            if child_tag == 0x30:
                return _raw_tlv(blob, s, e)
        return None
    except (ValueError, IndexError):
        return None


def _raw_tlv(data: bytes, content_start: int, content_end: int) -> bytes:
    """Rebuild the full TLV (tag + length + value) for a value we already
    located.  We walk backwards from ``content_start`` to find the tag:
    the byte before the length field is the tag, and the length field is
    1-5 bytes.  Simpler robust approach: re-scan from the parent start is
    not available here, so instead we re-derive the header by trying the
    possible header sizes (2..6) and checking the length decodes to the
    known content length."""
    content_len = content_end - content_start
    for header_len in range(2, 7):
        start = content_start - header_len
        if start < 0:
            continue
        try:
            tag, c_start, c_end, _ = _der_tlv(data, start)
        except ValueError:
            continue
        if c_start == content_start and c_end == content_end:
            return data[start:content_end]
    raise ValueError("could not rebuild DER header")


# ---------------------------------------------------------------------------
# APK Signing Block (v2 / v3)
# ---------------------------------------------------------------------------

# Pair lengths are uint64. Sequences inside v2/v3 pairs use uint32 lengths.
_PAIR_SIZE = struct.Struct("<Q")
_FIELD_SIZE = struct.Struct("<I")
# Avoid turning a bounded block into millions of tiny Python objects.
MAX_BLOCK_RECORDS = 1024


def _field(data: memoryview, off: int, size: struct.Struct) -> tuple[memoryview, int]:
    if off + size.size > len(data):
        raise ValueError("truncated APK signing block length")
    length, = size.unpack_from(data, off)
    start = off + size.size
    end = start + length
    if end > len(data):
        raise ValueError("APK signing block field extends past its container")
    return data[start:end], end


def _sequence(data: memoryview, size: struct.Struct = _FIELD_SIZE) -> Iterator[memoryview]:
    off = 0
    for _ in range(MAX_BLOCK_RECORDS):
        if off == len(data):
            return
        item, off = _field(data, off, size)
        yield item
    if off != len(data):
        raise ValueError("too many APK signing block records")


def _certs_from_signers(data: memoryview) -> list[bytes]:
    # Both v2 and v3 begin each signer with signed data. SDK ranges in
    # v3 follow that field and do not affect the offset of certificates.
    signers, end = _field(data, 0, _FIELD_SIZE)
    if not signers or end != len(data):
        raise ValueError("invalid APK signing block signer list")
    found = []
    for signer in _sequence(signers):
        signed, _ = _field(signer, 0, _FIELD_SIZE)
        _, pos = _field(signed, 0, _FIELD_SIZE)  # digests
        certs, _ = _field(signed, pos, _FIELD_SIZE)
        if not certs:
            raise ValueError("missing APK signing block certificates")
        for cert in _sequence(certs):
            if not cert or len(found) >= MAX_BLOCK_RECORDS:
                raise ValueError("invalid APK signing block certificate list")
            found.append(bytes(cert))
    return found


def _block_certs(stream: BinaryIO, directory: int) -> tuple[list[bytes], list[bytes]]:
    """Read only the footer and a size-checked block before the ZIP directory."""
    v2: list[bytes] = []
    v3: list[bytes] = []
    if directory < 24:
        return v2, v3
    footer = archive.read_at(stream, directory - 24, 24)
    if footer[8:] != SIGNING_BLOCK_MAGIC:
        return v2, v3

    # The footer size includes the footer itself, but excludes the first uint64.
    size, = _PAIR_SIZE.unpack_from(footer)
    start = directory - size - 8
    if size < 24 or start < 0 or size + 8 > archive.MAX_BLOCK_BYTES:
        raise ValueError("invalid or oversized APK signing block")
    if archive.read_at(stream, start, 8) != footer[:8]:
        raise ValueError("inconsistent APK signing block sizes")
    pairs = memoryview(archive.read_at(stream, start + 8, size - 24))
    for pair in _sequence(pairs, _PAIR_SIZE):
        if len(pair) < 4:
            raise ValueError("missing APK signing block pair ID")
        block_id, = _FIELD_SIZE.unpack_from(pair)
        if block_id in (ID_V2_SIGNATURE, ID_V3_SIGNATURE):
            target = v2 if block_id == ID_V2_SIGNATURE else v3
            target.extend(_certs_from_signers(pair[4:]))
            if len(v2) + len(v3) > MAX_BLOCK_RECORDS:
                raise ValueError("too many APK signing block certificates")
    return v2, v3


def signing_block_certs(apk_bytes: bytes) -> list[bytes]:
    """Return certificate bytes from an in-memory APK using the same checks."""
    with io.BytesIO(apk_bytes) as stream:
        offset = archive.directory_offset(stream, len(apk_bytes))
        v2, v3 = _block_certs(stream, offset)
    return v2 + v3


def certificate_fingerprints(apk_path: str) -> dict:
    """Return SHA-256 fingerprints grouped by scheme, without verifying signatures."""
    with archive.open_archive(apk_path) as apk:
        return archive_fingerprints(apk)


def archive_fingerprints(apk: archive.ApkArchive) -> dict:
    """Inspect signing metadata without reopening the file or loading its assets."""
    v1 = set()
    count = total = 0
    for entry in apk.zip.infolist():
        name = entry.filename
        if not name.startswith("META-INF/"):
            continue
        if not name.upper().endswith((".RSA", ".DSA", ".EC")):
            continue
        count += 1
        total += max(entry.file_size, entry.compress_size)
        if count > archive.MAX_V1_FILES or total > archive.MAX_V1_TOTAL_BYTES:
            raise ValueError("v1 signature entries exceed the inspection budget")
        blob = apk.read_entry(entry, archive.MAX_V1_BYTES, "v1 signature")
        cert = cert_from_pkcs7(blob)
        if cert is not None:
            v1.add(sha256_hex(cert))

    v2, v3 = _block_certs(apk.stream, apk.directory)
    return {
        "v1": sorted(v1),
        "v2": sorted({sha256_hex(c) for c in v2}),
        "v3": sorted({sha256_hex(c) for c in v3}),
    }


def primary_fingerprint(fingerprints: dict) -> str | None:
    """The one fingerprint to compare between two APKs.

    v2/v3 block certificates are the most reliable; fall back to v1.
    Returns None when no certificate could be extracted at all.
    """
    for scheme in ("v3", "v2", "v1"):
        fps = fingerprints.get(scheme) or []
        if fps:
            return fps[0]
    return None
