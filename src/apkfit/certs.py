"""Extract certificate fingerprints from APK v1, v2 and v3 signer records.

Only public certificate metadata is read. Matching identifiers and public
keys are structural checks. APK signatures and key rotation are unverified.
"""

from __future__ import annotations

import hashlib
import io
import struct
from typing import BinaryIO, Iterator

from . import archive
from ._der import certificate_fields, pkcs7_signers

SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"
ID_V2_SIGNATURE = 0x7109871A
ID_V3_SIGNATURE = 0xF05368C0
ID_V31_SIGNATURE = 0x1B93AD61
PROOF_OF_ROTATION = 0x3BA06F8C
ROTATION_MIN_SDK = 0x559F8B02


def sha256_hex(data: bytes) -> str:
    """SHA-256 fingerprint, lowercase hex (the format Android tools use)."""
    return hashlib.sha256(data).hexdigest()


def cert_from_pkcs7(blob: bytes) -> bytes | None:
    """Return a single identified signer, or None for ambiguous or invalid data."""
    try:
        signers = pkcs7_signers(blob)
    except ValueError:
        return None
    return next(iter(signers)) if len(signers) == 1 else None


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


def _algorithms(data: memoryview) -> list[int]:
    """Each digest or signature has an algorithm ID and a framed value."""
    ids = []
    for record in _sequence(data):
        value, end = _field(record, 4, _FIELD_SIZE)
        if not value or end != len(record):
            raise ValueError("invalid APK signing block algorithm record")
        ids.append(_FIELD_SIZE.unpack_from(record)[0])
    if not ids:
        raise ValueError("empty APK signing block algorithm list")
    return ids


def _signer(signer: memoryview, v3: bool, remaining: int) -> tuple[bytes, bool, int]:
    """Read one leaf, a rotation flag and the remaining certificate budget."""
    signed, outer = _field(signer, 0, _FIELD_SIZE)
    digests, pos = _field(signed, 0, _FIELD_SIZE)
    certs, pos = _field(signed, pos, _FIELD_SIZE)
    if v3:
        # v3 repeats the applicable SDK range inside and outside signed data.
        if pos + 8 > len(signed) or outer + 8 > len(signer):
            raise ValueError("missing APK signing block SDK range")
        low, high = struct.unpack_from("<II", signed, pos)
        if low > high or (low, high) != struct.unpack_from("<II", signer, outer):
            raise ValueError("inconsistent APK signing block SDK range")
        pos += 8
        outer += 8
    attributes, pos = _field(signed, pos, _FIELD_SIZE)
    signatures, outer = _field(signer, outer, _FIELD_SIZE)
    public_key, outer = _field(signer, outer, _FIELD_SIZE)
    # Some Android v2 writers append one reserved empty field.
    if not v3 and signed[pos:] == b"\0\0\0\0":
        pos += 4
    if pos != len(signed) or outer != len(signer):
        raise ValueError("trailing APK signing block signer data")
    if _algorithms(digests) != _algorithms(signatures):
        raise ValueError("APK signing block algorithm lists disagree")

    rotation = False
    for attr in _sequence(attributes):
        if len(attr) < 4:
            raise ValueError("short APK signing block attribute")
        if _FIELD_SIZE.unpack_from(attr)[0] in (PROOF_OF_ROTATION, ROTATION_MIN_SDK):
            rotation = True

    # Only the first certificate belongs to this signer. Later certificates
    # form its chain and must never become independent signer fingerprints.
    leaf = None
    for encoded in _sequence(certs):
        if remaining == 0:
            raise ValueError("too many APK signing block certificates")
        remaining -= 1
        try:
            _, spki = certificate_fields(encoded)
        except ValueError as exc:
            raise ValueError("invalid APK signing block certificate") from exc
        if leaf is None:
            if spki != public_key:
                raise ValueError("APK signing block public key mismatch")
            leaf = bytes(encoded)
    if leaf is None:
        raise ValueError("missing APK signing block certificate")
    return leaf, rotation, remaining


def _block_certs(stream: BinaryIO, directory: int) -> tuple[list[bytes], list[bytes], bool]:
    """Read signer leaves and flag rotation metadata we cannot verify."""
    v2: list[bytes] = []
    v3: list[bytes] = []
    incomplete = False
    if directory < 24:
        return v2, v3, incomplete
    footer = archive.read_at(stream, directory - 24, 24)
    if footer[8:] != SIGNING_BLOCK_MAGIC:
        return v2, v3, incomplete

    # The footer size includes the footer itself, but excludes the first uint64.
    size, = _PAIR_SIZE.unpack_from(footer)
    start = directory - size - 8
    if size < 24 or start < 0 or size + 8 > archive.MAX_BLOCK_BYTES:
        raise ValueError("invalid or oversized APK signing block")
    if archive.read_at(stream, start, 8) != footer[:8]:
        raise ValueError("inconsistent APK signing block sizes")
    pairs = memoryview(archive.read_at(stream, start + 8, size - 24))
    remaining = MAX_BLOCK_RECORDS
    for pair in _sequence(pairs, _PAIR_SIZE):
        if len(pair) < 4:
            raise ValueError("missing APK signing block pair ID")
        block_id, = _FIELD_SIZE.unpack_from(pair)
        if block_id == ID_V31_SIGNATURE:
            incomplete = True
        if block_id not in (ID_V2_SIGNATURE, ID_V3_SIGNATURE):
            continue
        target = v2 if block_id == ID_V2_SIGNATURE else v3
        signers, end = _field(pair, 4, _FIELD_SIZE)
        if target or not signers or end != len(pair):
            raise ValueError("duplicate or invalid APK signing block signer list")
        for signer in _sequence(signers):
            leaf, rotation, remaining = _signer(
                signer, block_id == ID_V3_SIGNATURE, remaining
            )
            incomplete |= rotation
            target.append(leaf)
    return v2, v3, incomplete


def signing_block_certs(apk_bytes: bytes) -> list[bytes]:
    """Return certificate bytes from an in-memory APK using the same checks."""
    with io.BytesIO(apk_bytes) as stream:
        offset = archive.directory_offset(stream, len(apk_bytes))
        v2, v3, _ = _block_certs(stream, offset)
    return v2 + v3


def certificate_fingerprints(apk_path: str) -> dict:
    """Return SHA-256 fingerprints grouped by scheme, without verifying signatures."""
    with archive.open_archive(apk_path) as apk:
        return archive_fingerprints(apk)


def archive_fingerprints(apk: archive.ApkArchive) -> dict:
    """Inspect signing metadata without reopening the file or loading its assets."""
    return signing_evidence(apk)[0]


def signing_evidence(apk: archive.ApkArchive) -> tuple[dict, bool]:
    """Keep readable fingerprints but report incomplete evidence to compare."""
    incomplete = False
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
        try:
            signers = pkcs7_signers(blob)
        except ValueError:
            incomplete = True
        else:
            v1.update(sha256_hex(cert) for cert in signers)

    v2, v3, rotation = _block_certs(apk.stream, apk.directory)
    return {
        "v1": sorted(v1),
        "v2": sorted({sha256_hex(c) for c in v2}),
        "v3": sorted({sha256_hex(c) for c in v3}),
    }, incomplete or rotation


def primary_fingerprint(fingerprints: dict) -> str | None:
    """Legacy display value. Compare must also check other signers and schemes."""
    for scheme in ("v3", "v2", "v1"):
        fps = fingerprints.get(scheme) or []
        if fps:
            return fps[0]
    return None
