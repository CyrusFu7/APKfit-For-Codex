"""Extract signing certificates from an APK, without any SDK tool.

Android verifies an update by comparing signing certificates, so apkfit
needs the certificate fingerprint of each APK.  Two places can hold it:

* **v1 (JAR signing):** ``META-INF/*.RSA`` (or ``*.DSA`` / ``*.EC``) is a
  PKCS#7 ``SignedData`` blob.  The X.509 certificate sits inside it as
  DER bytes; apkfit hashes those exact bytes with SHA-256.
* **v2 / v3 signing block:** a block just before the ZIP central
  directory, identified by the magic ``APK Sig Block 42``.  Each signer
  entry carries length-prefixed certificate blobs; the first one is
  hashed the same way.

Only the certificate *bytes* are hashed -- never a private key, and no
file is ever uploaded anywhere.  Everything runs locally.
"""

from __future__ import annotations

import hashlib
import struct
import zipfile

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

def _read_u64(data: bytes, off: int) -> int:
    return struct.unpack_from("<Q", data, off)[0]


def _read_u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _length_prefixed(data: bytes, off: int, end: int) -> tuple[bytes, int]:
    """Read one ``uint64 length + bytes`` field. Returns (bytes, new offset)."""
    if off + 8 > end:
        raise ValueError("length-prefixed field runs past the end")
    length = _read_u64(data, off)
    start = off + 8
    if start + length > end:
        raise ValueError("length-prefixed field runs past the end")
    return data[start : start + length], start + length


def signing_block_certs(apk_bytes: bytes) -> list[bytes]:
    """Extract signer certificates from the APK Signing Block (v2/v3).

    Returns a list of DER certificate blobs (may be empty when the APK
    is only v1-signed).  Only the certificate bytes are returned.
    """
    certs: list[bytes] = []
    # Find the End Of Central Directory record: it ends the file and
    # starts with PK\x05\x06. Search backwards from the end.
    eocd = apk_bytes.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(apk_bytes):
        return certs
    cd_offset = _read_u32(apk_bytes, eocd + 16)
    # The signing block footer (24 bytes) sits right before the central
    # directory: size(uint64) + magic(16 bytes).
    footer = cd_offset - 24
    if footer < 0:
        return certs
    if apk_bytes[footer + 8 : footer + 24] != SIGNING_BLOCK_MAGIC:
        return certs  # no signing block (v1-only APK)
    block_size = _read_u64(apk_bytes, footer)
    block_start = cd_offset - 24 - block_size
    if block_start < 0:
        return certs
    # Walk the id-value pairs: each is length(uint64) + id(uint32) + value.
    off = block_start + 8  # skip the leading size field
    block_end = footer
    while off + 12 <= block_end:
        pair, off = _length_prefixed(apk_bytes, off, block_end)
        if len(pair) < 4:
            continue
        block_id = _read_u32(pair, 0)
        if block_id in (ID_V2_SIGNATURE, ID_V3_SIGNATURE):
            certs.extend(_certs_from_signers(pair[4:], block_id))
    return certs


def _certs_from_signers(data: bytes, block_id: int) -> list[bytes]:
    """Pull certificate blobs out of one v2/v3 signers sequence."""
    found: list[bytes] = []
    try:
        # The value is a sequence of length-prefixed signer entries.
        off, end = 0, len(data)
        while off < end:
            signer, off = _length_prefixed(data, off, end)
            if block_id == ID_V3_SIGNATURE:
                # v3 signer starts with: min_sdk(u32) max_sdk(u32),
                # then signed_data (length-prefixed).
                signed_data, _ = _length_prefixed(signer, 8, len(signer))
            else:
                # v2 signer starts directly with signed_data.
                signed_data, _ = _length_prefixed(signer, 0, len(signer))
            # signed_data: digests (length-prefixed sequence), then
            # certificates (length-prefixed sequence of length-prefixed
            # certificate blobs).
            _digests, pos = _length_prefixed(signed_data, 0, len(signed_data))
            certs_seq, _ = _length_prefixed(signed_data, pos, len(signed_data))
            c_off, c_end = 0, len(certs_seq)
            while c_off < c_end:
                cert, c_off = _length_prefixed(certs_seq, c_off, c_end)
                found.append(cert)
    except ValueError:
        # A malformed signer entry: keep whatever we already found.
        pass
    return found


# ---------------------------------------------------------------------------
# One entry point: fingerprints for an APK
# ---------------------------------------------------------------------------

def certificate_fingerprints(apk_path: str) -> dict:
    """Return ``{"v1": [...], "v2": [...], "v3": [...]}`` of SHA-256
    certificate fingerprints found in ``apk_path`` (lists may be empty).

    Prefers v2/v3 block certificates when present; v1 is the fallback.
    Fingerprints are what Android actually compares on update, so two
    APKs with the same fingerprint were signed with the same key.
    """
    result: dict[str, list[str]] = {"v1": [], "v2": [], "v3": []}
    with zipfile.ZipFile(apk_path) as zf:
        names = zf.namelist()
        # --- v1: META-INF/*.RSA / *.DSA / *.EC (PKCS#7) ---
        for name in names:
            upper = name.upper()
            if name.startswith("META-INF/") and (
                upper.endswith(".RSA")
                or upper.endswith(".DSA")
                or upper.endswith(".EC")
            ):
                blob = zf.read(name)
                cert = cert_from_pkcs7(blob)
                if cert is not None:
                    fp = sha256_hex(cert)
                    if fp not in result["v1"]:
                        result["v1"].append(fp)
    # --- v2/v3: read the raw file bytes for the signing block ---
    # (ZipFile cannot give us the raw bytes with the block intact
    # reliably, so re-read the file directly.)
    with open(apk_path, "rb") as fh:
        raw = fh.read()
    v2, v3 = _split_block_certs(raw)
    result["v2"] = sorted({sha256_hex(c) for c in v2})
    result["v3"] = sorted({sha256_hex(c) for c in v3})
    result["v1"] = sorted(set(result["v1"]))
    return result


def _split_block_certs(apk_bytes: bytes) -> tuple[list[bytes], list[bytes]]:
    """Same walk as signing_block_certs, but split by block id."""
    v2: list[bytes] = []
    v3: list[bytes] = []
    eocd = apk_bytes.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(apk_bytes):
        return v2, v3
    cd_offset = _read_u32(apk_bytes, eocd + 16)
    footer = cd_offset - 24
    if footer < 0 or apk_bytes[footer + 8 : footer + 24] != SIGNING_BLOCK_MAGIC:
        return v2, v3
    block_size = _read_u64(apk_bytes, footer)
    block_start = cd_offset - 24 - block_size
    if block_start < 0:
        return v2, v3
    off = block_start + 8
    block_end = footer
    while off + 12 <= block_end:
        try:
            pair, off = _length_prefixed(apk_bytes, off, block_end)
        except ValueError:
            break
        if len(pair) < 4:
            continue
        block_id = _read_u32(pair, 0)
        if block_id == ID_V2_SIGNATURE:
            v2.extend(_certs_from_signers(pair[4:], block_id))
        elif block_id == ID_V3_SIGNATURE:
            v3.extend(_certs_from_signers(pair[4:], block_id))
    return v2, v3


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
