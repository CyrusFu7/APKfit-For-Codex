"""Read the DER subset used to identify APK signers. No trust or signature checks."""

from __future__ import annotations

_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
_DATA = bytes.fromhex("2a864886f70d010701")
_MAX_ITEMS = 1024


class Reader:
    """A cursor restricted to one container. Slices retain exact DER boundaries."""

    def __init__(self, data: bytes | memoryview):
        self.data = memoryview(data)
        self.pos = 0

    def peek(self) -> int | None:
        return self.data[self.pos] if self.pos < len(self.data) else None

    def take(self, tag: int, *, raw: bool = False) -> memoryview:
        start = self.pos
        if self.peek() != tag or start + 2 > len(self.data) or tag & 0x1F == 0x1F:
            raise ValueError("unexpected or unsupported DER tag")
        size = self.data[start + 1]
        pos = start + 2
        if size >= 128:
            width = size & 127
            if not 1 <= width <= 4 or pos + width > len(self.data):
                raise ValueError("invalid DER length field")
            size = int.from_bytes(self.data[pos:pos + width], "big")
            if size < 128 or self.data[pos] == 0:
                raise ValueError("non-minimal DER length")
            pos += width
        if pos + size > len(self.data):
            raise ValueError("DER field exceeds parent")
        self.pos = pos + size
        return self.data[start if raw else pos:self.pos]

    def nested(self, tag: int = 0x30) -> Reader:
        return Reader(self.take(tag))

    def finish(self) -> None:
        if self.peek() is not None:
            raise ValueError("unexpected trailing DER fields")

    def integer(self) -> bytes:
        value = self.take(2)
        if not value:
            raise ValueError("empty DER integer")
        if len(value) > 1:
            # A sign byte is allowed only when removing it changes the sign.
            padding = 0xFF if value[1] & 0x80 else 0
            if value[0] == padding:
                raise ValueError("non-minimal DER integer")
        return bytes(value)


def _sequence(data: bytes | memoryview) -> Reader:
    root = Reader(data)
    sequence = root.nested()
    root.finish()
    return sequence


def _algorithm(reader: Reader) -> None:
    algorithm = reader.nested()
    if not algorithm.take(6):
        raise ValueError("missing algorithm identifier")
    tag = algorithm.peek()
    if tag is not None:
        algorithm.take(tag)  # optional parameters
    algorithm.finish()


def _identifier(reader: Reader) -> tuple[bytes, bytes]:
    issuer = bytes(reader.take(0x30, raw=True))
    return issuer, reader.integer()


def certificate_fields(data: bytes | memoryview) -> tuple[tuple[bytes, bytes], memoryview]:
    """Read issuer/serial and the encoded SubjectPublicKeyInfo of one certificate."""
    cert = _sequence(data)
    tbs = cert.nested()
    _algorithm(cert)
    if len(cert.take(3)) < 2:
        raise ValueError("empty certificate signature")
    cert.finish()
    if tbs.peek() == 0xA0:
        version = tbs.nested(0xA0)
        version.integer()
        version.finish()
    serial = tbs.integer()
    _algorithm(tbs)
    issuer = bytes(tbs.take(0x30, raw=True))
    dates = tbs.nested()
    for _ in range(2):
        tag = dates.peek()
        if tag not in (23, 24) or not dates.take(tag):
            raise ValueError("invalid certificate validity")
    dates.finish()
    tbs.take(0x30)  # subject
    spki = tbs.take(0x30, raw=True)
    key = _sequence(spki)
    _algorithm(key)
    if len(key.take(3)) < 2:
        raise ValueError("empty public key")
    key.finish()
    for tag in (0x81, 0x82, 0xA3):  # optional unique IDs and extensions
        if tbs.peek() == tag:
            tbs.take(tag)
    tbs.finish()
    return (issuer, serial), spki


def pkcs7_signers(blob: bytes) -> set[bytes]:
    """Resolve all SignerInfos by issuer and serial. Reject partial matches."""
    content = _sequence(blob)
    if content.take(6) != _SIGNED_DATA:
        raise ValueError("expected PKCS#7 SignedData")
    signed = _sequence(content.take(0xA0))
    content.finish()
    signed.integer()
    algorithms = signed.nested(0x31)
    _algorithm(algorithms)
    while algorithms.peek() is not None:
        _algorithm(algorithms)
    payload = signed.nested()
    if payload.take(6) != _DATA:
        raise ValueError("unexpected PKCS#7 content type")
    if payload.peek() == 0xA0:
        payload.take(0xA0)  # encapsulated content
    payload.finish()

    certs = signed.nested(0xA0)
    by_id = {}
    while certs.peek() is not None:
        encoded = certs.take(0x30, raw=True)
        identifier, _ = certificate_fields(encoded)
        if identifier in by_id or len(by_id) >= _MAX_ITEMS:
            raise ValueError("duplicate or excessive certificates")
        by_id[identifier] = bytes(encoded)

    if signed.peek() == 0xA1:
        signed.take(0xA1)  # optional revocation information
    infos = signed.nested(0x31)
    signed.finish()
    found = set()
    for _ in range(_MAX_ITEMS):
        info = infos.nested()
        info.integer()
        sid = info.nested()
        identifier = _identifier(sid)
        sid.finish()
        _algorithm(info)
        if info.peek() == 0xA0:
            info.take(0xA0)  # authenticated attributes
        _algorithm(info)
        if not info.take(4) or identifier not in by_id:
            raise ValueError("unresolved PKCS#7 signer")
        if info.peek() == 0xA1:
            info.take(0xA1)  # unauthenticated attributes
        info.finish()
        found.add(by_id[identifier])
        if infos.peek() is None:
            return found
    raise ValueError("too many signer records")
