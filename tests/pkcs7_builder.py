"""Synthetic PKCS#7 data for certificate and CLI tests."""

# A tiny hand-built PKCS#7 SignedData blob: ContentInfo -> [0] SignedData
# -> certificates [0] -> one fake certificate SEQUENCE containing the
# bytes "FAKECERT".  The DER is written by hand so the test does not
# need any real signing tool.
#
# ContentInfo ::= SEQUENCE { OID, [0] SignedData }
# SignedData  ::= SEQUENCE { version INTEGER, certs [0] { cert SEQUENCE } }
# (real SignedData has more fields; the parser only looks for [0].)
FAKE_CERT = b"FAKECERT"


def _der_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def fake_pkcs7(content: bytes = FAKE_CERT) -> bytes:
    cert = _tlv(0x30, content)
    certs = _tlv(0xA0, cert)
    signed_data = _tlv(0x30, _tlv(0x02, b"\x01") + certs)
    content_info = _tlv(0x30, _tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02") + _tlv(0xA0, signed_data))
    return content_info
