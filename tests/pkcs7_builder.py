"""Synthetic DER structures, with dummy public bits and signatures only."""


def tlv(tag, body):
    n = len(body)
    size = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    if n >= 128:
        size = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + size + body


def seq(body):
    return tlv(0x30, body)


SIGNED_DATA = bytes.fromhex("06092a864886f70d010702")
DATA = bytes.fromhex("06092a864886f70d010701")
VERSION = tlv(2, b"\x01")
ALGORITHM = seq(bytes.fromhex("06092a864886f70d0101010500"))
DIGEST = seq(bytes.fromhex("06096086480165030402010500"))
ISSUER = seq(tlv(0x31, seq(bytes.fromhex("0603550403") + tlv(12, b"Test"))))
PUBLIC_KEY = seq(ALGORITHM + tlv(3, b"\x00dummy"))


def certificate(content=b"FAKECERT", serial=1, issuer=ISSUER):
    validity = seq(tlv(23, b"240101000000Z") + tlv(23, b"300101000000Z"))
    tbs = seq(tlv(2, bytes([serial])) + ALGORITHM + issuer + validity + ISSUER + PUBLIC_KEY)
    return seq(tbs + ALGORITHM + tlv(3, b"\x00" + content))


def signer(serial=1, issuer=ISSUER):
    sid = seq(issuer + tlv(2, bytes([serial])))
    return seq(VERSION + sid + DIGEST + ALGORITHM + tlv(4, b"dummy"))


def fake_pkcs7(content=b"FAKECERT", *, certs=None, signers=None):
    if certs is None:
        certs = [certificate(content)]
    if signers is None:
        signers = [signer()]
    signed = seq(VERSION + tlv(0x31, DIGEST) + seq(DATA) +
                 tlv(0xA0, b"".join(certs)) + tlv(0x31, b"".join(signers)))
    return seq(SIGNED_DATA + tlv(0xA0, signed))
