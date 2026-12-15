"""Tests for signing-certificate extraction (v1 PKCS#7)."""

import os

import pytest

from apkfit.certs import cert_from_pkcs7, certificate_fingerprints
from conftest import MUSICSQUARE, PODS_V1, PODS_V1_1

# A tiny hand-built PKCS#7 SignedData blob: ContentInfo -> [0] SignedData
# -> certificates [0] -> one fake certificate SEQUENCE containing the
# bytes "FAKECERT".  The DER is written by hand so the test does not
# need any real signing tool.
#
# ContentInfo ::= SEQUENCE { OID, [0] SignedData }
# SignedData  ::= SEQUENCE { version INTEGER, certs [0] { cert SEQUENCE } }
# (real SignedData has more fields; the parser only looks for [0].)
_FAKE_CERT = b"FAKECERT"


def _der_len(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def fake_pkcs7() -> bytes:
    cert = _tlv(0x30, _FAKE_CERT)
    certs = _tlv(0xA0, cert)
    signed_data = _tlv(0x30, _tlv(0x02, b"\x01") + certs)
    content_info = _tlv(0x30, _tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02") + _tlv(0xA0, signed_data))
    return content_info


def test_cert_from_fake_pkcs7():
    blob = fake_pkcs7()
    cert = cert_from_pkcs7(blob)
    assert cert == _tlv(0x30, _FAKE_CERT)


def test_cert_from_garbage_returns_none():
    assert cert_from_pkcs7(b"not der at all") is None
    assert cert_from_pkcs7(b"") is None


@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_musicsquare_v1_fingerprint():
    fps = certificate_fingerprints(MUSICSQUARE)
    # MusicSquare is v1-signed with the debug key; its fingerprint was
    # verified by running apkfit itself on 2026-12-15.
    assert fps["v1"] == [
        "c9e851abbcbc2f6f9522062db416224142159d3e808b5aa0f4af2e65bc0c6658"
    ]


@pytest.mark.skipif(
    not (os.path.exists(PODS_V1) and os.path.exists(PODS_V1_1)),
    reason="fixture APKs absent",
)
def test_pods_v1_and_v1_1_share_signer():
    # The two Pods Manager builds must have the same certificate --
    # that is what makes an in-place update possible.
    fp1 = certificate_fingerprints(PODS_V1)["v1"]
    fp2 = certificate_fingerprints(PODS_V1_1)["v1"]
    assert fp1 == fp2
    assert fp1 == [
        "6855ad1f4ee6ae27732246b6aaf38b9ad13f69b88bcf4c5b00a6dc645b8d82ba"
    ]
