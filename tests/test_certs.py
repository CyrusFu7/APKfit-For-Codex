"""Tests for signing-certificate extraction (v1 PKCS#7)."""

import hashlib
import os
import zipfile

import pytest

from apkfit.certs import cert_from_pkcs7, certificate_fingerprints
from apk_builder import write_apk
from conftest import MUSICSQUARE, PODS_V1, PODS_V1_1
from pkcs7_builder import SIGNED_DATA, certificate, fake_pkcs7, signer, tlv


def test_cert_from_fake_pkcs7():
    blob = fake_pkcs7()
    cert = cert_from_pkcs7(blob)
    assert cert == certificate()


def test_cert_from_garbage_returns_none():
    assert cert_from_pkcs7(b"not der at all") is None
    assert cert_from_pkcs7(b"") is None


@pytest.mark.real_apk
@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_musicsquare_v1_fingerprint():
    fps = certificate_fingerprints(MUSICSQUARE)
    # MusicSquare is v1-signed with the debug key; its fingerprint was
    # verified by running apkfit itself on 2026-12-15.
    assert fps["v1"] == [
        "c9e851abbcbc2f6f9522062db416224142159d3e808b5aa0f4af2e65bc0c6658"
    ]


@pytest.mark.real_apk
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


def test_signer_selected_by_issuer_and_serial_instead_of_order():
    leaf = certificate(b"x" * 2048)
    chain = [certificate(serial=2), certificate(issuer=b"\x30\x00"), leaf]
    assert cert_from_pkcs7(fake_pkcs7(certs=chain)) == leaf


@pytest.mark.parametrize("blob", [
    fake_pkcs7()[:-1],
    fake_pkcs7() + b"extra",
    fake_pkcs7().replace(SIGNED_DATA, SIGNED_DATA[:-1] + b"\x01"),
    fake_pkcs7(certs=[tlv(0x30, b"not a certificate")]),
    fake_pkcs7(certs=[certificate()[:-1]]),
    fake_pkcs7(certs=[certificate(), certificate(b"conflicting")]),
    fake_pkcs7(signers=[]),
    fake_pkcs7(signers=[signer(2)]),
    fake_pkcs7(signers=[signer(), signer(2)]),
    b"\x30\x80\x00\x00", b"\x30\x82\x01", b"\x30\x01\x1f",
], ids=["short", "trailing", "oid", "fake", "nested", "duplicate-id", "empty",
        "unmatched", "partial", "indefinite", "length", "high-tag"])
def test_reject_invalid_or_ambiguous_pkcs7(blob):
    assert cert_from_pkcs7(blob) is None


def test_all_v1_signers_and_stable_deduplication(tmp_path):
    leaf = certificate()
    second = certificate(serial=2)
    blob = fake_pkcs7(certs=[leaf, second], signers=[signer(2), signer()])
    assert cert_from_pkcs7(blob) is None
    path = tmp_path / "signers.apk"
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("META-INF/ONE.RSA", blob)
        apk.writestr("META-INF/TWO.DSA", fake_pkcs7())
    expected = sorted(hashlib.sha256(c).hexdigest() for c in (leaf, second))
    assert certificate_fingerprints(path) == {"v1": expected, "v2": [], "v3": []}


def test_generated_v1_fingerprints_across_versions(tmp_path):
    expected = hashlib.sha256(certificate()).hexdigest()
    for version in (1, 2):
        path = write_apk(tmp_path / f"v{version}.apk", version_code=version,
                         signature=fake_pkcs7())
        assert certificate_fingerprints(path)["v1"] == [expected]
    other = write_apk(tmp_path / "other.apk", signature=fake_pkcs7(b"OTHER"))
    actual = certificate_fingerprints(other)["v1"]
    assert actual == [
        hashlib.sha256(certificate(b"OTHER")).hexdigest()
    ]
    assert actual != [expected]
