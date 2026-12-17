"""Tests for signing-certificate extraction (v1 PKCS#7)."""

import os

import pytest

from apkfit.certs import cert_from_pkcs7, certificate_fingerprints
from conftest import MUSICSQUARE, PODS_V1, PODS_V1_1
from pkcs7_builder import fake_pkcs7


def test_cert_from_fake_pkcs7():
    blob = fake_pkcs7()
    cert = cert_from_pkcs7(blob)
    assert cert == b"\x30\x08FAKECERT"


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
