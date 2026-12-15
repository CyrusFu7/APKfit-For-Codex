"""Tests for the binary AndroidManifest.xml parser."""

import pytest

from apkfit.axml import AxmlError, parse_manifest
from axml_builder import ManifestBuilder, sample_manifest, ANDROID_NS


def test_sample_manifest_parses():
    info = parse_manifest(sample_manifest())
    assert info["package"] == "com.example.demo"
    assert info["version_code"] == 3
    assert info["version_name"] == "1.2"
    assert info["min_sdk"] == 26
    assert info["target_sdk"] == 34
    assert info["permissions"] == [
        "android.permission.INTERNET",
        "android.permission.CAMERA",
    ]
    assert info["debuggable"] is True
    assert info["uses_cleartext_traffic"] is False


def test_missing_values_are_none():
    b = ManifestBuilder()
    b.element("manifest", [("", "package", "com.example.bare")])
    info = parse_manifest(b.build())
    assert info["package"] == "com.example.bare"
    assert info["version_code"] is None
    assert info["version_name"] is None
    assert info["min_sdk"] is None
    assert info["permissions"] == []


def test_garbage_is_rejected():
    with pytest.raises(AxmlError):
        parse_manifest(b"this is not an AXML file at all")


def test_empty_is_rejected():
    with pytest.raises(AxmlError):
        parse_manifest(b"")


def test_version_code_is_int_not_string():
    # A versionCode stored as a string must not be mistaken for a number.
    b = ManifestBuilder()
    b.element(
        "manifest",
        [
            ("", "package", "com.example.str"),
            (ANDROID_NS, "versionCode", "7"),  # string, not int
        ],
    )
    info = parse_manifest(b.build())
    assert info["version_code"] is None  # string is ignored, not coerced
