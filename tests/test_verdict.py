"""Tests for the install / upgrade verdict logic."""

import pytest

from apkfit.apk import ApkInfo
from apkfit.verdict import check_install, compare_upgrade


def _apk(**overrides) -> ApkInfo:
    base = dict(
        path="demo.apk",
        size_bytes=1024,
        package="com.example.demo",
        version_code=2,
        version_name="1.1",
        min_sdk=26,
        target_sdk=34,
        permissions=["android.permission.INTERNET"],
        abis=["arm64-v8a"],
        debuggable=False,
        uses_cleartext_traffic=False,
        fingerprint="aa" * 32,
    )
    base.update(overrides)
    return ApkInfo(**base)


# -- check_install ------------------------------------------------------

def test_check_install_ok():
    verdict = check_install(_apk(), api=31, abi="arm64-v8a")
    assert verdict.ok
    assert "status" not in verdict.to_dict()
    assert "install" in verdict.title.lower()


def test_check_fails_when_min_sdk_too_high():
    verdict = check_install(_apk(min_sdk=34), api=31, abi="arm64-v8a")
    assert not verdict.ok
    assert any("API 34" in r for r in verdict.reasons)


def test_check_fails_when_abi_missing():
    verdict = check_install(_apk(abis=["x86_64"]), api=31, abi="arm64-v8a")
    assert not verdict.ok
    assert any("x86_64" in r for r in verdict.reasons)


def test_check_skips_abi_when_apk_has_no_native_code():
    # Pure-Java/Kotlin apps have no lib/ entries; any phone can run them.
    verdict = check_install(_apk(abis=[]), api=31, abi="arm64-v8a")
    assert verdict.ok


def test_check_warns_on_debuggable_and_old_target():
    verdict = check_install(
        _apk(debuggable=True, target_sdk=26), api=31, abi="arm64-v8a"
    )
    assert verdict.ok  # warnings never block an install
    assert len(verdict.warnings) == 2


def test_check_chinese_output():
    verdict = check_install(_apk(min_sdk=34), api=31, abi="arm64-v8a", lang="zh")
    assert not verdict.ok
    assert "无法" in verdict.title


# -- compare_upgrade ----------------------------------------------------

def test_compare_ok_same_signer_newer_version():
    verdict = compare_upgrade(_apk(), _apk(version_code=3, version_name="1.2"))
    assert verdict.ok
    assert verdict.status == "compatible"


def test_compare_fails_on_different_package():
    verdict = compare_upgrade(_apk(), _apk(package="com.example.other"))
    assert not verdict.ok
    assert verdict.status == "incompatible"
    assert "different apps" in verdict.title.lower()


def test_compare_fails_on_downgrade():
    verdict = compare_upgrade(_apk(version_code=5), _apk(version_code=4))
    assert not verdict.ok
    assert any("4" in r for r in verdict.reasons)


def test_compare_cannot_rule_out_key_rotation():
    verdict = compare_upgrade(_apk(), _apk(fingerprint="bb" * 32))
    assert not verdict.ok
    assert verdict.status == "unknown"
    assert any("rotation" in r for r in verdict.reasons)


def test_compare_same_version_code_is_ok():
    # Reinstalling the same versionCode over itself is allowed.
    verdict = compare_upgrade(_apk(), _apk())
    assert verdict.ok


@pytest.mark.parametrize("missing", [
    {"package": None}, {"package": ""}, {"version_code": None},
    {"fingerprint": None}, {"fingerprint": ""},
])
def test_compare_incomplete_evidence(missing):
    partial = _apk(**missing)
    for old, new in [(_apk(), partial), (partial, _apk()), (partial, partial)]:
        verdict = compare_upgrade(old, new)
        assert verdict.ok is False
        assert verdict.status == "unknown"
        assert verdict.reasons


@pytest.mark.parametrize("new", [
    _apk(package="com.other", version_code=None),
    _apk(version_code=1),
])
def test_compare_known_blocker_takes_priority(new):
    verdict = compare_upgrade(_apk(fingerprint=None), new)
    assert verdict.status == "incompatible"
    assert not verdict.ok


def test_compare_ambiguous_fingerprints():
    old = _apk()
    for fingerprints in [
        {"v1": [old.fingerprint, "bb" * 32]},
        {"v1": ["bb" * 32], "v2": [old.fingerprint]},
    ]:
        verdict = compare_upgrade(old, _apk(fingerprints=fingerprints))
        assert verdict.status == "unknown"
        assert not verdict.ok


@pytest.mark.parametrize("lang", ["en", "zh"])
def test_compare_min_sdk_is_only_a_warning(lang):
    old = _apk()
    new = _apk(min_sdk=31, fingerprints={"v1": [old.fingerprint], "v2": [old.fingerprint]})
    verdict = compare_upgrade(old, new, lang)
    assert verdict.ok and verdict.status == "compatible"
    assert "26" in verdict.warnings[0] and "31" in verdict.warnings[0]
    verdict = compare_upgrade(_apk(fingerprint=None), new, lang)
    assert verdict.status == "unknown"
    assert verdict.warnings
