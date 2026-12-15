"""Tests for the install / upgrade verdict logic."""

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


def test_compare_fails_on_different_package():
    verdict = compare_upgrade(_apk(), _apk(package="com.example.other"))
    assert not verdict.ok
    assert "different apps" in verdict.title.lower()


def test_compare_fails_on_downgrade():
    verdict = compare_upgrade(_apk(version_code=5), _apk(version_code=4))
    assert not verdict.ok
    assert any("4" in r for r in verdict.reasons)


def test_compare_fails_on_signature_mismatch():
    verdict = compare_upgrade(_apk(), _apk(fingerprint="bb" * 32))
    assert not verdict.ok
    assert any("different key" in r for r in verdict.reasons)


def test_compare_same_version_code_is_ok():
    # Reinstalling the same versionCode over itself is allowed.
    verdict = compare_upgrade(_apk(), _apk())
    assert verdict.ok
