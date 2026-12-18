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
    assert verdict.status == "compatible"
    assert verdict.to_dict()["status"] == "compatible"
    assert verdict.reasons == ["all checks passed"]
    assert verdict.unchecked == []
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
    # The skipped check is recorded instead of silently claimed as passed.
    verdict = check_install(_apk(abis=[]), api=31, abi="arm64-v8a")
    assert verdict.ok
    assert verdict.status == "compatible"
    assert "all checks passed" not in verdict.reasons
    assert any("native code" in u for u in verdict.unchecked)


# -- APK-05: ABI compatibility table ------------------------------------

@pytest.mark.parametrize("phone_abi, apk_abis, ok", [
    ("arm64-v8a", ["arm64-v8a"], True),
    ("arm64-v8a", ["arm64-v8a", "armeabi-v7a"], True),
    ("armeabi-v7a", ["armeabi"], True),
    ("armeabi-v7a", ["arm64-v8a"], False),  # 64-bit code cannot run on a 32-bit phone
    ("x86", ["x86_64"], False),
    ("arm64-v8a", ["x86"], False),
    ("x86", ["arm64-v8a"], False),
])
def test_check_abi_compatibility_table(phone_abi, apk_abis, ok):
    verdict = check_install(_apk(abis=apk_abis), api=31, abi=phone_abi)
    assert verdict.ok is ok
    assert verdict.status == ("compatible" if ok else "incompatible")


@pytest.mark.parametrize("phone, library", [
    ("arm64-v8a", "armeabi-v7a"),
    ("arm64-v8a", "armeabi"),
    ("x86_64", "x86"),
])
def test_check_32bit_support_needs_confirmation(phone, library):
    verdict = check_install(_apk(abis=[library]), api=31, abi=phone)
    assert verdict.status == "unknown"
    assert not verdict.ok
    assert any("32-bit" in r for r in verdict.reasons)


def test_info_preserves_legacy_positional_arguments():
    info = ApkInfo("demo.apk", 42, "org.demo", 1, "1", 21, 33, [],
                   ["arm64-v8a"], False, True, {}, "abcd", True)
    assert info.abis == ["arm64-v8a"]
    assert info.fingerprint == "abcd"
    assert info.signer_evidence_incomplete is True
    assert info.to_dict()["permission_limits"] == {}


@pytest.mark.parametrize("api", [34, 35, 36])
def test_missing_target_with_install_floor(api):
    verdict = check_install(_apk(target_sdk=None), api=api, abi="arm64-v8a")
    assert verdict.status == "unknown"
    assert any("targetSdk" in r for r in verdict.reasons)


def test_install_blocker_overrides_unknown_target_and_abi():
    info = _apk(min_sdk=36, target_sdk=None, abis=["armeabi-v7a"])
    assert check_install(info, api=35, abi="arm64-v8a").status == "incompatible"


def test_check_64bit_code_on_64bit_phone_does_not_warn():
    verdict = check_install(_apk(abis=["arm64-v8a"]), api=31, abi="arm64-v8a")
    assert verdict.ok
    assert not any("32-bit" in w for w in verdict.warnings)


@pytest.mark.parametrize("abi", ["riscv64", "mips", "RiscV64"])
def test_check_unknown_phone_abi_is_unknown(abi):
    verdict = check_install(_apk(), api=31, abi=abi)
    assert verdict.status == "unknown"
    assert not verdict.ok
    assert any("riscv64" in r.lower() or "mips" in r.lower() for r in verdict.reasons)


# -- APK-05: missing information is unknown, not "passed" ---------------

def test_check_missing_min_sdk_is_unknown():
    verdict = check_install(_apk(min_sdk=None), api=31, abi="arm64-v8a")
    assert verdict.status == "unknown"
    assert not verdict.ok
    assert any("minSdk" in r for r in verdict.reasons)


@pytest.mark.parametrize("min_sdk", [26, 31])
def test_check_min_sdk_at_or_below_api_is_ok(min_sdk):
    verdict = check_install(_apk(min_sdk=min_sdk), api=31, abi="arm64-v8a")
    assert verdict.ok
    assert verdict.status == "compatible"


def test_check_missing_abi_is_unknown_when_apk_has_native_code():
    verdict = check_install(_apk(), api=31, abi=None)
    assert verdict.status == "unknown"
    assert not verdict.ok
    assert any("--abi" in r for r in verdict.reasons)


def test_check_missing_abi_with_no_native_code_is_ok():
    verdict = check_install(_apk(abis=[]), api=31, abi=None)
    assert verdict.status == "compatible"
    assert any("native code" in u for u in verdict.unchecked)


def test_check_unknown_fields_are_listed_not_hidden():
    verdict = check_install(
        _apk(target_sdk=None, debuggable=None, uses_cleartext_traffic=None),
        api=31, abi="arm64-v8a",
    )
    assert verdict.status == "compatible"
    assert verdict.ok
    text = " ".join(verdict.unchecked)
    assert "targetSdk" in text
    assert "debuggable" in text
    assert "cleartext" in text
    assert "all checks passed" not in verdict.reasons


def test_check_empty_package_is_a_blocker():
    verdict = check_install(_apk(package=""), api=31, abi="arm64-v8a")
    assert verdict.status == "incompatible"
    assert any("manifest" in r for r in verdict.reasons)


# -- APK-05: targetSdk blocking lines -----------------------------------

@pytest.mark.parametrize("api, target, status", [
    (35, 22, "incompatible"),  # Android 15 blocks targetSdk < 24
    (35, 23, "incompatible"),
    (35, 24, "compatible"),
    (34, 22, "incompatible"),  # Android 14 blocks targetSdk < 23
    (34, 23, "compatible"),
    (33, 22, "compatible"),    # no blocking below API 34
    (31, 22, "compatible"),
])
def test_check_target_sdk_blocking(api, target, status):
    verdict = check_install(_apk(target_sdk=target), api=api, abi="arm64-v8a")
    assert verdict.status == status


def test_check_blocked_target_sdk_is_not_also_a_warning():
    verdict = check_install(_apk(target_sdk=22), api=35, abi="arm64-v8a")
    assert verdict.status == "incompatible"
    assert verdict.warnings == []


def test_check_old_target_warning_kept_for_allowed_targets():
    verdict = check_install(_apk(target_sdk=27), api=31, abi="arm64-v8a")
    assert verdict.status == "compatible"
    assert any("27" in w or "API 27" in w for w in verdict.warnings)


# -- APK-05: sensitive permissions --------------------------------------

def test_check_sensitive_permissions_respect_max_sdk():
    apk = _apk(
        permissions=["android.permission.CAMERA"],
        permission_limits={"android.permission.CAMERA": (None, 32)},
    )
    assert check_install(apk, api=31, abi="arm64-v8a").warnings
    assert check_install(apk, api=34, abi="arm64-v8a").warnings == []


def test_check_sdk23_permission_only_counts_from_api_23():
    apk = _apk(
        permissions=["android.permission.CAMERA"],
        permission_limits={"android.permission.CAMERA": (23, None)},
    )
    assert check_install(apk, api=21, abi="arm64-v8a").warnings == []
    assert check_install(apk, api=31, abi="arm64-v8a").warnings


@pytest.mark.parametrize("perm", [
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.UWB_RANGING",
    "android.permission.BODY_SENSORS",
    "android.permission.ACCESS_MEDIA_LOCATION",
])
def test_check_new_dangerous_permissions_warn(perm):
    verdict = check_install(_apk(permissions=[perm]), api=31, abi="arm64-v8a")
    assert any(perm in w for w in verdict.warnings)


@pytest.mark.parametrize("perm", [
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
])
@pytest.mark.parametrize("api, warned", [(31, True), (34, False)])
def test_check_legacy_storage_permissions_only_on_old_phones(perm, api, warned):
    verdict = check_install(_apk(permissions=[perm]), api=api, abi="arm64-v8a")
    assert bool(verdict.warnings) is warned


@pytest.mark.parametrize("lang", ["en", "zh"])
def test_check_unknown_output_both_languages(lang):
    verdict = check_install(_apk(min_sdk=None), api=31, abi="arm64-v8a", lang=lang)
    assert verdict.status == "unknown"
    assert not verdict.ok
    assert verdict.reasons
    title_word = "Cannot confirm" if lang == "en" else "无法确认"
    assert title_word in verdict.title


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
