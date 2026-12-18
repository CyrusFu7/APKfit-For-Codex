"""End-to-end CLI tests (real APK fixtures skip when absent)."""

import json
import os
import subprocess
import sys
import zipfile

import pytest

from apk_builder import write_apk
from axml_builder import ANDROID_NS, ManifestBuilder, sample_manifest
from conftest import MUSICSQUARE, PODS_V1, PODS_V1_1, YUNGET
from pkcs7_builder import fake_pkcs7

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(*args) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    return subprocess.run(
        [sys.executable, "-m", "apkfit", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )


@pytest.mark.real_apk
@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_info_musicsquare():
    result = run_cli("info", MUSICSQUARE)
    assert result.returncode == 0
    assert "com.muse.musicsquare" in result.stdout
    assert "1.0" in result.stdout


@pytest.mark.real_apk
@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_check_musicsquare_on_api31_ok():
    result = run_cli("check", MUSICSQUARE, "--api", "31", "--abi", "arm64-v8a")
    assert result.returncode == 0
    assert "Should install" in result.stdout


@pytest.mark.real_apk
@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_check_musicsquare_on_too_old_phone_fails():
    # MusicSquare needs API 26; an API 21 phone (Android 5.0) cannot run it.
    result = run_cli("check", MUSICSQUARE, "--api", "21")
    assert result.returncode == 1
    assert "Won't install" in result.stdout


@pytest.mark.real_apk
@pytest.mark.skipif(not os.path.exists(YUNGET), reason="fixture APK absent")
def test_check_yunget_abi_mismatch_fails():
    # YunGet ships arm64-v8a native code only; an x86 phone cannot run it.
    result = run_cli("check", YUNGET, "--api", "31", "--abi", "x86")
    assert result.returncode == 1
    assert "arm64-v8a" in result.stdout


@pytest.mark.real_apk
@pytest.mark.skipif(
    not (os.path.exists(PODS_V1) and os.path.exists(PODS_V1_1)),
    reason="fixture APKs absent",
)
def test_compare_pods_upgrade_ok():
    result = run_cli("compare", PODS_V1, PODS_V1_1)
    assert result.returncode == 0
    assert "Should install over" in result.stdout


@pytest.mark.real_apk
@pytest.mark.skipif(
    not (os.path.exists(PODS_V1) and os.path.exists(MUSICSQUARE)),
    reason="fixture APKs absent",
)
def test_compare_different_apps_fails():
    result = run_cli("compare", MUSICSQUARE, PODS_V1)
    assert result.returncode == 1
    assert "different apps" in result.stdout


def test_missing_file_exits_2():
    result = run_cli("info", "/nonexistent/nope.apk")
    assert result.returncode == 2


def test_check_rejects_truncated_manifest(tmp_path):
    path = tmp_path / "truncated.apk"
    # Remove the final end-element chunk while preserving the original header.
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", sample_manifest()[:-24])

    result = run_cli("check", str(path), "--api", "31", "--format", "json")
    assert result.returncode == 2
    assert result.stdout == ""
    assert "cannot read" in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.real_apk
@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_json_output_is_valid():
    result = run_cli(
        "check", MUSICSQUARE, "--api", "31", "--format", "json"
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["package"] == "com.muse.musicsquare"
    assert payload["verdict"]["ok"] is True


def _write_apk(path, version, certificate):
    return write_apk(path, version_code=version, signature=certificate, sdk=None)


@pytest.mark.parametrize("lang", ["en", "zh"])
@pytest.mark.parametrize("version, certificate, status, code", [
    (3, fake_pkcs7(), "compatible", 0),
    (1, None, "incompatible", 1),
    (3, None, "unknown", 3),
    (3, b"unreadable", "unknown", 3),
    (3, fake_pkcs7(b"OTHER"), "unknown", 3),
], ids=["match", "downgrade", "unsigned", "unreadable", "different"])
def test_compare_json(tmp_path, lang, version, certificate, status, code):
    old = _write_apk(tmp_path / "old.apk", 2, fake_pkcs7())
    new = _write_apk(tmp_path / "new.apk", version, certificate)
    result = run_cli("compare", old, new, "--format", "json", "--lang", lang)
    assert result.returncode == code
    assert result.stderr == ""
    payload = json.loads(result.stdout)
    assert set(payload) == {"old", "new", "verdict"}
    verdict = payload["verdict"]
    assert verdict["status"] == status
    assert verdict["ok"] is (code == 0)
    assert verdict["reasons"]
    assert verdict["warnings"] == []
    text = run_cli("compare", old, new, "--lang", lang)
    assert text.returncode == code
    assert verdict["title"] in text.stdout
    assert all(reason in text.stdout for reason in verdict["reasons"])


def test_compare_multiple_certificates_even_when_primary_matches(tmp_path):
    old = _write_apk(tmp_path / "old.apk", 2, fake_pkcs7())
    new = _write_apk(tmp_path / "new.apk", 3, fake_pkcs7())
    for path in (old, new):
        with zipfile.ZipFile(path, "a") as apk:
            apk.writestr("META-INF/SECOND.RSA", fake_pkcs7(b"SECOND"))

    result = run_cli("compare", old, new, "--format", "json")
    assert result.returncode == 3
    payload = json.loads(result.stdout)
    assert payload["old"]["certificate_sha256"]
    assert payload["old"]["certificate_sha256"] == payload["new"]["certificate_sha256"]
    signers = payload["new"]["certificate_sha256_by_scheme"]["v1"]
    assert len(signers) == 2
    assert payload["new"]["certificate_sha256"] == signers[0]
    assert ", ".join(signers) in run_cli("info", new).stdout
    assert payload["verdict"]["status"] == "unknown"
    assert payload["verdict"]["ok"] is False
    assert "multiple" in payload["verdict"]["reasons"][0]


@pytest.mark.parametrize("lang, title, reason", [
    ("en", "Cannot confirm", "certificate"),
    ("zh", "无法确认", "证书"),
])
def test_compare_unknown_text(tmp_path, lang, title, reason):
    old = _write_apk(tmp_path / "old.apk", 2, None)
    new = _write_apk(tmp_path / "new.apk", 3, None)
    result = run_cli("compare", old, new, "--lang", lang)
    assert result.returncode == 3
    assert title in result.stdout and reason in result.stdout
    assert "✅" not in result.stdout and "❌" not in result.stdout


def test_compare_missing_file_is_still_an_error(tmp_path):
    old = _write_apk(tmp_path / "old.apk", 2, None)
    result = run_cli("compare", old, str(tmp_path / "missing.apk"), "--format", "json")
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr


@pytest.mark.parametrize("damage", ["nonzip", "truncated", "bad_crc", "bad_deflate"])
@pytest.mark.parametrize("lang", ["en", "zh"])
def test_bad_archive_exits_2(tmp_path, damage, lang):
    path = tmp_path / "damaged.apk"
    method = zipfile.ZIP_DEFLATED if damage == "bad_deflate" else zipfile.ZIP_STORED
    with zipfile.ZipFile(path, "w", compression=method) as apk:
        apk.writestr("AndroidManifest.xml", sample_manifest())
    data = bytearray(path.read_bytes())
    if damage == "nonzip":
        data = b"plain text"
    elif damage == "truncated":
        data = data[:-12]
    else:
        data[30 + len("AndroidManifest.xml")] ^= 0xFF
    path.write_bytes(data)
    result = run_cli("info", str(path), "--format", "json", "--lang", lang)
    assert result.returncode == 2
    assert result.stdout == ""
    assert "Traceback" not in result.stderr
    assert ("无法读取" if lang == "zh" else "cannot read") in result.stderr


@pytest.mark.parametrize("lang, detail", [("en", "incomplete"), ("zh", "不完整")])
def test_compare_unresolved_signer_is_unknown(tmp_path, lang, detail):
    old = _write_apk(tmp_path / "old.apk", 2, fake_pkcs7())
    new = _write_apk(tmp_path / "new.apk", 3, fake_pkcs7())
    with zipfile.ZipFile(new, "a") as apk:
        apk.writestr("META-INF/SECOND.RSA", b"unreadable")
    result = run_cli("compare", old, new, "--format", "json", "--lang", lang)
    assert result.returncode == 3
    payload = json.loads(result.stdout)
    assert payload["new"]["signer_evidence_incomplete"] is True
    assert payload["old"]["signer_evidence_incomplete"] is False
    assert payload["verdict"]["status"] == "unknown"
    assert detail in payload["verdict"]["reasons"][0]
    assert detail in run_cli("info", new, "--lang", lang).stdout


# -- APK-05: tri-state check, ABI table, CLI validation ---------------

def _write_apk_with_lib(path, abi, *, min_sdk=26, target_sdk=34):
    return write_apk(path, abis=(abi,), sdk=(min_sdk, target_sdk))


@pytest.mark.parametrize("lang, detail", [("en", "32-bit"), ("zh", "32 位")])
def test_check_32bit_only_apk_on_64bit_phone_unknown(tmp_path, lang, detail):
    path = _write_apk_with_lib(tmp_path / "arm32only.apk", "armeabi-v7a")
    args = ("check", path, "--api", "31", "--abi", "arm64-v8a", "--lang", lang)
    result = run_cli(*args)
    assert result.returncode == 3
    assert detail in result.stdout
    result = run_cli(*args, "--format", "json")
    assert result.returncode == 3
    verdict = json.loads(result.stdout)["verdict"]
    assert verdict["status"] == "unknown"
    assert verdict["ok"] is False
    assert detail in verdict["reasons"][0]


@pytest.mark.parametrize("lang", ["en", "zh"])
def test_check_missing_target_with_install_floor(tmp_path, lang):
    builder = ManifestBuilder()
    builder.element("manifest", [("", "package", "org.demo")])
    builder.element("uses-sdk", [(ANDROID_NS, "minSdkVersion", 21)])
    path = tmp_path / "no-target.apk"
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", builder.build())
    args = ("check", str(path), "--lang", lang, "--format", "json")
    assert run_cli(*args, "--api", "33").returncode == 0
    result = run_cli(*args, "--api", "35")
    assert result.returncode == 3
    payload = json.loads(result.stdout)
    assert payload["target_sdk"] is None
    assert "targetSdk" in payload["verdict"]["reasons"][0]


def test_check_32bit_only_apk_on_x86_phone_fails(tmp_path):
    path = _write_apk_with_lib(tmp_path / "arm32only.apk", "armeabi-v7a")
    result = run_cli("check", path, "--api", "31", "--abi", "x86")
    assert result.returncode == 1
    assert "Won't install" in result.stdout


def test_check_target_sdk_blocked_cli(tmp_path):
    path = _write_apk_with_lib(
        tmp_path / "oldtarget.apk", "arm64-v8a", min_sdk=21, target_sdk=22
    )
    result = run_cli("check", path, "--api", "35", "--abi", "arm64-v8a")
    assert result.returncode == 1
    assert "Won't install" in result.stdout


@pytest.mark.parametrize("api", ["0", "37", "999", "-1", "abc"])
def test_check_rejects_out_of_range_api(tmp_path, api):
    path = tmp_path / "demo.apk"
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", sample_manifest())
    result = run_cli("check", str(path), "--api", api)
    assert result.returncode == 2
    assert "API level" in result.stderr


@pytest.mark.parametrize("abi", ["arm64", "banana", "ARM"])
def test_check_rejects_unknown_abi(tmp_path, abi):
    path = tmp_path / "demo.apk"
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", sample_manifest())
    result = run_cli("check", str(path), "--api", "31", "--abi", abi)
    assert result.returncode == 2
    assert "ABI" in result.stderr


def test_check_abi_is_case_insensitive(tmp_path):
    path = _write_apk_with_lib(tmp_path / "arm64.apk", "arm64-v8a")
    result = run_cli("check", path, "--api", "31", "--abi", "ARM64-V8A")
    assert result.returncode == 0
    assert "Should install" in result.stdout


def test_check_unknown_abi_is_unknown(tmp_path):
    path = _write_apk_with_lib(tmp_path / "arm32only.apk", "armeabi-v7a")
    result = run_cli("check", path, "--api", "31", "--abi", "riscv64")
    assert result.returncode == 3
    payload = json.loads(
        run_cli(
            "check", path, "--api", "31", "--abi", "riscv64", "--format", "json"
        ).stdout
    )
    assert payload["verdict"]["status"] == "unknown"


def test_check_unknown_json(tmp_path):
    # A manifest without <uses-sdk>: minSdk and targetSdk are both unknown.
    builder = ManifestBuilder()
    builder.element(
        "manifest",
        [
            ("", "package", "com.example.demo"),
            (ANDROID_NS, "versionCode", 3),
        ],
    )
    path = tmp_path / "nomin.apk"
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", builder.build())
    result = run_cli("check", str(path), "--api", "31", "--abi", "arm64-v8a",
                     "--format", "json")
    assert result.returncode == 3
    payload = json.loads(result.stdout)
    assert payload["verdict"]["status"] == "unknown"
    assert payload["verdict"]["ok"] is False
    assert payload["verdict"]["reasons"]
    assert "targetSdk" in " ".join(payload["verdict"]["unchecked"])


@pytest.mark.parametrize("lang, heading", [("en", "Not checked"), ("zh", "未检查")])
def test_check_text_shows_not_checked(tmp_path, lang, heading):
    builder = ManifestBuilder()
    builder.element(
        "manifest",
        [
            ("", "package", "com.example.demo"),
            (ANDROID_NS, "versionCode", 3),
        ],
    )
    path = tmp_path / "nomin.apk"
    with zipfile.ZipFile(path, "w") as apk:
        apk.writestr("AndroidManifest.xml", builder.build())
    result = run_cli(
        "check", str(path), "--api", "31", "--abi", "arm64-v8a", "--lang", lang
    )
    assert result.returncode == 3
    assert heading in result.stdout


# APK-06: keep global options and the JSON stream stable for automation.
@pytest.mark.parametrize("command, code", [("info", 0), ("check", 3), ("compare", 3)])
def test_global_options_before_and_after_command(tmp_path, command, code):
    path = _write_apk(tmp_path / "demo.apk", 2, None)
    tail = {"info": (), "check": ("--api", "35"), "compare": (path,)}[command]
    args = (command, path, *tail)
    flags = ("--lang", "zh", "--format", "json")
    before = run_cli(*flags, *args)
    after = run_cli(*args, *flags)
    assert before.returncode == after.returncode == code
    assert before.stderr == after.stderr == ""
    assert before.stdout == after.stdout
    payload = json.loads(before.stdout)
    if command != "info":
        assert payload["verdict"]["status"] == "unknown"
        assert "无法确认" in payload["verdict"]["title"]


def test_global_options_can_be_split_and_overridden(tmp_path):
    path = _write_apk(tmp_path / "demo.apk", 2, None)
    result = run_cli("--lang=zh", "--format=text", "check", path,
                     "--api", "31", "--format=json")
    assert result.returncode == 3
    assert "无法确认" in json.loads(result.stdout)["verdict"]["title"]
    result = run_cli("--lang=zh", "info", path, "--lang=en")
    assert result.stdout.startswith("Package:")


@pytest.mark.parametrize("command, code", [("info", 0), ("check", 3), ("compare", 3)])
def test_utf8_json_under_ascii_stdio(tmp_path, monkeypatch, command, code):
    path = _write_apk(tmp_path / "测试.apk", 2, None)
    tail = {"info": (), "check": ("--api", "35"), "compare": (path,)}[command]
    monkeypatch.setenv("PYTHONIOENCODING", "ascii")
    result = run_cli(command, path, *tail, "--lang", "zh", "--format", "json")
    assert result.returncode == code
    assert result.stderr == ""
    assert "测试.apk" in result.stdout
    data = json.loads(result.stdout)
    info = data["old"] if command == "compare" else data
    assert info["min_sdk"] is None
    assert info["target_sdk"] is None
    assert info["certificate_sha256"] is None


@pytest.mark.parametrize("args, detail", [
    (("--api", "0"), "范围"),
    (("--api", "bad"), "整数"),
    (("--api", "35", "--abi", "invalid"), "未知"),
])
def test_chinese_usage_error_stays_on_stderr(args, detail):
    result = run_cli("check", "unused.apk", *args, "--lang=zh", "--format", "json")
    assert result.returncode == 2
    assert result.stdout == ""
    assert detail in result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("lang, message", [("en", "cannot read"), ("zh", "无法读取")])
def test_global_options_file_error(tmp_path, lang, message):
    result = run_cli("--lang", lang, "--format", "json", "info",
                     str(tmp_path / "missing.apk"))
    assert result.returncode == 2
    assert not result.stdout
    assert message in result.stderr
    assert "Traceback" not in result.stderr


def test_translations_have_matching_keys_and_placeholders():
    from string import Formatter
    from apkfit.i18n import STRINGS

    def fields(message):
        return sorted(name for _, name, _, _ in Formatter().parse(message)
                      if name is not None)

    en, zh = STRINGS["en"], STRINGS["zh"]
    assert en.keys() == zh.keys()
    for key in en:
        assert fields(en[key]) == fields(zh[key]), key


# APK-07: public, generated counterparts of the optional local APK tests.
def test_generated_info_and_json(tmp_path):
    path = write_apk(tmp_path / "demo.apk", version_name="版本🚀", utf8=True)
    text = run_cli("info", path)
    assert text.returncode == 0
    assert "com.example.demo" in text.stdout and "版本🚀" in text.stdout
    result = run_cli("check", path, "--api", "31", "--format", "json")
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["package"] == "com.example.demo"
    assert payload["version_name"] == "版本🚀"
    assert payload["abis"] == []
    assert payload["verdict"]["ok"] is True


@pytest.mark.parametrize("abis, api, phone, code, detail", [
    ((), "31", "arm64-v8a", 0, "Should install"),
    ((), "21", "arm64-v8a", 1, "API 26"),
    (("arm64-v8a",), "31", "x86", 1, "arm64-v8a"),
    (("x86", "arm64-v8a"), "31", "arm64-v8a", 0, "Should install"),
    (("x86", "arm64-v8a"), "31", "x86", 0, "Should install"),
])
def test_generated_phone_matrix(tmp_path, abis, api, phone, code, detail):
    path = write_apk(tmp_path / "app.apk", abis=abis)
    result = run_cli("check", path, "--api", api, "--abi", phone)
    assert result.returncode == code
    assert detail in result.stdout
    assert result.stderr == ""


@pytest.mark.parametrize("package, code, detail", [
    ("com.example.demo", 0, "Should install over"),
    ("com.example.other", 1, "different apps"),
])
def test_generated_upgrade_identity(tmp_path, package, code, detail):
    signature = fake_pkcs7()
    old = write_apk(tmp_path / "old.apk", version_code=1, signature=signature)
    new = write_apk(tmp_path / "new.apk", package=package, version_code=2,
                    signature=signature, utf8=True)
    result = run_cli("compare", old, new)
    assert result.returncode == code
    assert detail in result.stdout
