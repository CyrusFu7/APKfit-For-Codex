"""End-to-end CLI tests (real APK fixtures skip when absent)."""

import json
import os
import subprocess
import sys
import zipfile

import pytest

from axml_builder import sample_manifest
from conftest import MUSICSQUARE, PODS_V1, PODS_V1_1, YUNGET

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


@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_info_musicsquare():
    result = run_cli("info", MUSICSQUARE)
    assert result.returncode == 0
    assert "com.muse.musicsquare" in result.stdout
    assert "1.0" in result.stdout


@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_check_musicsquare_on_api31_ok():
    result = run_cli("check", MUSICSQUARE, "--api", "31", "--abi", "arm64-v8a")
    assert result.returncode == 0
    assert "Should install" in result.stdout


@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_check_musicsquare_on_too_old_phone_fails():
    # MusicSquare needs API 26; an API 21 phone (Android 5.0) cannot run it.
    result = run_cli("check", MUSICSQUARE, "--api", "21")
    assert result.returncode == 1
    assert "Won't install" in result.stdout


@pytest.mark.skipif(not os.path.exists(YUNGET), reason="fixture APK absent")
def test_check_yunget_abi_mismatch_fails():
    # YunGet ships arm64-v8a native code only; an x86 phone cannot run it.
    result = run_cli("check", YUNGET, "--api", "31", "--abi", "x86")
    assert result.returncode == 1
    assert "arm64-v8a" in result.stdout


@pytest.mark.skipif(
    not (os.path.exists(PODS_V1) and os.path.exists(PODS_V1_1)),
    reason="fixture APKs absent",
)
def test_compare_pods_upgrade_ok():
    result = run_cli("compare", PODS_V1, PODS_V1_1)
    assert result.returncode == 0
    assert "Installs over" in result.stdout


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


@pytest.mark.skipif(not os.path.exists(MUSICSQUARE), reason="fixture APK absent")
def test_json_output_is_valid():
    result = run_cli(
        "check", MUSICSQUARE, "--api", "31", "--format", "json"
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["package"] == "com.muse.musicsquare"
    assert payload["verdict"]["ok"] is True
