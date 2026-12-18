"""Inspect an APK file: manifest facts, native ABIs, size, certificates.

Everything is read locally with the standard library only -- the APK is
never uploaded anywhere, and no Android SDK is needed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import archive
from .axml import AxmlError, parse_manifest
from .certs import primary_fingerprint, signing_evidence

# Android API level -> the Android version users see (for plain-language
# messages). Only levels apkfit is likely to meet are listed; unknown
# levels fall back to "API <n>".
API_TO_VERSION = {
    21: "5.0",
    22: "5.1",
    23: "6.0",
    24: "7.0",
    25: "7.1",
    26: "8.0",
    27: "8.1",
    28: "9",
    29: "10",
    30: "11",
    31: "12",
    32: "12.1",
    33: "13",
    34: "14",
    35: "15",
    36: "16",
}


def api_to_version(api: int) -> str:
    """'31' -> 'Android 12'; unknown levels -> 'API 31'."""
    version = API_TO_VERSION.get(api)
    return f"Android {version}" if version else f"API {api}"


@dataclass
class ApkInfo:
    """Everything apkfit knows about one APK file."""

    path: str
    size_bytes: int
    package: str | None = None
    version_code: int | None = None
    version_name: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[str] = field(default_factory=list)
    abis: list[str] = field(default_factory=list)
    debuggable: bool | None = None
    uses_cleartext_traffic: bool | None = None
    fingerprints: dict = field(default_factory=dict)
    fingerprint: str | None = None  # legacy primary display value
    signer_evidence_incomplete: bool = False
    # name -> (min_api, max_sdk): the API range each permission is
    # actually requested on. min_api is 23 for uses-permission-sdk-23/m
    # entries; max_sdk comes from android:maxSdkVersion. None means
    # unbounded on that side.
    permission_limits: dict = field(default_factory=dict)

    @property
    def size_mb(self) -> float:
        return self.size_bytes / (1024 * 1024)

    def to_dict(self) -> dict:
        """JSON-friendly form (used by ``--format json``)."""
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "package": self.package,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "permissions": self.permissions,
            "permission_limits": {
                name: list(limits)
                for name, limits in self.permission_limits.items()
            },
            "abis": self.abis,
            "debuggable": self.debuggable,
            "uses_cleartext_traffic": self.uses_cleartext_traffic,
            "certificate_sha256": self.fingerprint,
            "certificate_sha256_by_scheme": self.fingerprints,
            "signer_evidence_incomplete": self.signer_evidence_incomplete,
        }


def inspect_apk(path: str) -> ApkInfo:
    """Read ``path`` (an .apk file) and return its facts.

    Raises OSError or ValueError (including AxmlError) when the
    file cannot be read as an APK.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"no such file: {path}")
    with archive.open_archive(path) as apk:
        try:
            entry = apk.zip.getinfo("AndroidManifest.xml")
        except KeyError as exc:
            raise AxmlError("not an APK: AndroidManifest.xml is missing") from exc
        manifest = parse_manifest(
            apk.read_entry(entry, archive.MAX_MANIFEST_BYTES, "AndroidManifest.xml")
        )
        abis = set()
        for item in apk.zip.infolist():
            # Only direct lib/<abi>/lib*.so entries identify native code.
            if not item.filename.startswith("lib/"):
                continue
            parts = item.filename.split("/", 3)
            if len(parts) != 3 or parts[1] in ("", ".", ".."):
                continue
            library = parts[2]
            if library.startswith("lib") and library.endswith(".so"):
                abis.add(parts[1])
        abis = sorted(abis)
        fingerprints, incomplete = signing_evidence(apk)
    return ApkInfo(
        path=path,
        size_bytes=apk.size,
        package=manifest["package"],
        version_code=manifest["version_code"],
        version_name=manifest["version_name"],
        min_sdk=manifest["min_sdk"],
        target_sdk=manifest["target_sdk"],
        permissions=manifest["permissions"],
        permission_limits=manifest["permission_limits"],
        abis=abis,
        debuggable=manifest["debuggable"],
        uses_cleartext_traffic=manifest["uses_cleartext_traffic"],
        fingerprints=fingerprints,
        fingerprint=primary_fingerprint(fingerprints),
        signer_evidence_incomplete=incomplete,
    )
