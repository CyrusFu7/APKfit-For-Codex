"""Verdicts: the plain-language answers apkfit exists to give.

Two questions, answered without jargon:

1. ``check`` -- "Will this APK install on my phone?"
2. ``compare`` -- "Will this new APK install *over* the old one I have?"

All wording comes from :mod:`apkfit.i18n` so ``--lang zh`` switches
the whole verdict, not just the labels.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

from .apk import ApkInfo, api_to_version
from .i18n import get as strings_for


@dataclass
class Verdict:
    """One verdict: a boolean, a short title, and the reasons behind it."""

    ok: bool
    title: str
    reasons: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "title": self.title,
            "reasons": self.reasons,
            "warnings": self.warnings,
        }


# Permissions Android calls "dangerous" (they need a runtime prompt).
# Only used to flag them in the report; they never block an install.
DANGEROUS_PERMISSIONS = {
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.CALL_PHONE",
}


def check_install(
    info: ApkInfo, api: int, abi: str | None, lang: str = "en"
) -> Verdict:
    """Answer "will this APK install on a phone with this API level / ABI?"

    ``api`` is the phone's Android API level (e.g. 31 for Android 12).
    ``abi`` is the phone's CPU architecture (e.g. ``arm64-v8a``); when
    None, the ABI check is skipped.
    """
    s = strings_for(lang)
    reasons: list[str] = []
    warnings: list[str] = []

    if info.min_sdk is not None and info.min_sdk > api:
        reasons.append(
            s["needs_newer_android"].format(
                need=f"{api_to_version(info.min_sdk)} (API {info.min_sdk})",
                have=f"{api_to_version(api)} (API {api})",
            )
        )
    if abi and info.abis and abi not in info.abis:
        reasons.append(
            s["abi_mismatch"].format(
                have=", ".join(info.abis), need=abi
            )
        )
    if info.package is None:
        reasons.append(s["manifest_unreadable"])

    if info.debuggable:
        warnings.append(s["debuggable"])
    if info.uses_cleartext_traffic:
        warnings.append(s["cleartext"])
    if info.target_sdk is not None and api - info.target_sdk >= 4:
        warnings.append(
            s["old_target"].format(
                target=f"{api_to_version(info.target_sdk)} "
                f"(API {info.target_sdk})",
                phone=api_to_version(api),
            )
        )
    dangerous = [p for p in info.permissions if p in DANGEROUS_PERMISSIONS]
    if dangerous:
        warnings.append(
            s["sensitive_perms"].format(perms=", ".join(dangerous))
        )

    if reasons:
        return Verdict(
            ok=False,
            title=s["wont_install"],
            reasons=reasons,
            warnings=warnings,
        )
    return Verdict(
        ok=True,
        title=s["installs"],
        reasons=[s["all_checks_passed"]],
        warnings=warnings,
    )


@dataclass
class UpgradeVerdict:
    """Only a compatible comparison should pass an existing boolean CI gate."""

    status: Literal["compatible", "incompatible", "unknown"]
    title: str
    reasons: list[str]
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "compatible"

    def to_dict(self) -> dict:
        return {**asdict(self), "ok": self.ok}


def _ambiguous_certificate(info: ApkInfo) -> bool:
    # A primary fingerprint can hide additional signers or conflicting schemes.
    return any(
        fingerprint != info.fingerprint
        for group in info.fingerprints.values()
        for fingerprint in group
    )


def compare_upgrade(
    old: ApkInfo, new: ApkInfo, lang: str = "en"
) -> UpgradeVerdict:
    """Estimate upgrade compatibility from metadata and extracted fingerprints."""
    s = strings_for(lang)
    warnings: list[str] = []
    if (
        old.min_sdk is not None
        and new.min_sdk is not None
        and new.min_sdk > old.min_sdk
    ):
        warnings.append(
            s["minsdk_rose"].format(old=old.min_sdk, new=new.min_sdk)
        )

    # A known blocker is decisive even if other evidence is missing.
    if old.package and new.package and old.package != new.package:
        return UpgradeVerdict(
            "incompatible",
            s["different_apps"],
            [s["package_mismatch"].format(old=old.package, new=new.package)],
        )
    if (
        old.version_code is not None
        and new.version_code is not None
        and new.version_code < old.version_code
    ):
        return UpgradeVerdict(
            "incompatible",
            s["wont_install_over"],
            [s["downgrade"].format(old=old.version_code, new=new.version_code)],
            warnings,
        )

    uncertainties: list[str] = []
    if not old.package or not new.package:
        uncertainties.append(s["no_package"])
    if old.version_code is None or new.version_code is None:
        uncertainties.append(s["no_version_code"])
    if old.signer_evidence_incomplete or new.signer_evidence_incomplete:
        uncertainties.append(s["incomplete_signers"])
    elif not old.fingerprint or not new.fingerprint:
        uncertainties.append(s["no_cert"])
    elif _ambiguous_certificate(old) or _ambiguous_certificate(new):
        uncertainties.append(s["multiple_certs"])
    elif old.fingerprint != new.fingerprint:
        uncertainties.append(s["sig_mismatch"])

    if uncertainties:
        return UpgradeVerdict(
            "unknown", s["unknown_upgrade"], uncertainties, warnings
        )
    return UpgradeVerdict(
        "compatible",
        s["installs_over"],
        [s["same_package_version_key"]],
        warnings,
    )
