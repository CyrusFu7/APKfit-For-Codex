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
    """One check verdict: compatible / incompatible / unknown.

    Only ``compatible`` passes a CI gate (``ok`` is True). ``unknown``
    means the APK might install, but apkfit could not confirm it from
    the information available; ``unchecked`` lists what was not checked
    instead of pretending those checks passed.
    """

    status: Literal["compatible", "incompatible", "unknown"]
    title: str
    reasons: list[str]
    warnings: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "compatible"

    def to_dict(self) -> dict:
        return {**asdict(self), "ok": self.ok}


# ABIs a phone reports, and which APK ABIs can run on it. A 64-bit
# phone runs 32-bit code in 32-bit mode; a 32-bit phone cannot run
# 64-bit code. An x86 phone cannot run ARM code: some vendors ship a
# translator, but that is not guaranteed.
ABI_COMPAT = {
    "arm64-v8a": {"arm64-v8a", "armeabi-v7a", "armeabi"},
    "x86_64": {"x86_64", "x86"},
    "armeabi-v7a": {"armeabi-v7a", "armeabi"},
    "x86": {"x86"},
    "armeabi": {"armeabi"},
}

# Real Android ABIs apkfit knows by name but has no compatibility data
# for yet (riscv64 arrived with Android 15). These are "unknown",
# never silently treated as incompatible.
KNOWN_ABIS_WITHOUT_COMPAT = {"riscv64"}

KNOWN_ABIS = set(ABI_COMPAT) | KNOWN_ABIS_WITHOUT_COMPAT

_64BIT_ABIS = {"arm64-v8a", "x86_64"}


def _min_target_sdk(api: int) -> int | None:
    """Lowest targetSdk a fresh install may have on this phone.

    Android 14 (API 34) refuses fresh installs of apps targeting
    below API 23; Android 15 (API 35) raises the floor to 24.
    Below API 34 there is no block.
    """
    if api >= 35:
        return 24
    if api == 34:
        return 23
    return None


# Permissions Android calls "dangerous" (they need a runtime prompt).
# Only used to flag them in the report; they never block an install.
# List current as of Android 16 (API 36).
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
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACCESS_MEDIA_LOCATION",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_ADVERTISE",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.UWB_RANGING",
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.CALL_PHONE",
}

# Some dangerous permissions stopped applying on newer phones: the
# storage permissions were replaced by the READ_MEDIA_* set in API 33,
# so warning about them on a new phone is noise. The value is the last
# API level the permission can still be requested on.
DANGEROUS_MAX_API = {
    "android.permission.READ_EXTERNAL_STORAGE": 32,
    "android.permission.WRITE_EXTERNAL_STORAGE": 32,
}


def _permission_applies(info: ApkInfo, perm: str, api: int) -> bool:
    """Does this permission actually get requested on this phone?

    A permission declared with ``maxSdkVersion`` below the phone's API
    is not requested, and neither is a ``uses-permission-sdk-23`` entry
    on a phone below API 23.
    """
    max_api = DANGEROUS_MAX_API.get(perm)
    if max_api is not None and api > max_api:
        return False
    min_api, max_sdk = info.permission_limits.get(perm, (None, None))
    if min_api is not None and api < min_api:
        return False
    if max_sdk is not None and api > max_sdk:
        return False
    return True


def check_install(
    info: ApkInfo, api: int, abi: str | None, lang: str = "en"
) -> Verdict:
    """Answer "will this APK install on a phone with this API level / ABI?"

    ``api`` is the phone's Android API level (e.g. 31 for Android 12).
    ``abi`` is the phone's CPU architecture (e.g. ``arm64-v8a``); when
    None, the ABI check is skipped. A known blocker decides the verdict
    even if other evidence is missing; missing evidence that could
    change the answer makes it ``unknown`` instead of "passed".
    """
    s = strings_for(lang)
    abi = abi.lower() if abi else None
    reasons: list[str] = []
    warnings: list[str] = []
    uncertainties: list[str] = []
    unchecked: list[str] = []

    # -- blockers: these decide the verdict on their own --------------
    if info.min_sdk is not None and info.min_sdk > api:
        reasons.append(
            s["needs_newer_android"].format(
                need=f"{api_to_version(info.min_sdk)} (API {info.min_sdk})",
                have=f"{api_to_version(api)} (API {api})",
            )
        )
    floor = _min_target_sdk(api)
    if (
        floor is not None
        and info.target_sdk is not None
        and info.target_sdk < floor
    ):
        reasons.append(
            s["target_sdk_blocked"].format(
                target=f"{api_to_version(info.target_sdk)} "
                f"(API {info.target_sdk})",
                phone=f"{api_to_version(api)} (API {api})",
                floor=floor,
            )
        )
    if not info.package:
        reasons.append(s["manifest_unreadable"])
    if abi is not None and info.abis:
        if abi in ABI_COMPAT:
            matched = set(info.abis) & ABI_COMPAT[abi]
            if not matched:
                reasons.append(
                    s["abi_mismatch"].format(
                        have=", ".join(info.abis), need=abi
                    )
                )
            elif abi in _64BIT_ABIS and not (matched & _64BIT_ABIS):
                warnings.append(s["runs_32bit"])
        else:
            # A real ABI name with no compatibility data (or a name the
            # CLI would have rejected): do not call it incompatible.
            uncertainties.append(s["unknown_abi"].format(abi=abi))
    elif not info.abis:
        unchecked.append(s["no_native_libs"])

    # -- uncertainties: no blocker, but the answer cannot be confirmed -
    if info.min_sdk is None:
        uncertainties.append(s["no_min_sdk"])
    if abi is None and info.abis:
        uncertainties.append(s["no_abi_given"])

    # -- items that were not checked at all -----------------------------
    if info.target_sdk is None:
        unchecked.append(s["no_target_sdk"])
    if info.debuggable is None:
        unchecked.append(s["debuggable_unknown"])
    if info.uses_cleartext_traffic is None:
        unchecked.append(s["cleartext_unknown"])

    # -- warnings: never block an install -------------------------------
    if info.debuggable:
        warnings.append(s["debuggable"])
    if info.uses_cleartext_traffic:
        warnings.append(s["cleartext"])
    if info.target_sdk is not None and api - info.target_sdk >= 4:
        blocked = floor is not None and info.target_sdk < floor
        if not blocked:
            warnings.append(
                s["old_target"].format(
                    target=f"{api_to_version(info.target_sdk)} "
                    f"(API {info.target_sdk})",
                    phone=api_to_version(api),
                )
            )
    dangerous = [
        p
        for p in info.permissions
        if p in DANGEROUS_PERMISSIONS and _permission_applies(info, p, api)
    ]
    if dangerous:
        warnings.append(
            s["sensitive_perms"].format(perms=", ".join(dangerous))
        )

    if reasons:
        return Verdict(
            "incompatible",
            s["wont_install"],
            reasons,
            warnings,
            unchecked,
        )
    if uncertainties:
        return Verdict(
            "unknown",
            s["unknown_install"],
            uncertainties,
            warnings,
            unchecked,
        )
    if unchecked:
        return Verdict(
            "compatible",
            s["installs"],
            [s["all_checked_passed"]],
            warnings,
            unchecked,
        )
    return Verdict(
        "compatible",
        s["installs"],
        [s["all_checks_passed"]],
        warnings,
        unchecked,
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
