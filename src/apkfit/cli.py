"""Command-line interface for apkfit.

Subcommands:

* ``apkfit check app.apk --api 31 --abi arm64-v8a``
  -- will this APK install on that phone?
* ``apkfit compare old.apk new.apk``
  -- will the new APK install over the old one?
* ``apkfit info app.apk``
  -- plain-language summary of one APK.

Exit codes (so CI can use apkfit as a gate):
``0`` = verdict OK, ``1`` = verdict not OK, ``2`` = usage/file error,
``3`` = compatibility unknown (``check`` or ``compare``).
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .apk import API_TO_VERSION, api_to_version, inspect_apk
from .i18n import get as strings_for
from .verdict import KNOWN_ABIS, UpgradeVerdict, check_install, compare_upgrade


def _fmt_size(size_bytes: int) -> str:
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    return f"{size_bytes / 1024:.1f} KB"


def _print_info(info, lang: str) -> None:
    s = strings_for(lang)
    print(f"{s['package']}: {info.package or s['unknown']}")
    version = info.version_name or s["unknown"]
    code = info.version_code if info.version_code is not None else "?"
    print(f"{s['version']}: {version} ({s['version_code']}: {code})")
    print(f"{s['size']}: {_fmt_size(info.size_bytes)}")
    min_sdk = (
        f"{api_to_version(info.min_sdk)} (API {info.min_sdk})"
        if info.min_sdk is not None
        else s["unknown"]
    )
    print(f"{s['min_sdk']}: {min_sdk}")
    target_sdk = (
        f"{api_to_version(info.target_sdk)} (API {info.target_sdk})"
        if info.target_sdk is not None
        else s["unknown"]
    )
    print(f"{s['target_sdk']}: {target_sdk}")
    perms = ", ".join(info.permissions) if info.permissions else s["none"]
    print(f"{s['permissions']}: {perms}")
    abis = ", ".join(info.abis) if info.abis else s["none"]
    print(f"{s['native_abis']}: {abis}")
    fp = info.fingerprint or s["unknown"]
    print(f"{s['certificate']}: {fp}")
    distinct = {value for group in info.fingerprints.values() for value in group}
    if len(distinct) > 1:
        for scheme, fingerprints in info.fingerprints.items():
            if fingerprints:
                print(f"  {scheme}: {', '.join(fingerprints)}")
    if info.signer_evidence_incomplete:
        print(f"{s['warnings']}: {s['incomplete_signers']}")


def _print_verdict(verdict, lang: str) -> None:
    s = strings_for(lang)
    if verdict.status == "unknown":
        mark = "❓"
    elif verdict.ok:
        mark = "✅"
    else:
        mark = "❌"
    print(f"{mark} {s['verdict']}: {verdict.title}")
    print(f"  {s['why']}:")
    for reason in verdict.reasons:
        print(f"    - {reason}")
    unchecked = getattr(verdict, "unchecked", [])
    if unchecked:
        print(f"  {s['not_checked']}:")
        for item in unchecked:
            print(f"    - {item}")
    if verdict.warnings:
        print(f"  {s['warnings']}:")
        for warning in verdict.warnings:
            print(f"    - {warning}")


def _emit(payload: dict, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    # text output is printed by the caller before this is reached.


def _inspect_or_die(path: str, lang: str):
    try:
        return inspect_apk(path)
    except (OSError, ValueError) as exc:
        message = strings_for(lang)["cannot_read"].format(path=path, reason=exc)
        print(message, file=sys.stderr)
        raise SystemExit(2) from exc


def cmd_info(args) -> int:
    info = _inspect_or_die(args.apk, args.lang)
    if args.format == "json":
        print(json.dumps(info.to_dict(), indent=2, ensure_ascii=False))
    else:
        _print_info(info, args.lang)
    return 0


def cmd_check(args) -> int:
    info = _inspect_or_die(args.apk, args.lang)
    verdict = check_install(info, args.api, args.abi, args.lang)
    if args.format == "json":
        payload = info.to_dict()
        payload["verdict"] = verdict.to_dict()
        payload["phone"] = {"api": args.api, "abi": args.abi}
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        _print_info(info, args.lang)
        print()
        _print_verdict(verdict, args.lang)
    return {"compatible": 0, "incompatible": 1, "unknown": 3}[verdict.status]


def cmd_compare(args) -> int:
    old = _inspect_or_die(args.old, args.lang)
    new = _inspect_or_die(args.new, args.lang)
    verdict = compare_upgrade(old, new, args.lang)
    if args.format == "json":
        payload = {
            "old": old.to_dict(),
            "new": new.to_dict(),
            "verdict": verdict.to_dict(),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"--- {args.old}")
        _print_info(old, args.lang)
        print()
        print(f"--- {args.new}")
        _print_info(new, args.lang)
        print()
        _print_verdict(verdict, args.lang)
    return {"compatible": 0, "incompatible": 1, "unknown": 3}[verdict.status]


def _api_level(value: str) -> int:
    """``--api`` must be a real Android API level (1-36)."""
    try:
        level = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"API level must be a whole number, got {value!r}"
        ) from None
    if not 1 <= level <= max(API_TO_VERSION):
        raise argparse.ArgumentTypeError(
            f"API level must be between 1 and {max(API_TO_VERSION)}, "
            f"got {level}"
        )
    return level


def _abi_name(value: str) -> str:
    """``--abi`` must be a known ABI name; the match is case-insensitive."""
    normalized = value.lower()
    if normalized not in KNOWN_ABIS:
        raise argparse.ArgumentTypeError(
            f"unknown ABI {value!r}; expected one of: "
            f"{', '.join(sorted(KNOWN_ABIS))}"
        )
    return normalized


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    """``--lang`` / ``--format`` work after the subcommand too, e.g.
    ``apkfit check app.apk --api 31 --lang zh``."""
    parser.add_argument(
        "--lang",
        choices=["en", "zh"],
        default="en",
        help="output language (default: en)",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="output format (default: text)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkfit",
        description=(
            "Will this APK install on my phone? "
            "Plain-language APK checks, no Android SDK needed."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    _add_common_options(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser(
        "check",
        help="will this APK install on a given phone?",
        epilog="Exit codes: 0 compatible, 1 incompatible, 2 usage/file error, 3 unknown.",
    )
    _add_common_options(p_check)
    p_check.add_argument("apk", help="path to the .apk file")
    p_check.add_argument(
        "--api",
        type=_api_level,
        required=True,
        help="phone's Android API level (e.g. 31 = Android 12)",
    )
    p_check.add_argument(
        "--abi",
        type=_abi_name,
        default=None,
        help="phone's CPU ABI (e.g. arm64-v8a); skip the ABI check if omitted",
    )
    p_check.set_defaults(func=cmd_check)

    p_compare = sub.add_parser(
        "compare",
        help="will the new APK install over the old one?",
        epilog="Exit codes: 0 compatible, 1 incompatible, 2 usage/file error, 3 unknown.",
    )
    _add_common_options(p_compare)
    p_compare.add_argument("old", help="path to the old .apk file")
    p_compare.add_argument("new", help="path to the new .apk file")
    p_compare.set_defaults(func=cmd_compare)

    p_info = sub.add_parser("info", help="plain-language summary of one APK")
    _add_common_options(p_info)
    p_info.add_argument("apk", help="path to the .apk file")
    p_info.set_defaults(func=cmd_info)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
