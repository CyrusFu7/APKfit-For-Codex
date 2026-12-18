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


def _emit_json(payload: dict) -> None:
    """Keep redirected JSON UTF-8 even when the locale selects ASCII."""
    line = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    stream = getattr(sys.stdout, "buffer", None)
    if stream is None:  # StringIO or another text-only capture stream
        sys.stdout.write(line)
    else:
        # Escape surrogate characters in undecodable filesystem paths.
        stream.write(line.encode("utf-8", errors="backslashreplace"))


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
        _emit_json(info.to_dict())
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
        _emit_json(payload)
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
        _emit_json(payload)
    else:
        print(f"--- {args.old}")
        _print_info(old, args.lang)
        print()
        print(f"--- {args.new}")
        _print_info(new, args.lang)
        print()
        _print_verdict(verdict, args.lang)
    return {"compatible": 0, "incompatible": 1, "unknown": 3}[verdict.status]


def _api_level(value: str, lang: str) -> int:
    """``--api`` must be a real Android API level (1-36)."""
    try:
        level = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            strings_for(lang)["invalid_api"].format(value=value)
        ) from None
    if not 1 <= level <= max(API_TO_VERSION):
        raise argparse.ArgumentTypeError(
            strings_for(lang)["api_range"].format(limit=max(API_TO_VERSION), value=level)
        )
    return level


def _abi_name(value: str, lang: str) -> str:
    """``--abi`` must be a known ABI name; the match is case-insensitive."""
    normalized = value.lower()
    if normalized not in KNOWN_ABIS:
        raise argparse.ArgumentTypeError(
            strings_for(lang)["invalid_abi"].format(
                value=value, names=", ".join(sorted(KNOWN_ABIS))
            )
        )
    return normalized


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    """``--lang`` / ``--format`` work after the subcommand too, e.g.
    ``apkfit check app.apk --api 31 --lang zh``."""
    parser.add_argument(
        "--lang",
        choices=["en", "zh"],
        default=argparse.SUPPRESS,
        help="output language (default: en)",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default=argparse.SUPPRESS,
        help="output format (default: text)",
    )


def build_parser(lang: str = "en") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apkfit",
        description=(
            "Will this APK install on my phone? "
            "Plain-language APK checks, no Android SDK needed."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    _add_common_options(parser)
    # Subparser defaults would overwrite flags supplied before the command.
    parser.set_defaults(lang="en", format="text")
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
        type=lambda value: _api_level(value, lang),
        required=True,
        help="phone's Android API level (e.g. 31 = Android 12)",
    )
    p_check.add_argument(
        "--abi",
        type=lambda value: _abi_name(value, lang),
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
    # Type checks run as arguments are consumed, even before a trailing --lang.
    language = argparse.ArgumentParser(add_help=False, allow_abbrev=False, exit_on_error=False)
    language.add_argument("--lang", default="en")
    try:
        options, _ = language.parse_known_args(argv)
        lang = options.lang
    except argparse.ArgumentError:
        lang = "en"  # Let the full parser report the usage error.
    args = build_parser(lang).parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
