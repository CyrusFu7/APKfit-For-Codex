# apkfit

[![CI](https://github.com/CyrusFu7/APKfit-For-Codex/actions/workflows/ci.yml/badge.svg)](https://github.com/CyrusFu7/APKfit-For-Codex/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Will this APK install on my phone?**

apkfit is a small, offline command-line tool that answers that question in
plain language — before you copy the file to your phone and hit Android's
vague *"App not installed"* error.

It reads the APK's binary manifest and signing certificate with the Python
standard library only. No Android SDK, no `aapt`, no upload: your APK
never leaves your machine.

```text
$ apkfit check MusicSquare-1.0.apk --api 31 --abi arm64-v8a

Package: com.muse.musicsquare
Version: 1.0 (Version code: 1)
Size: 148.7 KB
Minimum Android: Android 8.0 (API 26)
Target Android: Android 14 (API 34)
Permissions: android.permission.INTERNET, android.permission.ACCESS_NETWORK_STATE
Native ABIs: none
Signing certificate (SHA-256): c9e851abbcbc2f6f9522062db416224142159d3e808b5aa0f4af2e65bc0c6658

✅ Verdict: Should install on this phone
  Why:
    - all checks that could be run passed
  Not checked:
    - this APK has no native code, so the ABI check does not apply
    - could not tell whether this is a debuggable build
  Warnings:
    - this app allows cleartext (http) network traffic
```

[中文文档](README.zh-CN.md) · [Getting started](docs/getting-started.md)

## Why apkfit exists

If you build Android apps with AI agents (or receive APKs built by one),
you have seen this loop: build → send to phone → *"App not installed"* →
no reason given. The usual causes are boring and checkable:

- the APK needs a newer Android than the phone has (`minSdk` too high),
- the APK has native code for the wrong CPU (`arm64-v8a` vs `x86`),
- the certificate fingerprints differ and key rotation needs review,
- the new build has a lower `versionCode` (downgrade blocked).

Existing tools either need the full Android SDK (`apkanalyzer`,
`apksigner`), or are websites you must upload your APK to. apkfit
packages exactly these checks as one free, offline, no-SDK CLI with
plain-language verdicts and CI-friendly exit codes.

**Honest scope:** apkfit is not the first APK inspector or the first APK
comparison tool. Its difference is the combination — offline, no SDK,
plain-language verdict for *your* phone, two-APK upgrade check, JSON +
exit codes for CI, English and Chinese output — in one tiny stdlib-only
tool.

## Install

**v0.2.0** adds exit code `3` for unknown results. Check the [migration notes](CHANGELOG.md) before upgrading automation.

From the repository root or an extracted source archive, use Python 3.10+
in a virtual environment. The installed CLI uses only the standard library.

```bash
python -m pip install .
apkfit --version
apkfit --help
```

## Usage

### `check` — will this APK install on my phone?

```bash
apkfit check app.apk --api 31 --abi arm64-v8a
```

- `--api` is the phone's Android API level (31 = Android 12, 34 =
  Android 14). Find yours in *Settings → About phone → Android version*,
  or read it with `adb shell getprop ro.build.version.sdk`. Only levels 1–36
  are accepted.
- `--abi` is the phone's CPU architecture (`arm64-v8a` on most modern
  phones). Omit it to skip the ABI check. Accepted names are
  `arm64-v8a`, `armeabi-v7a`, `armeabi`, `x86_64`, `x86` and `riscv64`
  (case-insensitive); anything else is a usage error.

Some 64-bit devices only run 64-bit apps. If the only matching libraries
are 32-bit and the phone ABI is 64-bit, apkfit returns `unknown` (exit 3)
unless another check proves installation is blocked. Check the phone's
supported ABI list to confirm 32-bit support. Only direct
`lib/<abi>/lib*.so` entries count as native libraries.

| Phone ABI | Matching APK ABIs (32-bit fallback requires confirmation) |
| --- | --- |
| `arm64-v8a` | `arm64-v8a`, `armeabi-v7a`, `armeabi` |
| `x86_64` | `x86_64`, `x86` |
| `armeabi-v7a` | `armeabi-v7a`, `armeabi` |
| `x86` | `x86` |
| `armeabi` | `armeabi` |

`riscv64` is a real ABI name, but apkfit has no compatibility data for
it yet, so a `check` against it comes back `unknown` rather than
guessing. apkfit does not assume a vendor CPU translation layer.

`check` is tri-state, like `compare`: `compatible` (exit 0),
`incompatible` (exit 1) or `unknown` (exit 3). A missing `minSdk`,
a missing `--abi` on an APK that has native code, or an ABI apkfit
does not know makes the verdict `unknown` instead of a false "should
install". Items that were not checked (no native code, unknown
`targetSdk` below API 34, unknown debuggable / cleartext state) are listed under
"Not checked" instead of being called "all checks passed".

Android also blocks fresh installs by `targetSdk`: API 34 refuses
apps targeting below API 23, and API 35 raises the floor to 24. apkfit
enforces those lines as install failures. On API 34 and above, an unreadable
or missing `targetSdk` leaves the result `unknown` unless a blocker is known. The older "targets an old
version" warning (phone API at least 4 above `targetSdk`) is only a
warning, and the threshold of 4 is apkfit's own convention, not an
Android rule.

When it will *not* install, apkfit says why, in plain language:

```text
$ apkfit check YunGet-2.7.44-arm64-v8a.apk --api 31 --abi x86

❌ Verdict: Won't install on this phone
  Why:
    - has native code only for arm64-v8a, but this phone needs x86
  Not checked:
    - could not tell whether this is a debuggable build
    - could not tell whether this app allows cleartext (http) traffic
  Warnings:
    - asks for sensitive permissions: android.permission.POST_NOTIFICATIONS, android.permission.CAMERA
```

### `compare` — will the new APK install *over* the old one?

```bash
apkfit compare old.apk new.apk
```

Use `apkfit compare old.apk new.apk --format json` to read
`verdict.status`. Only `compatible` sets `verdict.ok` to `true`.

| Status | Exit | Meaning |
| --- | --- | --- |
| `compatible` | 0 | Same package, equal or higher `versionCode`, one matching fingerprint per APK and no unresolved signer records. |
| `incompatible` | 1 | Different package names or a lower `versionCode`. These take priority over missing evidence. |
| `unknown` | 3 | Missing metadata, incomplete signer evidence, unverified rotation, different fingerprints or multiple distinct signers. |

A higher `minSdk` adds a warning. apkfit compares extracted fingerprints.
It cannot verify APK signatures or signing key rotation. Check the signing
history before acting on a fingerprint difference.

Verdict excerpt from a comparison of two synthetic APKs with different fingerprints:

```text
❓ Verdict: Cannot confirm whether the update will install
  Why:
    - certificate fingerprints differ and apkfit cannot verify signing key rotation
```

### `info` — plain-language summary of one APK

```bash
apkfit info app.apk
```

Prints package, version, size, min/target SDK, permissions, native ABIs,
and the signing-certificate SHA-256.

## Options

| Flag | Effect |
| --- | --- |
| `--lang en\|zh` | Output language (default `en`). |
| `--format text\|json` | Human text or machine JSON (default `text`). |

```bash
apkfit check app.apk --api 31 --lang zh        # Chinese verdicts
apkfit check app.apk --api 31 --format json     # JSON for scripts and CI
```

Use `--lang` and `--format` before or after the subcommand. The last
explicit value of each option wins. For example, `apkfit --lang zh --format
json check app.apk --api 35` prints a UTF-8 JSON document with Chinese
verdict messages. JSON keys, status values and exit codes are the same in
both languages. Missing SDK values and missing certificate fingerprints
appear as `null`. File and usage errors exit with code 2, leave stdout
empty and write diagnostics to stderr. API level and ABI validation messages
follow `--lang`. Standard argparse usage text may still be in English.

## Exit codes (for CI)

| Code | Meaning |
| --- | --- |
| `0` | Verdict OK (installs / compatible) |
| `1` | Verdict not OK (won't install / incompatible) |
| `2` | Usage or file error (missing file, not an APK, corrupt `AndroidManifest.xml`, …) |
| `3` | Compatibility unknown (`check` or `compare`) |

If the binary `AndroidManifest.xml` header declares a size different from
the actual manifest length, apkfit exits with code `2` without printing
a verdict.

To gate updates in CI, allow only exit code `0`. Scripts that previously
handled only codes `0`–`2` should flag `3` for review.

```yaml
- run: apkfit check build/app.apk --api 31 --abi arm64-v8a
- run: apkfit compare previous.apk build/app.apk --format json
```

## What apkfit checks

| Check | Source |
| --- | --- |
| `minSdk` vs phone API level | `AndroidManifest.xml` |
| Native ABIs vs phone ABI (compatibility table, not string equality) | `lib/<abi>/lib*.so` entries |
| `targetSdk` below the install floor (API 34: 23, API 35+: 24) | `AndroidManifest.xml` |
| Package match / version downgrade / certificate fingerprints | manifest + certificate SHA-256 |
| Unknowns: missing `minSdk`, missing `--abi` on a native-code APK, unknown ABI | manifest / CLI input |
| Warnings: debuggable build, cleartext traffic, old `targetSdk`, sensitive permissions | manifest |

Permissions are deduplicated, and `uses-permission-sdk-23` /
`uses-permission-sdk-m` entries are collected too. A permission is
only warned about when it actually applies on the phone: a
`maxSdkVersion` below the phone's API, or an API-23-only permission
on an older phone, stays quiet. The sensitive-permission list tracks
Android 16 (API 36); the storage permissions were replaced by the
`READ_MEDIA_*` set in API 33, so they are only warned about on phones
up to API 32.

## Reading signer information

apkfit hashes the original DER bytes of each identified signer certificate
with SHA-256. It reads public metadata locally and never needs a private key.

- **v1** matches each PKCS#7 signer to a certificate by its encoded issuer
  and serial number in `META-INF/*.RSA`, `*.DSA` or `*.EC`. A certificate
  listed first may belong to an issuer.
- **v2 and v3** use the first certificate in each signer's chain. apkfit
  compares its public key with the signer record and checks that the two
  copies of the v3 SDK range agree. It does not select a signer for a
  particular Android version.

Each APK in JSON retains `certificate_sha256`, a single display value
chosen in v3, v2, v1 order. Use `certificate_sha256_by_scheme` for all
identified signer fingerprints, sorted and deduplicated within each scheme.
`signer_evidence_incomplete` flags unresolved v1 records, recognized rotation
metadata or an unsupported v3.1 block. A false flag alone proves nothing
about signature validity. An unsigned APK can have three empty lists.

An invalid v2/v3 signer structure stops inspection with exit code `2`.
Incomplete evidence yields `unknown` unless another check already rules out
the update. apkfit cannot verify APK contents, signatures, certificate trust
or signing history. Use Android's `apksigner verify --verbose --print-certs`
when you need signature verification.

## APK inspection limits

apkfit reads the ZIP directory, manifest and signing metadata without loading
the entire APK. Large assets can stay in the archive. These budgets limit the
work required to inspect metadata, including repeated string references.

| Data | Limit per APK |
| --- | --- |
| ZIP directory | 65,534 entries and 16 MiB |
| `AndroidManifest.xml` | 8 MiB |
| Manifest string pool | 262,144 strings and 8,388,608 decoded characters |
| Permission names | 1,048,576 characters in total |
| v1 signature files | 32 files, 1 MiB each, 8 MiB combined |
| APK signing block | 16 MiB including headers, 1,024 records per sequence and 1,024 certificates in total |

For each manifest or v1 entry the larger of its compressed and uncompressed
sizes counts toward the limits. These entries must be unencrypted and stored
or DEFLATE-compressed. ZIP64 and multi-disk archives are unsupported.

Duplicate entry names, unsafe paths, inconsistent ZIP metadata, corrupt
streams in inspected entries and exceeded limits cause exit code `2`.
The diagnostic goes to stderr and stdout stays empty, including in JSON mode.
Unrelated assets are skipped. A successful inspection cannot establish the
integrity of the entire APK.

## Report an issue or contribute

Search [existing issues](https://github.com/CyrusFu7/APKfit-For-Codex/issues)
and use the [bug or feature template](https://github.com/CyrusFu7/APKfit-For-Codex/issues/new/choose).
Include tool and Python versions, OS, redacted commands, expected and actual
results and the exit code. Reproduce with [synthetic samples](tests/README.md)
when possible. Keep private APKs, signing keys, keystores and personal data
out of reports. See the [contribution guide](CONTRIBUTING.md) and
[Code of Conduct](CODE_OF_CONDUCT.md).

## Development

```bash
git clone https://github.com/CyrusFu7/APKfit-For-Codex.git
cd APKfit-For-Codex
python -m pip install pytest
python -m pytest -q -rs
```

[Test samples](tests/README.md) are generated locally. To run the portable
suite without private APKs, use `python -m pytest -q -m "not real_apk"`.
The full run reports missing local builds as skipped.

Python 3.10+, standard library only; tests use `pytest`. See
[CONTRIBUTING.md](CONTRIBUTING.md).

### Verify a local distribution

Run these Bash commands from the project root in a Python 3.12+ development
environment. Building requires access to the build dependencies.

```bash
python -m pip install "pip>=22.3" build pytest
out="$(mktemp -d)"
python -m build --outdir "$out"
python scripts/check_dist.py "$out"
```

This runs the portable tests from the source archive and checks the wheel,
source archive, local and editable installs in four clean environments.
The CLI and package version come from `src/apkfit/__init__.py`. Before a
release, pass `--tag vX.Y.Z` with the proposed version to the check script.
CI also checks tag pushes. These commands leave publication to the maintainer.

## License

MIT — see [LICENSE](LICENSE).
