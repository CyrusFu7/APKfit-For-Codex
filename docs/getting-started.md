# Getting started with apkfit

This guide gets you from zero to your first verdict in five minutes.
No Android SDK, no phone needed for the first run — just Python 3.10+.

## 1. Install

Clone the repository and install from its root in a virtual environment.
If you already have an extracted source archive, start inside it and skip
the first two commands. The activation command below is for Bash.

```bash
git clone https://github.com/CyrusFu7/APKfit-For-Codex.git
cd APKfit-For-Codex
python -m venv .venv
source .venv/bin/activate
python -m pip install .
apkfit --version
apkfit --help
```

For development, use `python -m pip install -e .` to pick up local edits.

### Try it without a private APK

From the checkout, create a temporary sample with dummy data and inspect it.
The commands below use Bash. The sample exercises parsing only. It cannot
be installed on Android.

```bash
sample_dir="$(mktemp -d)"
PYTHONPATH=tests python -c 'from apk_builder import write_apk; import sys; write_apk(sys.argv[1])' "$sample_dir/demo.apk"
apkfit info "$sample_dir/demo.apk"
apkfit --format json check "$sample_dir/demo.apk" --api 31
```

For your own checks, replace `app.apk` with a local file path. Inspection is
offline. A successful verdict cannot guarantee installation, establish that
an app is safe, or check available storage and device policies.

## 2. Find your phone's API level and ABI

apkfit checks an APK against *your* phone, so it needs two facts:

| Fact | Where to find it |
| --- | --- |
| API level | *Settings → About phone → Android version*. Android 12 = API 31, Android 13 = API 33, Android 14 = API 34. |
| ABI | Check the device specifications or the supported ABI list below. |

If you have ADB, run `adb shell getprop ro.product.cpu.abilist` to see the
device's supported ABIs. A 64-bit ABI alone cannot confirm support for
32-bit apps. If only 32-bit libraries match, apkfit reports `unknown`
unless another check blocks installation.

## 3. Check an APK

```bash
apkfit check app.apk --api 31 --abi arm64-v8a
```

You get a verdict plus the reasons. Exit code `0` means "should install",
`1` means "won't install", and `3` means apkfit could not confirm — for
example when the manifest has no `minSdk`, or when the APK has native code
but no `--abi` was given.

## 4. Check whether an update installs over the old version

```bash
apkfit compare old.apk new.apk
```

A different package name or a lower `versionCode` blocks an update.
When both package names match and the version code stays the same or
increases, apkfit checks for a single matching certificate fingerprint
per APK. A higher `minSdk` warns that older devices may lose support.

Missing package, version or certificate information can leave the result
unknown. Different or ambiguous fingerprints also need review. Verify
the signing history with the publisher before uninstalling anything.
apkfit cannot verify APK signatures or key rotation.

Run `apkfit info app.apk --format json` to inspect the fingerprints in
`certificate_sha256_by_scheme`. Each list contains signer fingerprints for
one scheme. The single `certificate_sha256` field is a display shortcut.
When `signer_evidence_incomplete` is true, review the signing records even
if the displayed fingerprints match. For signature verification with the
Android SDK build tools, run `apksigner verify --verbose --print-certs app.apk`.

## 5. Chinese output

```bash
apkfit check app.apk --api 31 --lang zh
```

## 6. Use it in CI

For machine-readable output, run `apkfit --format json check app.apk --api 35 --lang zh`.
The options work on either side of the command. Read stdout as UTF-8 JSON
for exit codes 0, 1 and 3. For exit code 2, read stderr and skip JSON
parsing. Keep stderr separate when redirecting to a file.

With both builds available, use the exit code to gate a release.
Only `0` passes. Code `1` indicates a failed check, `2` a usage or file
error, and `3` an unknown result that needs a human look.

In JSON, both `check` and `compare` add `verdict.status` with the value
`compatible` (0), `incompatible` (1) or `unknown` (3). Only `compatible`
sets `verdict.ok` to `true`. A file error produces no verdict. A `check`
verdict also carries an `unchecked` list: items apkfit could not check,
such as a missing `targetSdk` below API 34 or an APK with no native code, are listed
there instead of being called "all checks passed".

```yaml
- run: apkfit check build/app.apk --api 31 --abi arm64-v8a
- run: apkfit compare previous.apk build/app.apk --format json
```

## 7. What if apkfit says "unknown"?

- **Signing certificate: unknown** — the APK is unsigned or its
  signature could not be read. Unsigned APKs cannot be installed on a
  normal phone anyway.
- **Minimum Android: unknown** — the manifest is missing the SDK info.
  Expect `unknown` unless a known blocker already rules out installation.
- **ABI: unknown** — the APK has native code but no `--abi` was given,
  or the phone ABI is one apkfit has no compatibility data for (like
  `riscv64`). Give `--abi` and retry.
- **Target Android unknown** — on API 34 or later, a missing or unreadable
  `targetSdk` prevents apkfit from checking the install floor. Expect
  `unknown` (exit 3) unless another check already rules out installation.
  On earlier versions, the missing value appears under "Not checked".

## Next steps

- Read the full command reference in [README.md](../README.md).
- Found a bug? See [CONTRIBUTING.md](../CONTRIBUTING.md).
