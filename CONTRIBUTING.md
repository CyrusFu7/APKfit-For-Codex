# Contributing to apkfit

Thanks for helping! apkfit is a small project on purpose — please keep it
that way.

## How to contribute

1. Fork the repo and create a branch for your change.
2. Keep the code simple and readable. apkfit is also a learning project
   for a Grade 9 student, so prefer clear code over clever code, and add a
   brief comment (Chinese is fine) where a step is non-obvious.
3. **Standard library only.** No new dependencies — apkfit must stay
   installable with nothing but Python 3.10+.
4. Add or update tests for anything that changes behavior.
5. Run the tests before opening a pull request:

   ```bash
   python -m pytest -q
   ```

6. Update the README (both `README.md` and `README.zh-CN.md`) when a
   user-visible behavior changes. Example output in the docs must come
   from a real CLI run — never invent output.

## Reporting bugs

Open an issue with:

- the command you ran,
- the APK's facts if you can share them (`apkfit info app.apk` output),
- what you expected vs. what happened.

Please do **not** attach APKs that contain private data, and never share
signing keys or keystores — apkfit only needs certificate fingerprints
(SHA-256), never the key itself.

## Code of conduct

Be kind. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
