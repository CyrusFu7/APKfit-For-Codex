# Contributing to apkfit

## Report a problem

Search [existing issues](https://github.com/CyrusFu7/APKfit-For-Codex/issues)
first. If the same issue exists, add any new reproduction details there.
Otherwise choose a [bug or feature template](https://github.com/CyrusFu7/APKfit-For-Codex/issues/new/choose).

For a bug, include `apkfit --version`, Python and OS versions, the command,
expected and actual results, exit code and minimal steps. Redact paths,
package names and identifiers from output. Use [generated samples](tests/README.md)
when possible. Never attach private APKs, signing keys, keystores or user data.

For a feature, describe the task, what current commands lack and the effect
on CLI flags, JSON, dependencies and privacy.

## Send a change

1. Agree on scope with a maintainer. Fork the repository and branch from
   the latest upstream `main`. Keep each PR focused on one change.
2. Add a small failing test for a bug, then fix it. Keep the runtime
   standard-library only on Python 3.10+. Use clear names and short comments.
3. From the root in a virtual environment, run the following commands.

   ```bash
   python -m pip install -e . pytest
   python -m pytest -q -rs --strict-markers
   git diff --check
   ```

4. For packaging changes, also run the [distribution checks](README.md#verify-a-local-distribution).
   Update English and Chinese docs for user-visible changes. Take example
   output from a real CLI run.
5. Submit a PR with the issue link, behavior change, actual test counts and
   compatibility or safety impact. Report skips separately. Maintainers
   review the diff, tests and safety of untrusted inputs before merging
   after CI passes.

Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
