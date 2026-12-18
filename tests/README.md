# APK test samples

Run these commands from the repository root with Python 3.10+ and pytest.

| Command | Coverage |
| --- | --- |
| `python -m pytest -q -rs` | All tests, including reasons for skips |
| `python -m pytest -q -m "not real_apk"` | Portable tests that run without local builds |
| `python -m pytest -q -m real_apk -rs` | Optional integration checks against the author's exact local builds |

A deselected test falls outside the selected group. A skipped test in the
local group means a required APK was absent. Report these separately from
passes and failures. The full suite runs both groups by default.

## Creating a sample

The generators in this directory are part of apkfit and use the repository's
[MIT license](../LICENSE). They construct data locally from source. Tests use
pytest's `tmp_path` directory and require no downloads, Android SDK, keystore
or private key. Keep actual APK files outside the repository.

```python
from apk_builder import write_apk
from apkfit.apk import inspect_apk
from pkcs7_builder import fake_pkcs7


def test_example(tmp_path):
    path = write_apk(tmp_path / "demo.apk", utf8=True, version_name="版本🚀",
                     abis=("x86", "arm64-v8a"), signature=fake_pkcs7())
    assert inspect_apk(path).abis == ["arm64-v8a", "x86"]
```

| Scenario | Source |
| --- | --- |
| UTF-8 and UTF-16 string pools, lengths, truncated manifests | `axml_builder.py`, `test_axml.py` |
| No native code, single and multiple ABIs, API levels, package and version changes | `apk_builder.py`, `test_cli.py` |
| Dummy v1 certificate chains, multiple signers and fingerprint changes | `pkcs7_builder.py`, `test_certs.py` |
| Synthetic v2/v3 signing blocks, multiple signers and damaged ZIP entries | `test_archive.py` |

These miniature archives exercise parsing and verdicts. Library entries
contain placeholder bytes. The certificate records and signatures are
synthetic. Passing tests do not establish that Android can install the
archives or verify a cryptographic signature.

The optional `real_apk` tests retain the paths in `tests/conftest.py` and
the expected fingerprints of the original builds. They skip when those
files are missing. Never substitute generated data for those files.
