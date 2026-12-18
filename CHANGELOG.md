# Changelog

## 0.2.0

- `check` and `compare` return `3` for unknown compatibility. Only a compatible verdict sets `ok` to true. Scripts should handle codes 0, 1, 2 and 3 separately.
- Installation checks account for API-specific target SDK floors and uncertain 32-bit support. Missing information can affect the result. See `verdict.unchecked` for skipped checks.
- Upgrade checks distinguish missing signer evidence from a package mismatch or a version downgrade. Fingerprints do not prove signature validity or key rotation.
- Invalid manifest lengths, inconsistent archives and inputs exceeding the documented metadata limits fail with exit code 2. ZIP64 and multi-disk archives remain unsupported.
- Global language and output options work on either side of the command. JSON output uses UTF-8.
- The source archive includes generated test helpers. CI checks the installed CLI, artifact contents and version consistency.

### Upgrading

Install in a fresh environment and update CI gates to handle unknown results. Check the
[command reference](README.md) before using scripts written for v0.1.0. To roll back,
install the v0.1.0 source archive in a separate environment. That version lacks
the current input limits and may treat incomplete evidence as success.
