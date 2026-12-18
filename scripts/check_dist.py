"""Verify a fresh local build. Run with Python 3.12+, pip >=22.3 and pytest."""

import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
VERSION = runpy.run_path(ROOT / "src/apkfit/__init__.py")["__version__"]
ENV = os.environ.copy()
ENV.pop("PYTHONPATH", None)


def run(*args, cwd, **kwargs):
    return subprocess.run(args, cwd=cwd, env=ENV, check=True, text=True, **kwargs)


def check_contents(sdist, wheel, tmp):
    """Check package and test files before running tests from the sdist."""
    package = {p.relative_to(ROOT / "src").as_posix()
               for p in (ROOT / "src/apkfit").glob("*.py")}
    required = {"conftest.py", "LICENSE", "pyproject.toml", "README.md", "README.zh-CN.md"}
    required.update({"CHANGELOG.md", "MANIFEST.in", "scripts/check_dist.py", "tests/README.md",
                     "CONTRIBUTING.md", "CODE_OF_CONDUCT.md", "docs/getting-started.md"})
    required.update("src/" + name for name in package)
    required.update("tests/" + p.name for p in (ROOT / "tests").glob("*.py"))
    with tarfile.open(sdist) as archive:
        names = set()
        for member in archive:
            if member.isdir():
                continue
            name = Path(member.name).relative_to(f"apkfit-{VERSION}").as_posix()
            if not member.isfile() or name in names:
                raise SystemExit(f"Unexpected source entry: {name}")
            names.add(name)
        if missing := required - names:
            raise SystemExit(f"Missing from source archive: {sorted(missing)}")
        allowed = required | {"PKG-INFO", "setup.cfg"}
        allowed.update("src/apkfit.egg-info/" + name for name in (
            "PKG-INFO", "SOURCES.txt", "dependency_links.txt", "entry_points.txt", "top_level.txt"
        ))
        if extra := names - allowed:
            raise SystemExit(f"Unexpected source files: {sorted(extra)}")
        archive.extractall(tmp, filter="data")

    with ZipFile(wheel) as archive:
        metadata = f"apkfit-{VERSION}.dist-info/"
        expected = package | {metadata + name for name in (
            "METADATA", "WHEEL", "RECORD", "licenses/LICENSE", "entry_points.txt", "top_level.txt"
        )}
        files = archive.namelist()
        if set(files) != expected or len(files) != len(expected):
            raise SystemExit(f"Unexpected or duplicate wheel entries: {sorted(set(files) ^ expected)}")
        if archive.read(metadata + "licenses/LICENSE") != (ROOT / "LICENSE").read_bytes():
            raise SystemExit("Wheel license differs from LICENSE")
        for name in package:
            if archive.read(name) != (ROOT / "src" / name).read_bytes():
                raise SystemExit(f"Wheel differs from source: {name}")


def check_install(tmp, label, *source):
    """Use the outer pip to keep build and test tools out of each environment."""
    print(f"Checking {label}", flush=True)
    env = tmp / label
    run(sys.executable, "-m", "venv", "--without-pip", env, cwd=tmp)
    binary = env / ("Scripts" if os.name == "nt" else "bin")
    python = binary / ("python.exe" if os.name == "nt" else "python")
    cli = binary / ("apkfit.exe" if os.name == "nt" else "apkfit")
    pip = [sys.executable, "-m", "pip", "--python", python]
    run(*pip, "install", "-q", "--no-deps", *source, cwd=tmp)
    run(*pip, "check", cwd=tmp)
    run(python, "-I", "-c", """
from importlib.metadata import distribution
import apkfit, sys
dist = distribution("apkfit")
if dist.version != apkfit.__version__ or dist.version != sys.argv[1] or dist.requires:
    raise SystemExit("Unexpected version or runtime dependencies")
""", VERSION, cwd=tmp)
    if run(cli, "--version", cwd=tmp, capture_output=True).stdout.strip() != VERSION:
        raise SystemExit(f"Wrong CLI version for {label}")
    run(cli, "--help", cwd=tmp, stdout=subprocess.DEVNULL)
    result = run(cli, "--format", "json", "check", "sample.apk", "--api", "31",
                 cwd=tmp, capture_output=True, encoding="utf-8")
    payload = json.loads(result.stdout)
    if payload["package"] != "com.example.demo" or payload["verdict"]["status"] != "compatible":
        raise SystemExit(f"Invalid installed CLI output for {label}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--tag", help="verify the intended tag, e.g. v0.1.0")
    args = parser.parse_args()
    if args.tag is not None and args.tag != f"v{VERSION}":
        parser.error(f"expected tag v{VERSION}, got {args.tag}")
    dist = args.dist.resolve()
    wheel = dist / f"apkfit-{VERSION}-py3-none-any.whl"
    sdist = dist / f"apkfit-{VERSION}.tar.gz"
    artifacts = set(dist.glob("*.whl")) | set(dist.glob("*.tar.gz"))
    if artifacts != {wheel, sdist}:
        parser.error("build one matching wheel and sdist in a fresh directory")
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        check_contents(sdist, wheel, tmp)
        extracted = tmp / f"apkfit-{VERSION}"
        run(sys.executable, "-m", "pytest", "-q", "-m", "not real_apk", cwd=extracted)
        run(sys.executable, "-c",
            "import sys; sys.path.insert(0, 'tests'); from apk_builder import write_apk; "
            "write_apk(sys.argv[1])", tmp / "sample.apk", cwd=extracted)
        check_install(tmp, "wheel", wheel)
        check_install(tmp, "sdist", sdist)
        check_install(tmp, "source", ROOT)
        check_install(tmp, "editable", "-e", ROOT)
    print(f"Verified apkfit {VERSION}")


if __name__ == "__main__":
    main()
