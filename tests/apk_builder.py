"""Small, reproducible parser inputs. All entries are synthetic (MIT)."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo

from axml_builder import ANDROID_NS, ManifestBuilder


def write_apk(
    path: Path, *, package: str = "com.example.demo", version_code: int = 3,
    version_name: str | None = None, sdk: tuple[int, int] | None = (26, 34),
    abis: tuple[str, ...] = (), signature: bytes | None = None, utf8: bool = False,
) -> str:
    """Write a miniature APK under tmp_path. Pass sdk=None to omit uses-sdk."""
    builder = ManifestBuilder(utf8=utf8)
    attrs = [("", "package", package), (ANDROID_NS, "versionCode", version_code)]
    if version_name is not None:
        attrs.append((ANDROID_NS, "versionName", version_name))
    builder.element("manifest", attrs)
    if sdk is not None:
        builder.element("uses-sdk", [
            (ANDROID_NS, "minSdkVersion", sdk[0]),
            (ANDROID_NS, "targetSdkVersion", sdk[1]),
        ])

    # ZipInfo uses a fixed timestamp. The placeholders contain no executable code.
    with ZipFile(path, "w") as apk:
        apk.writestr(ZipInfo("AndroidManifest.xml"), builder.build())
        for abi in abis:
            apk.writestr(ZipInfo(f"lib/{abi}/libdemo.so"), b"placeholder")
        if signature is not None:
            apk.writestr(ZipInfo("META-INF/TEST.RSA"), signature)
    return str(path)
