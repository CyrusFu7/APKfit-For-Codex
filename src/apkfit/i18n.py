"""Message strings in English and Chinese.

apkfit defaults to English (the working language of most developers)
and switches everything -- verdicts included -- with ``--lang zh``.
"""

from __future__ import annotations

STRINGS = {
    "en": {
        "installs": "Should install on this phone",
        "wont_install": "Won't install on this phone",
        "installs_over": "Installs over the old version",
        "wont_install_over": "Won't install over the old version",
        "different_apps": "These are two different apps",
        "all_checks_passed": "all checks passed",
        "same_package_version_key": "same package, versionCode not lower, same signing key",
        "needs_newer_android": "needs at least {need}, but this phone is {have}",
        "abi_mismatch": "has native code only for {have}, but this phone needs {need}",
        "manifest_unreadable": "the manifest could not be read (corrupt APK?)",
        "debuggable": "this is a debuggable build (not a release build)",
        "cleartext": "this app allows cleartext (http) network traffic",
        "old_target": "targets {target}, which is old for {phone} -- it may behave oddly",
        "sensitive_perms": "asks for sensitive permissions: {perms}",
        "downgrade": "versionCode goes backwards: {old} -> {new} (Android blocks downgrades)",
        "no_cert": "could not read a signing certificate from one of the APKs, so the signature check was skipped",
        "sig_mismatch": "signed with a different key (certificate SHA-256 differs) -- Android will refuse with 'App not installed'. Uninstall the old version first (your app data will be lost), or rebuild with the original key.",
        "minsdk_rose": "minSdk rose from API {old} to API {new} -- older phones that ran the old version may not run this one",
        "package_mismatch": "old package is {old}, new package is {new}",
        "package": "Package",
        "version": "Version",
        "version_code": "Version code",
        "size": "Size",
        "min_sdk": "Minimum Android",
        "target_sdk": "Target Android",
        "permissions": "Permissions",
        "native_abis": "Native ABIs",
        "certificate": "Signing certificate (SHA-256)",
        "unknown": "unknown",
        "none": "none",
        "verdict": "Verdict",
        "why": "Why",
        "warnings": "Warnings",
    },
    "zh": {
        "installs": "可以在这台手机上安装",
        "wont_install": "无法在这台手机上安装",
        "installs_over": "可以直接覆盖安装到旧版本上",
        "wont_install_over": "无法覆盖安装到旧版本上",
        "different_apps": "这是两个不同的应用",
        "all_checks_passed": "全部检查通过",
        "same_package_version_key": "包名相同、版本号没有倒退、签名一致",
        "needs_newer_android": "最低需要 {need}，但这台手机是 {have}",
        "abi_mismatch": "只带了 {have} 的原生代码，但这台手机需要 {need}",
        "manifest_unreadable": "读不到清单文件（APK 可能损坏？）",
        "debuggable": "这是一个可调试版本（不是正式发布版）",
        "cleartext": "这个应用允许明文（http）网络流量",
        "old_target": "目标版本是 {target}，对 {phone} 来说太旧了，可能会表现异常",
        "sensitive_perms": "申请了敏感权限：{perms}",
        "downgrade": "版本号倒退了：{old} -> {new}（安卓不允许降级安装）",
        "no_cert": "有一个 APK 读不到签名证书，所以跳过了签名检查",
        "sig_mismatch": "签名不一致（证书 SHA-256 不同），安卓会报“应用未安装”。请先卸载旧版本（应用数据会丢失），或者用原来的密钥重新打包。",
        "minsdk_rose": "最低版本从 API {old} 升到了 API {new}，能跑旧版的老手机可能跑不了这个版本",
        "package_mismatch": "旧包名是 {old}，新包名是 {new}",
        "package": "包名",
        "version": "版本名",
        "version_code": "版本号",
        "size": "大小",
        "min_sdk": "最低安卓版本",
        "target_sdk": "目标安卓版本",
        "permissions": "权限",
        "native_abis": "原生架构",
        "certificate": "签名证书（SHA-256）",
        "unknown": "未知",
        "none": "无",
        "verdict": "结论",
        "why": "原因",
        "warnings": "提醒",
    },
}


def get(lang: str) -> dict:
    """Return the string table for ``lang`` ('en' or 'zh')."""
    return STRINGS.get(lang, STRINGS["en"])
