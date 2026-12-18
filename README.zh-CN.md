# apkfit

**这个 APK 能装到我的手机上吗？**

apkfit 是一个小巧的离线命令行工具，用大白话回答这个问题——不用先把
文件传到手机上，再对着安卓那句含糊的“应用未安装”干瞪眼。

它只用 Python 标准库读取 APK 的二进制清单和签名证书。不需要 Android
SDK，不需要 `aapt`，也不用上传：你的 APK 永远不会离开自己的电脑。

```text
$ apkfit check MusicSquare-1.0.apk --api 31 --abi arm64-v8a --lang zh

包名: com.muse.musicsquare
版本名: 1.0 (版本号: 1)
大小: 148.7 KB
最低安卓版本: Android 8.0 (API 26)
目标安卓版本: Android 14 (API 34)
权限: android.permission.INTERNET, android.permission.ACCESS_NETWORK_STATE
原生架构: 无
签名证书（SHA-256）: c9e851abbcbc2f6f9522062db416224142159d3e808b5aa0f4af2e65bc0c6658

✅ 结论: 可以在这台手机上安装
  原因:
    - 能检查的项目都通过了
  未检查的项目:
    - 这个 APK 没有原生代码，架构检查不适用
    - 无法确认是否为可调试版本
  提醒:
    - 这个应用允许明文（http）网络流量
```

[English](README.md) · [快速上手](docs/getting-started.md)

## 为什么做 apkfit

如果你用 AI 助手帮你做安卓应用（或者收到别人发来的 APK），一定见过
这个循环：打包 → 传到手机 → “应用未安装” → 没有任何原因。常见原因
其实都很简单，也都能提前查出来：

- APK 要求的安卓版本比手机高（`minSdk` 太高）；
- APK 的原生代码是给别的 CPU 准备的（`arm64-v8a` 还是 `x86`）；
- 新旧版本的证书指纹不同，需要核实是否发生过密钥轮换；
- 新版本的 `versionCode` 反而更低（安卓不允许降级）。

现有的工具要么需要完整的 Android SDK（`apkanalyzer`、`apksigner`），
要么是网站，得先把 APK 上传上去。apkfit 把这些检查打包成一个免费、
离线、无需 SDK 的小工具：大白话结论、能直接用在 CI 里的退出码，
还有中英文输出。

**说清楚范围：** apkfit 不是第一个 APK 检查工具，也不是第一个 APK
对比工具。它的不同之处在于组合——离线、无 SDK、针对“你的手机”给
出大白话结论、能检查两个 APK 能否覆盖安装、支持 JSON 和退出码、
中英文输出——全部装进一个只用标准库的小工具里。

## 安装

**v0.2.0** 对无法确认的结果返回退出码 `3`。升级自动化脚本前请查看[迁移说明](CHANGELOG.md)。

请使用 Python 3.10 或更高版本，在仓库根目录或解压后的源码目录中
激活虚拟环境，执行以下命令。安装完成后，CLI 只依赖 Python 标准库。

```bash
python -m pip install .
apkfit --version
apkfit --help
```

## 用法

### `check` —— 这个 APK 能装到我的手机上吗？

```bash
apkfit check app.apk --api 31 --abi arm64-v8a
```

- `--api` 是手机的安卓 API 级别（31 = Android 12，34 = Android 14）。
  在“设置 → 关于手机 → Android 版本”里可以查到。只接受 1–36。
- `--abi` 是手机的 CPU 架构（现在大部分手机都是 `arm64-v8a`）。不写
  就跳过架构检查。接受的名字有 `arm64-v8a`、`armeabi-v7a`、`armeabi`、
  `x86_64`、`x86` 和 `riscv64`（不区分大小写），其他的都算用法错误。

部分 64 位手机只支持 64 位应用。若匹配的原生库只有 32 位版本，而手机
架构为 64 位，且没有其他明确阻止安装的条件，apkfit 会返回 `unknown`
（退出码 3）。请核对手机支持的 ABI 列表。工具只把直接位于
`lib/<abi>/` 下的 `lib*.so` 文件计为原生库。

| 手机架构 | 可匹配的 APK 架构（64 位手机的 32 位支持需要确认） |
| --- | --- |
| `arm64-v8a` | `arm64-v8a`、`armeabi-v7a`、`armeabi` |
| `x86_64` | `x86_64`、`x86` |
| `armeabi-v7a` | `armeabi-v7a`、`armeabi` |
| `x86` | `x86` |
| `armeabi` | `armeabi` |

`riscv64` 是个真实存在的架构名，但 apkfit 还没有它的兼容数据，
所以用它查会得到 `unknown`，而不是乱猜。工具不会假定设备有厂商提供的跨架构转译功能。

`check` 和 `compare` 一样是三态：`compatible`（退出码 0）、
`incompatible`（退出码 1）或 `unknown`（退出码 3）。`minSdk` 缺失、
带原生代码的 APK 没给 `--abi`、或者架构不认识，结论会是 `unknown`，
而不是一句假的“能装”。没查到的项目（没有原生代码、API 34 以下的设备上 `targetSdk` 未知、
是否可调试/明文流量未知）会单独列在“未检查的项目”里，不会再说
“全部检查通过”。

安卓还会按 `targetSdk` 拦新安装：API 34 拒绝目标版本低于 23 的应用，
API 35 把门槛提高到 24，apkfit 按这两条线判安装失败。
在 API 34 及以上的设备上，如果缺少或读不到 `targetSdk`，且没有其他
明确阻止安装的条件，结论为 `unknown`。更早的
“目标版本太旧”提醒（手机 API 比 `targetSdk` 大 4 以上）只是一句提醒，
4 这个数是 apkfit 自己约定的，不是安卓的规则。

如果装不上，apkfit 会用大白话告诉你原因：

```text
$ apkfit check YunGet-2.7.44-arm64-v8a.apk --api 31 --abi x86

❌ 结论: 无法在这台手机上安装
  原因:
    - 只带了 arm64-v8a 的原生代码，但这台手机需要 x86
  未检查的项目:
    - 无法确认是否为可调试版本
    - 无法确认这个应用是否允许明文（http）流量
  提醒:
    - 申请了敏感权限：android.permission.POST_NOTIFICATIONS、android.permission.CAMERA
```

### `compare` —— 新 APK 能直接覆盖安装到旧版本上吗？

```bash
apkfit compare old.apk new.apk
```

运行 `apkfit compare old.apk new.apk --format json`，通过 `verdict.status`
读取判断结果。只有 `compatible` 对应的 `verdict.ok` 为 `true`。

| 状态 | 退出码 | 含义 |
| --- | --- | --- |
| `compatible` | 0 | 包名相同，`versionCode` 没有倒退，两边各有一个相同的证书指纹，且没有待确认的签名记录。 |
| `incompatible` | 1 | 包名明确不同或 `versionCode` 倒退。即使其他证据缺失，这些条件也优先。 |
| `unknown` | 3 | 缺少必要信息、签名证据不完整、密钥轮换未经验证、指纹不同或存在多个不同的签名者。 |

新版 `minSdk` 提高时会显示提醒。apkfit 只比较提取到的证书指纹，
无法验证 APK 签名或签名密钥轮换。遇到指纹差异时，请先核实签名历史。

以下结论节选自两个证书指纹不同的合成 APK 的实际对比结果。

```text
❓ 结论: 无法确认能否覆盖安装
  原因:
    - 证书指纹不同，apkfit 无法验证签名密钥轮换
```

### `info` —— 一个 APK 的大白话摘要

```bash
apkfit info app.apk
```

打印包名、版本、大小、最低/目标安卓版本、权限、原生架构和签名证书
SHA-256。

## 选项

| 参数 | 作用 |
| --- | --- |
| `--lang en\|zh` | 输出语言（默认 `en`，英语） |
| `--format text\|json` | 人看的文本，或给脚本用的 JSON（默认 `text`） |

```bash
apkfit check app.apk --api 31 --lang zh        # 中文结论
apkfit check app.apk --api 31 --format json     # 给脚本和 CI 用的 JSON
```

`--lang` 和 `--format` 可以放在子命令前或后，同一个选项以最后一次指定的值为准。
例如，`apkfit --lang zh --format json check app.apk --api 35` 输出 UTF-8
编码的 JSON，结论说明使用中文。切换语言时，字段名、状态值和退出码保持不变。
缺失的 SDK 版本和证书指纹显示为 `null`。用法或文件错误返回 `2`，
标准输出为空，诊断写入标准错误。API 级别和 ABI 的校验提示跟随 `--lang`，
argparse 自带的用法说明可能仍显示英文。

## 退出码（给 CI 用）

| 退出码 | 含义 |
| --- | --- |
| `0` | 结论通过（能装 / 兼容） |
| `1` | 结论不通过（装不上 / 不兼容） |
| `2` | 用法或文件错误（文件不存在、不是 APK、AndroidManifest.xml 已损坏……） |
| `3` | 无法确认兼容性（`check` 和 `compare` 都可能出现） |

如果二进制 `AndroidManifest.xml` 文件头声明的长度与清单的实际长度不符，
apkfit 会以退出码 `2` 结束，不输出判断结论。

CI 只应在退出码为 `0` 时放行。原先只处理 `0` 到 `2` 的脚本，
请增加对 `3` 的处理，提示人工核实。

```yaml
- run: apkfit check build/app.apk --api 31 --abi arm64-v8a
- run: apkfit compare previous.apk build/app.apk --format json
```

## apkfit 检查了什么

| 检查项 | 数据来源 |
| --- | --- |
| `minSdk` 对比手机 API 级别 | `AndroidManifest.xml` |
| 原生架构对比手机 ABI（按兼容表判断，不是字符串相等） | `lib/<abi>/lib*.so` 文件 |
| `targetSdk` 低于安装门槛（API 34：23，API 35+：24） | `AndroidManifest.xml` |
| 包名是否相同 / versionCode 是否倒退 / 证书指纹是否匹配 | 清单 + 证书 SHA-256 |
| 无法确认的项：`minSdk` 缺失、带原生代码的 APK 没给 `--abi`、架构不认识 | 清单 / 命令行输入 |
| 提醒：可调试版本、明文流量、过旧的 `targetSdk`、敏感权限 | 清单 |

权限会去重，`uses-permission-sdk-23` / `uses-permission-sdk-m` 声明的
权限也会收集。只有在手机上实际会申请的权限才会提醒：`maxSdkVersion`
低于手机 API 的权限、或者只在 API 23+ 才申请的权限出现在老手机上时，
都不会提醒。敏感权限清单按 Android 16（API 36）更新；存储权限在
API 33 已被 `READ_MEDIA_*` 取代，所以只在 API 32 及以下的手机上提醒。

## 如何理解签名信息

apkfit 在本地对每个已识别签名者的原始 DER 证书字节计算 SHA-256 指纹，
只读取公开信息，无需私钥。

- **v1** 从 `META-INF/*.RSA`、`*.DSA` 或 `*.EC` 的 PKCS#7 数据中，
  按签发者的编码和序列号匹配签名者证书。列表中的第一张证书可能属于签发机构。
- **v2 和 v3** 取每个签名者证书链中的第一张证书，核对证书与签名记录中的公钥，
  并检查 v3 内外两份 SDK 范围是否一致。工具不会针对具体 Android 版本选择签名者。

JSON 中每个 APK 都保留 `certificate_sha256`，按 v3、v2、v1 的顺序选一个指纹展示。
要查看各方案下已识别的全部签名者指纹，请读取 `certificate_sha256_by_scheme`，
每组指纹均已排序并去重。遇到无法解析的 v1 记录、已识别的密钥轮换标记或暂不支持的
v3.1 签名块时，`signer_evidence_incomplete` 为 `true`。该字段为 `false` 也不能证明
签名有效。未签名的 APK 可能有三组空列表。

v2/v3 签名记录结构损坏时，检查会以退出码 `2` 结束。签名证据不完整时，
除非其他条件已明确阻止升级，否则 `compare` 返回 `unknown`。
apkfit 无法验证 APK 内容完整性、签名有效性、证书信任关系或密钥轮换历史。
需要验签时可使用 Android 的 `apksigner verify --verbose --print-certs`。

## APK 读取限制

apkfit 按需读取 ZIP 中央目录、清单和签名信息，无需将整个 APK 载入内存。
大资源文件可以留在压缩包中。为限制读取和解析开销，重复引用的字符串也会计入上限。

| 数据 | 每个 APK 的上限 |
| --- | --- |
| ZIP 中央目录 | 65,534 个条目，16 MiB |
| `AndroidManifest.xml` | 8 MiB |
| 清单字符串池 | 262,144 个字符串，解码后共 8,388,608 个字符 |
| 权限名称 | 合计 1,048,576 个字符 |
| v1 签名文件 | 32 个文件，单个 1 MiB，合计 8 MiB |
| APK 签名块 | 含头部共 16 MiB，每个序列最多 1,024 条记录，合计最多 1,024 个证书 |

清单和 v1 签名条目按压缩前后较大的体积计入上限。这些条目必须未加密，
且使用直接存储或 DEFLATE 压缩。暂不支持 ZIP64 和分卷压缩包。

遇到条目重名、路径不安全、ZIP 元数据不一致、所读取的压缩流损坏或超出上限时，
程序以退出码 `2` 结束。错误信息写入标准错误，标准输出保持为空，JSON 模式也一样。
工具会跳过无关资源，检查成功不能证明整个 APK 完整无损。

## 反馈问题与贡献

请先搜索[已有问题](https://github.com/CyrusFu7/APKfit-For-Codex/issues)，再选择
[问题或功能模板](https://github.com/CyrusFu7/APKfit-For-Codex/issues/new/choose)。
提供工具及 Python 版本、操作系统、脱敏命令、预期与实际结果和退出码。
请用[合成样本](tests/README.md)复现，勿公开私人 APK、私钥、密钥库或个人信息。
提交前请阅读[贡献指南](CONTRIBUTING.md)和[行为准则](CODE_OF_CONDUCT.md)。

## 开发

```bash
git clone https://github.com/CyrusFu7/APKfit-For-Codex.git
cd APKfit-For-Codex
python -m pip install pytest
python -m pytest -q -rs
```

[测试样本](tests/README.md)在本地生成。运行
`python -m pytest -q -m "not real_apk"` 可单独验证无需私人 APK 的场景。
全量测试会将缺少真实 APK 的用例标记为跳过。

Python 3.10+，只用标准库；测试用 `pytest`。见
[CONTRIBUTING.md](CONTRIBUTING.md)。

### 在本地验证安装包

在项目根目录使用 Bash 和 Python 3.12 及以上版本的开发环境执行以下命令。
构建时需要能获取构建依赖。

```bash
python -m pip install "pip>=22.3" build pytest
out="$(mktemp -d)"
python -m build --outdir "$out"
python scripts/check_dist.py "$out"
```

脚本从源码包运行无需私人 APK 的测试，随后在四个独立环境中分别验证
wheel、源码包、本地安装和可编辑安装。包和 CLI 的版本号统一取自
`src/apkfit/__init__.py`。发布前可向验证脚本传入 `--tag vX.Y.Z`，
核对拟用标签。CI 也会在推送标签时核对版本。上述命令不会发布软件包。

## 许可证

MIT 许可证，见 [LICENSE](LICENSE)。
