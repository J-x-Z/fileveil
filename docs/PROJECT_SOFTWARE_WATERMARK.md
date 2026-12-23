<!-- SPDX-License-Identifier: MPL-2.0 -->
# 项目持续签名与软件水印

以下命令面向当前开发版 CLI。GUI 的 Projects 提供项目配置与注册表，Lab 提供软件水印和二进制取证入口。所有验证结论以 JSON 报告的具体范围为准。

新工作区优先提供中英文文案。其余七种界面语言中的部分新术语回退英文，技术报告字段保留协议原值。

## 项目登记与增量续签

Registry 默认策略为 `manifest-only`。Project 的默认文件模式为 `external`，`copy_external_files=false`。原件只读，独立发行目录保存带 Ed25519 签名的清单、证据与版本关联。可执行文件和安装包按完整 SHA-256 登记，平台代码签名受到保护。

公开项目配置可以纳入版本控制。签名私钥、索引和状态独立保存。首次登记指定密钥后，后续同步从私有状态读取绑定。多项目复用身份时，在各项目首次登记中选择同一密钥或系统密钥引用。

在项目目录内运行以下示例。`--source .` 登记当前目录，也可以指定已经存在的构建产物目录。

```sh
mkdir -p ../fileveil-private
fileveil heritage-keygen --output ../fileveil-private/author.key
fileveil project init fileveil.project.json \
  --work-id demo-project --author "作者" --copy-id development \
  --source . --output dist/fileveil-release \
  --key ../fileveil-private/author.key \
  --build-argv-json '["cargo","build","--release"]'
fileveil project sync fileveil.project.json --build --version v1
fileveil project watch fileveil.project.json
fileveil project verify fileveil.project.json
```

`sync --build` 先执行已配置的构建命令，成功后再续签。普通 `sync` 和 `watch` 处理已有文件。Watch 使用元数据探针、防抖和周期性完整哈希检查，默认轮询约 2 秒、完整复查约 15 分钟，并根据实测耗时退避。`--full-rescan` 强制重新读取 SHA-256。配置发生变化时，先用 `project init --update` 显式批准。

增量索引记录新增、修改、删除和可识别的重命名，未变化文件跳过重复处理。连续执行相同输入保持幂等。处理过的副本与原件分开保存，避免反复叠加有损水印。自定义私有状态目录时，各次命令需要传入同一个 `--state-directory`。

初始化会在发行目录的项目命名空间中保留空的 `.lock` 运行时文件，跨私有状态的写入共用该锁。发行是否提交以 `COMMITTED` 和签名验证为准。多个私有状态交错同步，并在写入提交标记前中断时，若另一已授权状态已提交后续版本，将完整复验发行链、原始公钥锚和未提交版本的准确前驱后续接当前链。旧的未提交分支保持未提交，不被改写或冒充历史。未提交元数据损坏、原始公钥锚不同或前驱缺失时继续阻断。

集中登记与批量验证使用 Registry。

```sh
fileveil registry init --author "作者"
fileveil registry add . --name Demo --policy manifest-only \
  --key ../fileveil-private/author.key
fileveil registry list
fileveil registry sync --all
fileveil registry verify --all
```

`asset-watermark`、`compiler-watermark`、`hybrid` 是显式策略。编译器策略需要真实的输入、输出和工具链配置，编译产物验证通过后才进入项目发行清单。移除登记引用保留工程和历史。

## 本地发布与 GitHub Actions

`registry ci` 生成 `fileveil-ci.json` 和调用可复用工作流的 YAML。`--write-directory` 使用新目录，并保护现有文件。下面示例将 `target/release` 作为发行输入。

```sh
fileveil registry ci --name Demo --work-id demo-project --author "作者" \
  --copy-id release --artifacts target/release --output fileveil-release \
  --build-argv-json '["cargo","build","--release"]' \
  --test-argv-json '["cargo","test","--locked"]' \
  --engine-ref main --runner ubuntu-latest --write-directory ci-bundle
```

将生成的配置和工作流放入目标仓库对应位置。`engine-ref` 可以选择已核验的提交或标签。生成器输出的本地命令含路径模板，需要填入本机 FileVeil CLI 和脚本路径。

GUI 从选中的注册项目导出实际 `policy`、`rules` 和 `compiler` 配置，并显示当前生成策略。ManifestOnly、资产水印、编译器水印和混合策略的处理范围分别保存在配置中。

Asset/Hybrid 的规则缺省使用共享图片规则，显式 `[]` 保留空规则。编译目标的输入和输出要求仓库相对路径。工具链声明与实际 job 使用的工具分别记录。

本地统一入口使用已有文件密钥，并将持久状态放在工程外。私钥原路径与解析后的路径都需要位于工程、发行输入和输出目录之外。证据输出目录需要尚不存在。

```sh
python /path/to/fileveil/tools/project-ci-local.py \
  --fileveil /path/to/fileveil/target/debug/fileveil \
  --config fileveil-ci.json --key ../fileveil-private/author.key \
  --state-directory ../fileveil-private/ci-state \
  --evidence-directory evidence-v1 --version v1
```

ManifestOnly 和资产策略下，入口复用后处理脚本执行配置中的 build/test，随后同步、验证并导出证据。Compiler/Hybrid 自动串接 Prepare、IRMark、FinalBuild 与 FinalSign，最后将签名历史写回原配置的 `output_directory`。LLVM 与 pass 使用配置中已有的显式路径，也可通过 `--llvm-directory` 和 `--plugin` 覆盖，本地入口不会下载 SDK。

编译中间文件使用 FileVeil 现有忽略的 `work` 目录，完成后清理。本轮最终产物持久保存于私有状态目录旁的 `compiler-artifacts/<edition>/<run>/artifacts`，供后续 Project Verify 和续签读取。默认状态目录位于密钥旁的 `.fileveil-ci-state/<edition>/state`，也可显式指定 `--state-directory`。未指定证据目录时，每轮在状态旁新建 `evidence/<run>`，返回的 receipt 列出实际证据与发行位置。显式 `--evidence-directory` 继续保护已有目录。本地入口在清理中间目录后再次执行 Project Verify，完整性、签名、信任和历史均有效后才返回成功。已被项目清单引用的最终产物需继续保留。

相同编译输入、资产、身份、版本及时间请求命中私有已验证缓存时，复用原来的最终字节与持久来源目录。入口仍重新准备输入并核对摘要，复验既有签名后导出新的证据包。`compiler_cache_hit` 标明此次复用，避免随机水印 nonce 使同版本重复运行产生不同发布内容。缓存产物发生变化时拒绝复用。

独立调用底层 `project-postprocess.py` 时，`--after-build` 接收已完成的构建产物，`--build-context` 记录独立上游 job 的观测范围。Compiler/Hybrid 还需要 `--compiler-context`，用于核对已标记产物与构建记录。

GitHub Actions 使用 `FILEVEIL_SIGNING_KEY_BASE64` Secret 保存整个 FileVeil 私钥文件的 Base64 编码。工作流仅接受 Linux、macOS、Windows 的临时托管 runner。ManifestOnly/Asset 使用独立的 Build 和 FinalSign 两个 job。Compiler/Hybrid 的四阶段流程已经在三平台实际执行，Linux 和 macOS 的记录来自 run 43652428388，Windows 来自 run 43654901466。三平台发行 fixture 的证据及提供资产另经独立 Python/OpenSSL 验证。

| 阶段 | 实际操作 | 签名 Secret |
| --- | --- | --- |
| Build | 执行配置的构建命令，生成无标记 LLVM IR 和 baseline，冻结输入及 SHA-256 | 无 |
| IRMark | 从固定来源构建 FileVeil 与 LLVM pass，验证中转输入，对 IR 植入签名水印并复检 | 仅注入 IR 签名步骤 |
| FinalBuild | 在新的独立 job 中编译标记 IR，按显式授权运行 baseline/marked 测试向量，执行配置的测试命令并冻结最终字节 | 无 |
| FinalSign | 字节审计核对最终二进制中的已认证 packet、作品声明、IR 绑定和产物摘要，续接项目历史并签署完整发行清单 | 仅注入最终后处理步骤 |

编译阶段使用固定 LLVM 23.1.5 官方 SDK，并校验下载 SHA-256。签名阶段使用工作流构建的受信 pass，公开配置中的本机 LLVM/plugin 路径只作为声明保留。FinalSign 通过只读结构解析验证产物，构建推导与测试结果保留为上游观测范围。未授权原生执行时，测试向量状态为 `not_assessed`。`--after-build` 配合独立构建结果使用，配置与调用工作流的 `policy` 必须一致。

调用工作流需要 `contents: read` 和 `actions: read`，附加 Release 证据的 job 单独申请 `contents: write`。生成配置中不包含私钥，受 Secret 保护的 job 不执行项目的构建或测试命令。

## 证据与历史恢复

`fileveil-evidence.zip` 包含本轮 generation 的签名清单、证据、提交标记及已生成的副本，还包含完整保留历史的 `manifest.json`、`evidence.json` 和 `COMMITTED` 元数据，以及验证摘要和构建上下文。默认 ManifestOnly 下，原始发行二进制仍由项目自身的发行流程保留。

历史元数据连续性与历史资产字节分别评级。报告中的 `historical_asset_bytes` 为 `not_assessed`，本轮内容按其签名清单复核。`history_assessment_scope` 会区分完整保留链与私有检查点范围。

同一作品继续使用统一 Work ID。CI 以 `SHA256("FileVeil CI edition v1\0" + work_id + "\0" + copy_id + "\0" + platform)` 的前 32 个十六进制字符派生各 edition 的 `project_id`。平台取 `linux`、`darwin`、`win32` 等实际构建记录。不同副本与平台各自续接历史，同一配置与平台的跨标签运行串行处理。

CI 的 `history.zip` 与证据 artifact 默认保留 14 天，build 中转 artifact 保留 1 天。公开历史包只承载已签名的历史元数据，适合独立备份。恢复操作要求目标目录尚不存在，并与配置的发行目录一致。

```sh
python /path/to/fileveil/tools/project-ci-stage.py \
  receive history.zip fileveil-release --history-only
```

恢复后使用相同 Work ID、发行副本 ID、平台和签名身份验证并续签。云端续跑还需要让工作流取得恢复后的历史输入。`history_restore_scope` 记录本轮历史恢复范围，缺失或未恢复的部分需要列为历史缺口。过期、删除或历史索引丢失时，连续性需要已有历史包或外部检查点支撑。原链连续性无法建立时需要阻断续链声明。14 天保留策略提供的是短期恢复窗口。

## 软件水印的四种模式

| 模式 | 实际输入与输出 | 清理与验证范围 |
| --- | --- | --- |
| `source` | 输出前缀与 C/C++ 原文逐字节一致，源码副本另含独立 CRT helper、初始化器和原生数据区 | 正确密钥解出 challenge 后重生成完整副本，字节一致且原前缀摘要匹配签名时恢复原文 |
| `ir` | 对显式 LLVM IR 运行本地 pass，输出标记后的 IR | 保留已有 constructor、`llvm.used` 等项，检查规范 IR 恢复摘要及其签名绑定 |
| `compiler` | C/C++ 或显式 IR 经 pass 与本机编译器产生新二进制 | 通过签名绑定的无标记源码/IR受控重编，可选运行指定测试向量比较 |
| `structure` | 对支持的无平台签名容器加入已绑定原始摘要的编码 footer，或审计已有数据区 | 已知 footer 可恢复原字节，已知非执行 section 载体可以清理，语义候选保留 |

Pass 实现需要匹配本机平台、架构和 LLVM major。构建产物附有 ABI 元数据。SDK 静态链接 LLVM 或禁用动态插件时，构建器将同一 ModulePass 编译为独立驱动器，报告中的 `pass_execution_kind` 标明实际后端。驱动器使用固定的 Mark、Clean、Inspect 参数，并沿用现有水印协议。Windows 官方 SDK 的独立驱动路径已经通过原生 CI 的植入、构建、执行比较和证据导出。Windows 静态 SDK 的开发环境还需要匹配的 ZLIB、Zstandard 和 CMake 配置，可复用工作流通过 vcpkg 提供这些开发依赖。下面使用 macOS 的 LLVM 路径，输入 `main.c` 应为已有的可构建程序。

```sh
export FILEVEIL_LLVM_DIR=/opt/homebrew/opt/llvm
fileveil software build-plugin tools/software-watermark --output work/llvm-pass
export FILEVEIL_SOFTWARE_PLUGIN="$PWD/work/llvm-pass/FileVeilWatermark.dylib"
fileveil software mark main.c --mode compiler --output marked-app \
  --key ../fileveil-private/author.key --work-id demo-project --copy-id release
fileveil software inspect marked-app
fileveil software verify marked-app --key ../fileveil-private/author.key
fileveil software clean marked-app --mode compiler --reference main.c \
  --output cleaned-app --key ../fileveil-private/author.key
```

Source 输出选择 `.c/.cpp`，IR 输出选择 `.ll`。Source 清理保护后来修改的代码和不完整的标记。平台签名的 section 清理受到保护。`__FILE__`、宏、包含路径和链接设置需要使用一致的受控配方验证。`--allow-execution` 显式允许本地程序执行，`--test-arguments-json` 提供测试向量。默认审计只读取二进制与已知记录。

## 密码学与研究来源

软件声明由 Ed25519 签名，作者、Work ID、副本 ID 等声明使用域分离派生密钥进行 ChaCha20-Poly1305 AEAD 加密。编译器接收公开 pass packet，签名私钥留在 Rust 侧。签名、解密、信任和内容绑定分别报告。Project 外部签名清单进一步绑定最终二进制的完整 SHA-256，并通过 Work ID、发行副本和版本记录建立关联。

CRT 设计直接提炼自 Dalla Preda/Ianni 的公开论文机制。论文利用执行时变量中的模素数余数表示整数，再以中国剩余定理恢复标识。本项目的 Rust/C++ 为独立实现，未复制作者程序代码。完整论文算法复现、动态轨迹选点和深度语义混合属于未验证范围。[Exploiting number theory for dynamic software watermarking](https://link.springer.com/article/10.1007/s11416-023-00489-8)

当前 helper 使用九个互素模数、密钥派生的 witness/challenge、仿射余数运算和原子写入。运行探针实际取得九个余数后执行 CRT 恢复，并检查错误 challenge 对照。静态 carrier 可以复制，CRT 辅助代码也可以被针对性修改或删除。未知水印检测、抵抗任意重写和任意程序语义等价仍属实验范围。签名有效只证明相应声明及摘要通过密码学检查，信任身份另由明确公钥锚决定。

## 已取得的实证范围

- Rust 1.99、LLVM 23 的 `no_std` 导出 `u64` 函数经显式 IR Mark、Clean、重链接为 macOS 原生 dylib，12 个向量在原始、标记、清理版本中一致，原 IR 保持不变，独立 Python 验签与解密通过。这组旧记录未覆盖 Cargo 工程。0.7 的 Cargo companion 流程见下文；生产级 rustc 插件仍未得到验证。
- Rust 1.98.0-nightly 自带 LLVM 22.1.7 的同一夹具另经 LLVM 22.1.8 本机 pass 完成显式 IR 植入、清理与重链接。macOS ARM64 dylib 的相同 12 个边界向量一致，独立验签、解密及实际九残差 CRT 探针通过，错误 challenge 未恢复目标 witness，原源码和 IR 摘要保持不变。
- LLVM 21.1.8 与 23.1.2 各有 24 条矩阵记录，每组包含 12 条 macOS ARM64 原生 baseline/marked/clean 运行和 12 条 x86_64/ARM64 ELF、COFF 交叉对象检查。LLVM 23 另验证了 12 个链接后的 ELF/PE 及 strip。Windows/Linux 在这组矩阵中的范围为交叉产物结构和链接检查。
- 原生 CLI Lab 的 O0/O2/O3/LTO 四条 case 均保留已知载体，strip、重链接和受控清理重建复检通过。四个干净重建对照均未检出该已知载体。实际 CRT 探针运行在由同一 IR 编译的 shared companion 中，最终 EXE 内部探针的直接调用状态为 `not_assessed`。
- 本地 CI 组件验收通过隔离构建传输、跨路径公开历史恢复和 CI Secret 后处理签名，累计验证三个 generation。独立旧版 `verify-evidence.py` 通过两个 generation 的签名检查。这些记录的范围为本地组件流程。
- 本地统一入口已验证 Manifest 的 CMake 构建和四项 CTest，以及 C/C++ 两个编译目标的同版本重复发布。第二次复用相同 generation 与持久来源，分别生成新证据目录，进程退出后的独立 Project Verify 四项状态均有效，八个夹具源文件保持原摘要。

下表来自本地 `work/software-cli-acceptance/20261114T205602/lab-summary.json`。它测量单个夹具的 Clang 构建子进程，四条 case 的标记文件均为 50,456 B，干净重建均为 50,008 B，增加 448 B。

| 优化 | Mark 构建 CPU / 秒 | Clean 构建 CPU / 秒 | Mark 峰值 RSS / MiB |
| --- | --- | --- | --- |
| O0 | 0.15 | 0.14 | 47.09 |
| O2 | 0.18 | 0.18 | 52.17 |
| O3 | 0.17 | 0.16 | 52.42 |
| LTO | 0.19 | 0.18 | 69.47 |

该快照的 CLI SHA-256 为 `b34efd4df17bad172e56fe4fe0d136fce549665b738af7cb6183a99b63b0679a`。这些 case 覆盖指定夹具和测试向量，检测率、误报率、速度及内存对任意工程的推广效果尚未评估。

## MCP 授权范围

`fileveil_software_inspect/detect/verify/compare` 提供受限字节审计，`fileveil_software_clean` 允许显式 `structure` 净化副本。编译器、插件加载配置和程序执行请求受到阻断。Project/Registry 的同步、状态和验证继续使用已有授权目录、读写分离与独立签名密钥 grants，连接本身不会扩大权限。默认处理离线执行。

## 多目标依赖工程验收

`tools/project-acceptance.py` 在全新隔离目录中复制 `tests/fixtures/registry-zlib-project`，构建一个链接真实 ZLIB 依赖的 C/C++ 文件压缩工具工程，包含静态库及两个命令行程序。四项 CTest 通过 Python zlib 进行独立压缩、解压和 CRC 对照，并检查空文件、UTF-8 文本、二进制及损坏输入。运行需要已安装的 CMake、C/C++、Python 和 zlib 开发文件。

```sh
python tools/project-acceptance.py --fileveil target/debug/fileveil \
  --output work/project-registry-acceptance-new
```

验收依次覆盖三个 CI 发行版本、两个 Registry 发行版本、重复同步、唯一重命名、新增、删除、修改、构建失败阻断以及独立 Python/OpenSSL 证据检查。私有测试密钥放在隔离工程之外，继承的 CI Secret 不传入构建；默认策略下，原始源码及发行文件保持原字节。macOS 另外验证两个程序已有的 ad-hoc 代码签名。EFI 和 kernel 文件在此仅作为不透明字节保留对照，不代表启动或内核运行验收。该本地入口与可复用 CI 共享实际后处理器。运行范围、CLI 摘要、耗时及各命令结果写入 `summary.json`，具体平台是否通过以该记录为准。

<a id="aetherlang"></a>

## AetherLang 的签名、加密和副本识别（实验）

在桌面 Lab 的软件水印页选择 Aether 签名包。项目注册表与本地 CI 的编译目标可选择 `aether_source`。未选择编译目标时，项目仍按原策略记录发行物，默认保留原字节。

| 输入 | 可验证的内容 |
| --- | --- |
| `.aeth`、`.ath` | 顶层 `fileveil mark` 在新副本末尾分别添加签名注释 `//` 或 `#`。使用 `software mark --mode aether` 则封装 UTF-8 原件。 |
| `.wasm`、`.adk` | 保留发行字节。前者检查 WebAssembly v1 文件头，后者由 SDK 检查 ADK1 头、绑定布局及摘要，Rust 复核 SHA-256。文件验签不执行模块或 GPU 内核。 |
| `.aqi` | 解析 AQI1 指令、参数及源码映射。无分支且有足够独立门对时，按副本调整同类型、同参数且作用于不同量子位的相邻单量子门顺序。同步移动位置表，复查归一化内容。 |
| 编译器或 IR 模式 | 入口文件和实际生成的 LLVM IR 绑定到同一作品。JSON 报告中的 `advanced.software.aether_receipt` 另签最终文件摘要。链接、签名或 strip 改变文件字节后需重新绑定发行摘要。 |

本机构建支持 [AetherLang 0.3.3](https://github.com/J-x-Z/AetherLang/tree/8fa8005b43c2a0f14ea71e37db7afa6a31da796c) 的标准编译器 `aethc` 和自举编译器 `aethc-native`，也兼容 [0.3.2](https://github.com/J-x-Z/AetherLang/releases/tag/v0.3.2) 的标准编译器。只从可信位置选择 SDK。编译进 FileVeil 的 `crates/fileveil-engine/aether/watermark.aeth` 还负责图片差异实验室的相关性计算。普通 Cargo 构建保留 Rust 计算路径、源码和 WASM 封装、凭证验证。AQI 与 ADK 的结构处理要求原生 `aether` 功能，可通过 `fileveil --json capabilities` 检查 `native_qisa_adk`。

```sh
export FILEVEIL_AETHC=/absolute/path/to/bin/aethc
cargo build --locked --release -p fileveil-cli -p fileveil-gui --features aether
```

`--aethc` 和 `FILEVEIL_AETHC` 指向具体可执行文件，`--llvm-directory` 指向含 `bin/clang` 和 `bin/opt` 的 LLVM 安装目录。报告在 `advanced.software.aether_frontend.compiler` 记录实际前端。自举编译器在 O0 省略目标布局，在优化模式可能写入随机临时路径。FileVeil 在签名前用本机 Clang 补齐布局并统一 IR 模块名，这一步关闭额外优化。更换工具链或优化级别后应从相同源码重新构建并签发凭据。

下面使用预先创建的私钥，所有输出路径都必须是新文件。首次使用可在项目外运行 `fileveil heritage-keygen --json -o /private/owner.key`，将结果中的 `advanced.heritage.public_key` 放进 JSON 数组。接收方通过独立可信渠道取得该数组作为 `keys.json`，每项包含 `key_id` 与 `ed25519_hex`。

```sh
fileveil software mark original.aqi --mode aether --encrypt --key /private/owner.key \
  --work-id demo --copy-id release-A -o archive.fva
fileveil software extract archive.fva --key /private/owner.key -o issued.aqi
fileveil software proof archive.fva --key /private/owner.key -o issued.fvap
fileveil software verify issued.fvap --trusted-keys keys.json --reference issued.aqi
fileveil software verify archive.fva --key /private/owner.key --reference issued.aqi --json
fileveil software clean archive.fva --key /private/owner.key -o recovered.aqi
```

- 对外分享 `issued.aqi` 和 `issued.fvap`。凭证仅绑定发行摘要、种类与身份记录摘要，验证公钥和签名随附。省略对照文件只能检查凭证本身。仅有裸电路不能确认归属。固定公钥确认签署方，签名本身不裁定著作权。
- `.fva` 存放原件。省略 `--encrypt` 时原件公开可读。启用后，FileVeil 从所有者密钥通过分域 HKDF 派生专用密钥，用 [XChaCha20-Poly1305](https://docs.rs/chacha20poly1305/0.11.0/chacha20poly1305/) 和随机 24 字节 nonce 加密，通过 Ed25519 认证封装头与负载摘要。单独备份私钥，丢失后不能解密旧包。已导出的发行文件为明文。
- 单项资产上限为 16 MiB 加 80 字节，AQI 最多 65,536 条指令、2,097,184 字节。原生程序与 IR 的凭证对照遵守普通文件限制。封装范围为文件数据，拒绝资源叉，副本省略普通扩展属性，保留的系统安全标记可能含下载来源。
- MCP 只在授权路径内公开检查，不解密、导出、编译或执行 Aether 输入。验证加密包而未提供密钥只能确认外层。请检查 JSON 的 `result`、`trust` 和 `verification_scope`，退出码 4 包含部分验证或失败。

用本机的 `aethc`、兼容 LLVM 和可信 FileVeil Pass 编译自己控制的源文件。只对可信测试样例附加 `--allow-execution` 才能运行行为对照。可用 `--mode ir` 输出标记 IR。

```sh
fileveil software mark example.aeth --mode compiler --aethc "$FILEVEIL_AETHC" \
  --llvm-directory "$LLVM_DIR" --plugin "$FILEVEIL_PLUGIN" --key /private/owner.key \
  --work-id demo --copy-id release-A -o example --json > build.json
fileveil software proof build.json --key /private/owner.key -o example.fvap
fileveil software verify example.fvap --trusted-keys keys.json --reference example
```

**在 AetherLang 程序中校验资源**

桌面使用「Lab 差异 → 软件水印 → 生成资源校验模块」。也可在可信构建环境运行下面的命令。它拒绝私钥，要求独立取得的受信任公钥、公开凭证以及与其匹配的发行文件。生成器只写入确定的校验代码、长度和 SHA-256 常量，不会把资源、签署者声明或文件路径插入源码。

```sh
fileveil software pin issued.fvap --reference issued.aqi --trusted-keys keys.json -o asset_pin.aeth
```

将生成的 `asset_pin.aeth` 放在调用模块旁。示例中的 `data` 必须是可读、已完整加载的缓冲区，`size` 为整个文件的实际长度。

```text
use asset_pin::fileveil_asset_matches;
fn accept_asset(data:*u8,size:u64)->bool {
    return fileveil_asset_matches(data,size);
}
```

加载器应在校验失败时停止使用该资源，成功后直接使用同一块只读数据，避免再次按路径打开。更新资源后重新签发凭证、生成模块并构建应用。运行时只进行长度和摘要比较，无需 FileVeil 进程、私钥或量子模拟器。此方式依赖可信应用与构建环境，无法防止应用本身被改写，也不代替对输入格式的安全解析。MCP 无权生成模块。

**将资源交给指定接收方（SDK 0.3.3）**

前面的 `.fva` 由作品所有者保存。交付时，先从独立渠道核对签名公钥和接收方证书，再使用带 ML-KEM CMS 支持的 OpenSSL 和 JXZ。下例以已验证的 `issued.aqi` 为输入，单个文件大小须在 1 字节至 16 MiB 之间。

```sh
export JXZ_FILEVEIL=/absolute/path/to/fileveil
export JXZ_OPENSSL=/absolute/path/to/openssl
jxz asset pin issued.aqi --proof issued.fvap --trusted-keys keys.json -o src/asset_pin.aeth
jxz asset seal issued.aqi --recipient device.crt -o issued.cms
```

`--proof` 和 `--trusted-keys` 让 JXZ 调用 FileVeil 验证发行者及精确字节。省略这两项只固定本地摘要。接收方使用 SDK 的 [secure_asset 读取器](https://github.com/J-x-Z/AetherLang/blob/8fa8005b43c2a0f14ea71e37db7afa6a31da796c/docs/SECURITY.md) 解密，由 `asset_pin::asset_matches` 校验通过后才使用同一缓冲区。接收方证书用于 ML-KEM-768 密钥封装，内容使用 AES-256-GCM。FileVeil 公开凭据仍以 Ed25519 签署。接收方不需要作者私钥。

已链接 OpenSSL 3 的 64 位应用可在桌面勾选「加速 SHA-256 校验」，或用下列命令替代上面的 `jxz asset pin`。生成的模块提供 `fileveil_asset_matches` 和 `asset_matches`，在摘要计算失败、长度错误或任一字节不同的情况下返回失败。默认模块沿用 Aether 标准库，无需链接 libcrypto。

```sh
fileveil software pin issued.fvap --reference issued.aqi --trusted-keys keys.json \
  --pin-openssl -o src/asset_pin.aeth
```

**本机实测与限制**（macOS ARM64，LLVM 21.1.8）

每 16 对门承载 4 位，上限 64 位。FileVeil 用固定的四量子位模拟读取顺序信号，Rust 整数算法核对全部 16 个分量。只读取推导出的符号，绝不模拟外部提供的电路。SDK 的 9 个短电路容量都不足，实际走签名路径。8 量子位自建对照电路生成 16 个不同的发行副本，独立检测均能读出。对每块改动两对门序后仍可读出候选编号，16 份变更文件全部未通过整文件验签。这组结果仅覆盖该电路。即使数学上等价，浮点结果仍可能有微小差异。可在安装 `cryptography` 和 `PyNaCl` 的测试环境复验，按设备选择后端。

```sh
python3 tools/software-watermark/aether-check.py --fileveil target/release/fileveil \
  --sdk /absolute/path/to/bin --copies 16 --backends cpu metal vulkan
```

SDK 0.3.3 下此检查还会编译并运行 JXZ 生成的校验模块。可加 `--libcrypto /absolute/path/to/libcrypto.3.dylib` 同时检验 OpenSSL 3 模块。仅运行本机支持的计算后端。

Grover 原生样例在 O0、O2、O3、LTO 下均可复验嵌入记录，去符号后仍能识别。去标记重建后的程序输出一致。标记版仍能观察到函数名与输出字符串。可复制的模拟状态和门序信号无法提供代码保密、防反编译或进程内 Hook 防护。

## 0.7 工程级编译集成

`tools/software-watermark/project-build.py` 为明确选择的 CMake/Cargo 可执行目标提供完整的 baseline → signed companion → marked build → independent detection/decode → strip → clean rebuild → behavior comparison。它复用 Rust 的 Ed25519、ChaCha20Poly1305 和 CRT IR 协议，原源码不作修改。Cargo 使用标准 `cargo rustc --bin` 链接已验证的 companion object；不依赖不稳定的 rustc 插件 ABI，也不将此路径描述为对 Rust 原 IR 的变换。CMake 以配置期 hook 给指定目标添加同一 object。Cargo 的优化与 LTO 通过 profile 传递给整个依赖图，避免仅对末级 crate 设置 LTO 导致缺失 bitcode。

输出必须是与源目录分离的新目录，签名密钥须在源码与输出之外。Cargo 显式复用已有 target。源目录带符号链接、目标名称歧义、超出资源限制、编译失败或行为不一致时安全失败，报告保留 `failed`。外部构建与程序执行仅适用于用户明确选择的本地项目，MCP 不因此获得编译或执行权限。程序执行需 `--allow-execution`；未执行时只能得到部分验证。Windows 的自建后台进程生命周期仍需项目自行管理。

```sh
python tools/software-watermark/project-build.py \
  --build-system cargo --source /path/to/concrete-package \
  --target application --cargo-target-directory /path/to/existing/target \
  --output /path/to/new-evidence --fileveil /path/to/fileveil \
  --llvm-directory /path/to/llvm --plugin /path/to/FileVeilWatermark.dylib \
  --key /private/author.key --work-id example --copy-id release \
  --author Author --version v1 --created-at 2026-11-15 \
  --optimization O2 --strip --allow-execution --test-arguments-json '[[],["10"]]'
```

`--independent-crypto` 增加 Python cryptography 独立验签和解密；默认独立容器提取器只使用 Python 标准库。最终二进制完整字节仍需 `Project Sync` 的外部签名清单绑定。Companion 的签名只绑定其自身规范 IR，不能单独证明其附着的整个程序身份。

本机验收使用隔离副本中的真实多文件 C/C++ CMake 工程（Zlib、静态库、两个可执行目标），以及标准 Cargo 工程（serde_json、库、两个可执行目标）。macOS ARM64、Clang/LLVM 23.1.2、Rust/Cargo 1.99.0 下，两个工程分别完成 O0/O2/O3/ThinLTO。完整证据位于忽略的 `work/software-v07/summary.json`。

| 指标 | 本机实测 |
| --- | --- |
| 已知水印识别 | 16/16 |
| strip 后保留 | 16/16 |
| 干净 baseline 与 clean 误报 | 0/32 |
| 去标记重建后残留 | 0/16 |
| 错误密钥被区分 | 16/16 |
| 程序输出比较 | 192/192 与各自 baseline 相同，共 256 次运行观察 |
| CMake 目标体积增加 | 16,944–33,456 B |
| Cargo 目标体积增加 | 432–16,960 B |
| CMake marked 构建墙钟 | 1.612–1.634 s（含配置） |
| Cargo marked 构建墙钟 | 0.270–1.891 s（共享缓存） |
| marked 程序峰值 RSS | 1.86–2.46 MiB |

构建时间包含共享缓存影响和不同依赖重编，不是随机化性能实验。每个程序的少量短执行受启动开销及 CPU 计时精度影响，不能据此保证固定的运行开销上限。CMake 的两项 CTest、Cargo 的依赖/计算单元测试及独立提取器测试另行通过。

支持等级分项公开在每份软件报告的 `capabilities`。已知 packet 密码学验证与已认证 footer 的精确原字节恢复是 Stable；源码/IR 变换、compiler companion、抵抗主动删除能力保持 Experimental。rustc LLVM 插件明确为 Unsupported，任意语义等价和未知水印检测为 Not Assessed。这里的工程矩阵只取得 macOS ARM64 原生结果，新增 adapter 的 Windows/Linux 原生运行与其他架构不能借用旧流程的 CI 记录宣称完成。

Windows 本地适配器目前不提供 Job Object 进程树隔离。自定义构建或测试命令若在主进程退出后留下后台子进程，需由调用方负责停止。报告的 `process_lifecycle` 和 `background_services` 明确记录该边界；前台程序的测试通过不构成后台进程已终止的证明。
