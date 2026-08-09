# WinIR Collector

> Windows 现场响应与取证分诊采集器。仅用于已获授权的事件响应、证据保全与离线分析。

**语言：** [English](README.md) | **简体中文**

主入口：`Invoke-WinIRCollector.ps1`

当前版本：`0.1.3`

v0.1.3 是一次协议与可靠性升级：新增真实的来源级覆盖账本、统一最终状态、
原子检查点与恢复、同一 VSS 快照内的多文件证据集、NTFS 文件身份与 ADS/ACL
元数据、版本化采集策略、Job Object 子进程树约束、可独立验证的证据包、支持可选
SSH 签名并可在公开发布时生成 GitHub OIDC 证明的可复现发布物，以及不会修改原始 ZIP 的有界离线分析器。详细设计见
[v0.1.3 架构文档](docs/V0.1.3_ARCHITECTURE.md)、
[工程需求矩阵](docs/V0.1.3_REQUIREMENTS.md)和
[发布验证指南](docs/RELEASE_VERIFICATION.md)。[验证记录](docs/V0.1.3_VALIDATION.md)
明确区分 Windows 10 真实管理员 E2E、托管验证与尚未进行真实平台 E2E 的 Windows 版本。

## 下载与安装

如需获取固定且经过复核的版本，请打开 [Releases](../../releases)，下载
名称类似 `WinIR-Collector-vX.Y.Z.zip` 的版本化压缩包。压缩包包含采集脚本和
离线采集所需的文档。自动生成的 **Source code** 压缩包是面向开发者的仓库快照；
普通使用者应优先选择版本化 ZIP。

解压后，从 PowerShell 运行 `Invoke-WinIRCollector.ps1`。将发布物传到取证主机前，
应使用 `tools\Verify-WinIRRelease.ps1` 验证 ZIP 与 `SHA256SUMS`；若该次 Release
明确提供 GitHub Actions 产物证明，联网时还应验证。GitHub 不向个人账户名下的私有仓库
提供 artifact attestation，因此私有 v0.1.3 没有该证明。默认托管发布不需要 SSH 私钥；若维护者选择提供可选 SSH
签名，则应使用独立取得的 allowed-signers 文件验证。来自同一不可信下载位置的哈希
只能发现损坏，不能独立认证发布者。

## 项目状态与开源准备

WinIR Collector 目前是私有的版本化发布，采用
[Apache License 2.0](LICENSE)。仓库仍保持私有，维护者会继续完成未来公开发布所需的准备工作。

- 许可证：[Apache License 2.0](LICENSE)
- 贡献指南：[CONTRIBUTING.md](CONTRIBUTING.md)
- 安全问题报告：[SECURITY.md](SECURITY.md)
- 行为准则：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- 版本记录：[CHANGELOG.md](CHANGELOG.md)
- v0.1.3 发布说明：[docs/V0.1.3_RELEASE_NOTES.md](docs/V0.1.3_RELEASE_NOTES.md)
- 公开发布清单：[docs/OPEN_SOURCE_RELEASE_CHECKLIST.md](docs/OPEN_SOURCE_RELEASE_CHECKLIST.md)
- 公开发布审计：[docs/V0.1.3_PUBLICATION_AUDIT.md](docs/V0.1.3_PUBLICATION_AUDIT.md)
- English documentation：[README.md](README.md)

请勿提交真实案件证据、注册表配置单元、事件日志、内存转储、凭据、个人数据、客户数据或未经脱敏的主机标识符。

该脚本用于 Windows 主机的现场响应和便携式取证分诊。它不内置任何恶意 IP、域名、哈希、文件名、服务名或活动专用落地路径，也不执行查杀、隔离、删除持久化、联网解析或样本运行。

## 设计目标

脚本首先回答四个问题：

1. 哪些证据在主机仍运行时最容易消失？
2. 哪些证据能够解释执行、持久化、下载、登录和横向活动？
3. 在时间和容量有限时，哪些文件值得复制，哪些只需保留元数据？
4. 对没有复制或没有覆盖的内容，分析人员能否看见明确原因？

因此，脚本采用“通用基线 + 外部指标 + 两阶段候选决策 + 不确定性保留”的模型。

## 默认采集

默认采集以下通用证据：

- 初始和最终进程、TCP/UDP、DNS 缓存、会话、模块清单；
- 系统、网络、账户、软件和设备信息；
- 服务、驱动、计划任务、启动项、WMI 永久订阅和组策略；
- 高价值事件日志及精确缺失区间记录；
- SYSTEM、SOFTWARE、用户配置单元和关键持久化注册表位置；
- Prefetch、Amcache、PCA、SRUM、BITS、Jump List、PowerShell 历史；
- Chrome、Edge、Firefox 等浏览器下载与导航证据；
- Windows Defender 状态、排除项、检测历史和支持日志；
- 登录、RDP、SMB、防火墙及横向活动相关证据；
- 下载、桌面、文档、临时目录和公共目录中的近期候选文件。

默认不采集：

- 物理内存、休眠文件、页面文件、完整磁盘镜像、完整 `$MFT`/USN；
- Defender 隔离区中的样本内容；
- 邮箱、完整聊天数据库和令牌类敏感数据；
- 特定威胁活动的固定 IOC 或固定路径；
- 任何远程资源、DNS 查询、端口扫描或互联网请求。

## 平衡机制

### 1. 元数据先行

进程文件、模块和持久化引用先枚举路径、大小、时间、签名、来源和上下文，不立即复制。

### 2. 多信号评分

评分综合考虑：

- 操作人员提供的文件名或哈希指标；
- 指标命中的网络连接及其进程；
- WMI、ServiceDll、Shell 包装服务等持久化上下文；
- 用户可写/异常路径、随机样式名称；
- Microsoft 或第三方有效签名；
- 通信软件运行时、资源目录等高噪声位置。

签名和路径都不是单独的“良性结论”。Microsoft 签名只降权，不会把候选从元数据记录中删除。

### 3. 不确定性预算

候选文件复制预算至少保留一部分给中等分值候选。近期文件和可选通信目录也保留 25% 的非执行型文件份额，防止规则偏差导致文档诱饵、压缩包或其他未知载荷全部被挤掉。

### 4. 可审计决策

重点查看：

- `00_Metadata\file_candidate_decisions.csv`
- `00_Metadata\selection_coverage.csv`
- `00_Metadata\stage_results.csv`
- `00_Metadata\operation_results.csv`
- `00_Metadata\collection_objectives.csv`
- `99_Logs\file_leads.tsv`
- `99_Logs\skipped_artifacts.tsv`
- `99_Logs\collection_errors.tsv`
- `99_Logs\indicator_matches.tsv`
- `99_Logs\evidence_manifest.tsv`

## 运行要求

- 使用 64 位 Windows PowerShell 5.1 或更高版本；
- 使用管理员权限；
- 兼容目标为 64 位 Windows 10 1809/build 17763 或更高版本、Windows 11，
  以及 Windows Server 2019/2022/2025；每项能力仍会独立探测并写入包中；
- v0.1.3 已在 Windows 10 Pro build 19045 完成真实管理员 E2E；GitHub 托管
  Server 2022/2025 已通过测试和只读探针。真实 Windows 11 与 Server 2022 E2E
  计划在发布后补测，Server 2019/2025 暂不声明真实 E2E 已通过；
- 优先输出到 NTFS/exFAT 外置取证盘；
- 先采集、后查杀；不要在采集前重启或运行样本；
- 脚本默认拒绝 UNC、映射驱动器、重解析点路径和系统盘输出。

### 输出盘类型报错

若提示 `OutputDirectory is not on an allowed local evidence drive`，被检查的是
`-OutputDirectory` 所在盘，不是报错行中显示的脚本所在盘。先运行：

```powershell
$p = "E:\ForensicEvidence"
$root = [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($p))
[IO.DriveInfo]::new($root) |
  Format-List Name, DriveType, IsReady, DriveFormat, VolumeLabel
Get-PSDrive -Name $root.TrimEnd('\').TrimEnd(':')
net use
```

只有 `Fixed` 和 `Removable` 被接受。`Network` 通常表示映射共享盘；应先采集到本地/USB 盘，ZIP 校验完成后再转移。

系统盘桌面可以输出，但必须明确接受现场写入污染：

```powershell
-OutputDirectory "$env:USERPROFILE\Desktop\ForensicEvidence" `
-AllowSystemVolumeOutput
```

该模式会自动把有效总预算限制为 2048 MiB、把有效运行期限限制为 60 分钟，并拒绝消息目录采集。只有在没有外置盘且确实需要消息证据时，才显式加入：

```powershell
-AllowHighImpactSystemVolumeCollection
```

高影响覆盖会恢复配置的容量和消息采集能力，同时显著增加系统盘写入、Defender 扫描及时间线噪声。脚本会把配置预算、有效预算和覆盖状态写入元数据。

当输出目录较长时，脚本会自动把内部 staging 文件夹名压缩为 `WF_时间_随机值`，CaseId 和主机名仍完整保存在包名与元数据中。只有输出目录本身已经无法为内部证据路径保留足够空间时才会要求改用更短路径。

FAT/FAT32 U 盘存在 4 GiB 单文件上限。推荐备份 U 盘后格式化为 exFAT 或 NTFS；不能格式化时，可以启用严格限制的低容量模式：

```powershell
-OutputDirectory "D:\ForensicEvidence" `
-MaxTotalMB 3072
```

FAT32 模式只允许 `MaxTotalMB` 为 2048 至 3072 MiB。较小预算可能减少事件日志、注册表或候选文件覆盖，脚本会在摘要、覆盖率表和跳过表中如实记录。敏感消息数据库模式需要至少 5120 MiB，因此不能与 FAT32 模式同时使用。

## 快速开始

标准外接盘采集：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -CaseId "IR-20260803-H01" `
  -LookbackDays 90
```

直接提供一个指标：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -CaseId "IR-20260803-H01" `
  -Indicator "203.0.113.10"
```

提供多个指标时，推荐使用文件：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -CaseId "IR-20260803-H01" `
  -IndicatorFile ".\case-indicators.txt"
```

可选消息投递层：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -CaseId "IR-20260803-H01" `
  -IncludeMessagingArtifacts
```

`IncludeSensitiveMessagingData` 会自动启用 `IncludeMessagingArtifacts`。通用机制、Defender、浏览器和近期投递证据始终先于可选消息数据采集；消息数据只使用这些阶段完成后的剩余预算，不会预先挤占通用证据容量。

## 命令与参数完整参考

### PowerShell 启动参数

推荐的调用结构如下；路径或值中包含空格时必须使用引号。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  <脚本参数>
```

| 启动项 | 含义与用法 |
| --- | --- |
| `powershell.exe` | 启动 Windows PowerShell。采集器要求以 **64 位** Windows PowerShell 5.1 或更高版本运行，并由管理员启动。 |
| `-NoProfile` | 不加载个人 PowerShell 配置文件，减少别名、函数、模块自动加载或个人初始化脚本对采集环境的影响。 |
| `-ExecutionPolicy Bypass` | 仅为这次新启动的 PowerShell 进程临时绕过脚本执行策略；不会永久修改系统执行策略。它不绕过管理员权限、应用控制或安全产品策略。 |
| `-File ".\Invoke-WinIRCollector.ps1"` | 指定采集器入口脚本。该参数之后的内容均传递给采集器本身，例如 `-OutputDirectory`、`-CaseId`。 |

### 采集器参数

#### 输出、标识与资源边界

| 参数 | 类型 / 默认值 / 约束 | 含义与用法 |
| --- | --- | --- |
| `-OutputDirectory <路径>` | `string`；**必填** | 证据输出目录。临时 staging、最终 ZIP 和 `.sha256.txt` 都写入此处。仅接受本地固定盘或可移动盘；拒绝 UNC 路径、映射网络盘、光盘及重解析点路径。优先使用外接 NTFS/exFAT 取证盘，例如 `"E:\ForensicEvidence"`。脚本要求可用空间至少为 `MaxTotalMB × 2 + 256 MiB`，以容纳 staging 和 ZIP。若输出位于被检查主机的系统盘，必须同时使用 `-AllowSystemVolumeOutput`。输出路径本身应尽量短（代码限制为最多 120 个字符）。 |
| `-CaseId <标识>` | `string`；默认 `WinIR`；不能为空 | 案件/主机/批次标识，写入包名、元数据和摘要。建议使用 `IR-YYYYMMDD-主机` 一类短且可追溯的值。包名中只保留字母、数字、点、下划线和连字符；其他字符会替换为下划线，且用于文件名的部分最多 40 个字符。示例：`-CaseId "IR-20260803-WEB01"`。 |
| `-LookbackDays <天数>` | `int`；默认 `90`；范围 `1–3650` | 事件日志、近期投递文件和可选消息目录的回溯窗口。缩小该值可降低时间和数据量；增大它会增加覆盖范围与运行时间。示例：`-LookbackDays 30`。 |
| `-MaxFileMB <MiB>` | `int`；默认 `512`；范围 `64–512` | 单个复制证据文件的最大大小。超过该限制的文件不会被复制，会在跳过/线索表中留下路径、大小与原因，供后续定向采集。该值不能超过 512 MiB。示例：`-MaxFileMB 256`。 |
| `-MaxTotalMB <MiB>` | `int`；默认 `6144`；范围 `2048–8192` | **未压缩 staging** 的总预算，而不是最终 ZIP 的保证大小。脚本会预留最终封装空间并记录因预算跳过的项目。FAT/FAT32 输出盘只能使用 `2048–3072` MiB；若输出在系统盘且未使用高影响覆盖，实际预算会被压低到 2048 MiB。示例：`-MaxTotalMB 4096`。 |
| `-MaxRuntimeMinutes <分钟>` | `int`；默认 `120`；范围 `15–480` | 最佳努力的采集时间边界。受控枚举器和本机子进程会在截止时间停止；被阻塞的 Windows 提供程序、文件读取、哈希、ZIP 创建或 ZIP 校验仍可能使实际墙钟时间略超出。系统盘低影响模式会把实际运行边界压低到 60 分钟。示例：`-MaxRuntimeMinutes 90`。 |

#### 配置档、检查点、策略信任与回执签名

| 参数 | 类型 / 默认值 | 含义与用法 |
| --- | --- | --- |
| `-CollectionProfile <Quick|Standard|Deep>` | `string`；默认 `Standard` | 选择版本化的事件、候选枚举及可选采集器计划。Quick 追求低影响；Standard 增加扩展易失执行上下文；Deep 还会请求扩展平台证据和更大的有界发现范围。实际策略文档及哈希会随包保存。 |
| `-ResumeFrom <staging 路径>` | `string`；默认空 | 从明确指定的 WinIR 中断 staging 恢复。脚本先验证配置绑定和已提交证据哈希，删除未提交文件、截断各日志写入尾部，再重新执行被中断阶段。不得把任意目录传给该参数。 |
| `-ReceiptSigningCertificateThumbprint <指纹>` | `string`；默认空 | ZIP 验证完成后，用具有私钥的证书为权威外部 `.receipt.json` 创建分离 CMS 签名。未签名回执仍有完整性绑定，但不能认证操作方。 |
| `-ReceiptSigningCertificateStoreLocation <CurrentUser|LocalMachine>` | `string`；默认 `CurrentUser` | 选择回执签名证书所在存储区；独立验证时应固定预期证书或指纹。 |
| `-CandidatePolicyPath <路径>` | `string`；默认内置策略 | 使用本地 v1 候选排序策略。自定义策略默认必须提供分离签名并固定签名者。 |
| `-CandidatePolicySignaturePath <路径>` | `string`；默认空 | `-CandidatePolicyPath` 的分离 CMS 签名。 |
| `-TrustedPolicySignerThumbprint <指纹[]>` | `string[]`；默认空 | 自定义候选、敏感数据及事件策略允许的显式证书指纹固定值；仅“签名有效”并不等于可信。 |
| `-TrustedPolicySignerCertificatePath <路径[]>` | `string[]`；默认空 | 用于固定自定义策略签名者的本地证书文件。 |
| `-AllowUnsignedCustomPolicy` | `switch`；默认关闭 | 允许未签名候选策略的应急例外；例外会写入包元数据，不应作为常规流程。 |
| `-SensitiveDataPolicyPath <路径>` | `string`；默认内置策略 | 使用本地 v1 敏感数据策略，按请求层、用户 SID、应用、数据类别和最大回溯期封闭式决策。 |
| `-SensitiveDataPolicySignaturePath <路径>` | `string`；默认空 | `-SensitiveDataPolicyPath` 的分离 CMS 签名。 |
| `-AllowUnsignedSensitiveDataPolicy` | `switch`；默认关闭 | 允许未签名敏感数据策略的已记录应急例外；它不会绕过策略本身的拒绝决定。 |
| `-EventProfilePath <路径>` | `string`；默认内置配置 | 使用本地 v1 事件查询配置；查询 ID、通道、输出名、必需标志、时间窗、尝试与终态覆盖均可机读。 |
| `-EventProfileSignaturePath <路径>` | `string`；默认空 | `-EventProfilePath` 的分离 CMS 签名。 |
| `-AllowUnsignedEventProfile` | `switch`；默认关闭 | 允许未签名事件配置的已记录应急例外。 |

#### 调查指标

| 参数 | 类型 / 默认值 | 含义与用法 |
| --- | --- | --- |
| `-Indicator <值[]>` | `string[]`；默认空数组 | 直接在命令行提供一个或多个调查指标。支持 IP、`IP:端口`、域名、URL、SHA-256、精确文件名和一般文本。所有匹配仅在已采集的**本机证据**中完成；脚本不会解析域名、连接 IP 或发出网络请求。多个值用逗号传入：`-Indicator "203.0.113.10","host.example.invalid","payload.exe"`。 |
| `-IndicatorFile <路径>` | `string`；默认空；别名 `-IocFile` | 本地 TXT 或 CSV 指标文件。TXT 每行一个值，空行忽略，`#` 开头为注释，默认角色为 `watch`。CSV 可使用 `Type,Value,Role,Confidence,Context` 列；支持的类型和角色见下方“指标文件”。示例：`-IndicatorFile ".\case-indicators.csv"`，或 `-IocFile ".\case-indicators.txt"`。 |

#### 可选敏感证据层

| 参数 | 类型 / 默认值 | 含义与用法 |
| --- | --- | --- |
| `-IncludeSensitiveRegistryHives` | `switch`；默认关闭 | 额外导出 `HKLM\SAM` 和 `HKLM\SECURITY` 注册表配置单元。它们可能包含本地账户、LSA 与其他凭据相关材料；仅在案件授权、访问控制和保管方案明确时使用。示例：`-IncludeSensitiveRegistryHives`。 |
| `-IncludeMessagingArtifacts` | `switch`；默认关闭 | 启用受支持通信客户端目录的有限采集层：近期投递候选、日志、配置/元数据和有边界的目录清单。它使用 `LookbackDays`，默认不采集完整消息数据库，避免在不相关案件中扩大隐私范围。示例：`-IncludeMessagingArtifacts`。 |
| `-IncludeSensitiveMessagingData` | `switch`；默认关闭 | 采集所支持通信客户端的选定数据库、LevelDB 状态及敏感通知数据库；其中可能含有私人消息内容、令牌或会话信息。该开关会自动启用 `-IncludeMessagingArtifacts`，要求 `-MaxTotalMB` 至少为 5120 MiB，且不能使用 FAT/FAT32 输出盘。若输出到系统盘，还必须同时使用 `-AllowHighImpactSystemVolumeCollection`。仅在明确授权并有保管措施时使用。 |

#### 采集行为与应急覆盖

| 参数 | 类型 / 默认值 | 含义与用法 |
| --- | --- | --- |
| `-DisableVssFallback` | `switch`；默认关闭（即默认启用 VSS） | 在支持时，多文件数据库证据集会固定到同一个临时 VSS 快照；普通共享读取和 ESE 复制因锁定失败的单文件也可使用 VSS。包中记录快照 ID 与一致性模式，且封装前必须删除脚本创建的全部快照。传入此开关会禁用这些路径。 |
| `-KeepStaging` | `switch`；默认关闭 | 成功生成并验证 ZIP 后，默认会清理 staging；传入该开关可保留解包前的工作目录，位置为 `<OutputDirectory>\.WinIRCollector_Staging\...`，方便逐文件复核或排障。采集/封装失败时 staging 通常也会自动保留。示例：`-KeepStaging`。 |
| `-AllowSystemVolumeOutput` | `switch`；默认关闭 | 明确允许把 staging 和输出包写到正在检查的 Windows 系统卷（通常为 C:）。这是应急选项：未同时使用高影响覆盖时，脚本进入低影响模式，实际总预算最多 2048 MiB、实际运行边界最多 60 分钟，并拒绝消息证据层。示例：`-OutputDirectory "$env:USERPROFILE\Desktop\ForensicEvidence" -AllowSystemVolumeOutput`。 |
| `-AllowHighImpactSystemVolumeCollection` | `switch`；默认关闭 | 仅在输出位于系统卷时有意义。它解除低影响模式对容量、运行时间和消息采集的压低，恢复你指定的 `MaxTotalMB` 与 `MaxRuntimeMinutes`。代价是更多系统盘写入、时间线噪声、Defender 扫描与对现场的影响；仅在没有外置盘且已获明确授权时使用。必须与 `-AllowSystemVolumeOutput` 搭配。 |

### 关键组合与限制

- `-IncludeSensitiveMessagingData` 会自动启用 `-IncludeMessagingArtifacts`；前者要求 `-MaxTotalMB 5120` 或更高。
- FAT/FAT32 输出盘只允许 `-MaxTotalMB 2048` 至 `3072`，因此不能运行敏感消息数据库模式。优先使用 NTFS 或 exFAT。
- 输出到系统盘时，单独使用 `-AllowSystemVolumeOutput` 会启用低影响限制；若确有消息采集或原始配置的预算需求，才额外使用 `-AllowHighImpactSystemVolumeCollection`。
- `-KeepStaging` 会保留未压缩证据，所需磁盘空间显著增加；传输或长期保存时应优先保管 ZIP、SHA-256 侧车文件和必要日志。
- 包含敏感注册表或通信数据时，务必按案件授权、最小访问、加密存储和证据保管流程处理；不要把证据包上传至公共位置。

### 经授权的敏感证据采集示例

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -CaseId "IR-20260803-H01" `
  -MaxTotalMB 6144 `
  -IndicatorFile ".\case-indicators.csv" `
  -IncludeSensitiveRegistryHives `
  -IncludeSensitiveMessagingData
```

## 指标文件

TXT：每行一个值，空行忽略，`#` 开头为注释。

```text
# Case-provided indicators
203.0.113.10
[2001:db8::1]:443
host.example.invalid
payload.exe
```

CSV：

```csv
Type,Value,Role,Confidence,Context
ip,203.0.113.10,watch,medium,Firewall lead
ip,192.0.2.20,honeypot,high,Defensive sensor address
domain,host.example.invalid,malicious,high,Proxy-confirmed malicious domain
sha256,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,malicious,high,EDR-confirmed hash
file_name,payload.exe,watch,low,Analyst hypothesis
```

支持类型：`ip`、`ip_port`、`domain`、`url`、`sha256`、`file_name`、`text`。指标文件最大 5 MiB、最多 10000 条、单值最大 2048 字符。

`Role` 支持：

- `malicious`：已确认恶意；
- `honeypot`：蜜罐、诱捕或 sinkhole 等防御基础设施；
- `watch`：仅作为调查线索，TXT 和命令行指标默认使用此角色；
- `allowlist`、`benign`：仍记录命中，但不会强制复制关联候选。

`Confidence` 支持 `high`、`medium`、`low`、`unknown`。蜜罐命中会提升关联进程的取证优先级，但远端不会被标记为攻击方基础设施。

自动类型判断将裸 `example.com` 视为域名；如需匹配传统 `.com` 可执行文件，使用完整路径，或在 CSV 中显式设置 `Type=file_name`。

指标仅在本机已有证据中匹配，不解析域名、不连接 IP。没有指标时，通用证据采集仍正常完成。

## 状态语义

- `Completed within configured live-triage limits`：关键阶段在配置边界内完成。
- `COMPLETED_WITH_BOUNDS`：所有通用核心目标完成，但操作人员显式请求的可选敏感数据达到文件数或容量边界；最终 ZIP 仍成功，进程返回码为 0。
- `PARTIAL`：关键阶段失败、关键文件缺失、必收候选未采集、精确日志区间缺失或最终一致性校验失败；如果部分证据包本身验证成功，进程返回码为 2。
- 返回码 3 表示最终封装、包验证或外部回执发布失败；早期采集成功不能覆盖该结果。
- `skipped_artifacts.tsv`：既包含预期边界，也包含需要分析人员补采的项目；必须结合 `MarksPartial`、分类和原因判断。
- `collection_objectives.csv`：直接说明各分析目标是否成功、部分、缺失或超出脚本范围，以及缺失后不能可靠回答的问题。
- `stage_results.csv` 和 `operation_results.csv`：区分整个阶段失败与单一用户/目录失败；一个目录失败不会停止后续目标。
- `12_Defender\defender_cmdlet_coverage.csv`：逐项记录 Defender cmdlet 已采集、服务未运行或意外失败。安装第三方安全软件导致 Defender `0x800106ba` 时不会再误报为关键采集失败。

计划任务的结构化记录和 Task Scheduler 导出的 XML 是主要证据。少数 Windows 受保护任务的原始 `%SystemRoot%\System32\Tasks` 文件即使管理员也可能拒绝读取；只要对应 XML 和结构化动作已保留，该原始文件跳过属于补充证据边界。

候选文件预算只在显式指标或其他 `Required` 候选无法复制时影响完整性。普通签名软件或不确定性保留池中的大文件达到预算，不会再把整个证据包标为 `PARTIAL`。

“未命中指标”不等于“未失陷”。内存驻留、内核级、已覆盖历史或不在输入指标中的活动，仍可能需要内存采集或离线磁盘镜像。

## 输出与校验

脚本生成：

- `CASE_HOST_TIME_NONCE.zip`
- `CASE_HOST_TIME_NONCE.zip.sha256.txt`
- `CASE_HOST_TIME_NONCE.zip.receipt.json`
- `CASE_HOST_TIME_NONCE.zip.receipt.json.sha256.txt`
- 配置回执签名时额外生成分离的 `.receipt.json.p7s`
- 可选保留的 `.WinIRCollector_Staging`

校验：

```powershell
Get-FileHash -Algorithm SHA256 "E:\ForensicEvidence\IR-....zip"
Get-Content "E:\ForensicEvidence\IR-....zip.sha256.txt"
```

随后运行独立协议验证器；若流程要求认证采集回执，应同时配置签名者固定值并加入
`-RequireSignedReceipt -RequirePinnedSigner`：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Verify-WinIRPackage.ps1" `
  -ZipPath "E:\ForensicEvidence\IR-....zip"
```

离线生成时间线、关系、覆盖缺口、STIX 与安全预览；该过程只读打开原始 ZIP，
不会修改或把原始证据解包到分析目录：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Analyze-WinIRPackage.ps1" `
  -ZipPath "E:\ForensicEvidence\IR-....zip" `
  -OutputDirectory "E:\Analysis\IR-host"
```

`00_Metadata\package_file_hashes.tsv` 覆盖 ZIP 内除该目录文件自身之外的所有普通文件。脚本在创建 ZIP 时仍会单独校验该目录条目；外部 `.zip.sha256.txt` 覆盖整个 ZIP，包括目录文件本身。
