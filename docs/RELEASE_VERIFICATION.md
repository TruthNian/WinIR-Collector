# WinIR Collector 发布、来源与离线验证指南

## 1. v0.1.3 的默认信任模型

v0.1.3 的 GitHub 托管发布默认不持有共享私钥，也不要求
`WINIR_RELEASE_SSH_KEY`。正式发布链为：

```text
annotated Git tag 与精确 source commit/tree
  -> GitHub Actions 在标签提交上执行确定性构建与离线验证
  -> SHA256SUMS 固定 ZIP、单文件采集器和外部 provenance
  -> 离线验证器重算全部发布物、ZIP payload 和来源身份
  -> 公开仓库发布时，GitHub OIDC artifact attestation 再绑定 workflow 与产物
```

这个模型区分两种结论：

- 离线 `SHA256SUMS` 与验证器证明文件内部一致、来源声明一致且没有被意外修改；
- GitHub OIDC attestation（若该次 Release 明确提供）在 GitHub 信任域内证明产物来自指定仓库、工作流和提交。

从同一下载位置同时取得 ZIP 和哈希，不能独立认证发布者。如果使用场景要求不依赖 GitHub 的
离线发布者身份认证，维护者可以另行启用第 5 节的可选 SSH 签名。

## 2. 默认与可选发布物

`build/New-WinIRRelease.ps1` 的默认无签名输出包含四个文件：

- `WinIR-Collector-v0.1.3.zip`：完整操作员包；
- `WinIR-Collector-v0.1.3.ps1`：可直接部署的自包含单文件采集器；
- `WinIR-Collector-v0.1.3.provenance.json`：与 ZIP 内 provenance 字节一致；
- `SHA256SUMS`：精确覆盖上述三个版本化产物。

若显式传入 `-SshSigningKeyPath` 和 `-SshSigningIdentity`，还会生成可选的
`SHA256SUMS.sig`，namespace 固定为 `winir-release`。Git tag 可以是普通 annotated tag；
维护者也可以在受控本地环境创建 SSH-signed annotated tag。默认 GitHub workflow 接受未签名
annotated tag；若 tag 中存在 SSH 签名，则使用仓库信任目录验证并对无效签名 fail closed。

验证器拒绝多余或缺失的哈希条目、大小写冲突、路径穿越、异常压缩比、总解压量超限、未声明
payload、payload 哈希/长度不一致、外部与嵌入文件不一致、dirty 正式发布、版本/tag 不一致，
以及 source commit/tree 格式错误。

## 3. 默认离线验证

把四个默认发布物放在同一目录。不要先运行采集器，先执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Verify-WinIRRelease.ps1" `
  -ReleaseZipPath ".\WinIR-Collector-v0.1.3.zip" `
  -HashManifestPath ".\SHA256SUMS"
```

成功输出必须至少包含：

- `Verified: True`；
- `Version: 0.1.3`；
- `DirtyBuild: False`；
- `SignatureVerified: False`（默认无签名发布的预期值）；
- 预期的 source commit、source tree、ZIP SHA-256 和条目数。

`SignatureVerified: False` 在默认模式下表示没有执行独立 SSH 身份认证，并不表示哈希或 payload
验证失败。任何其他身份或内容字段不符合预期时都应停止部署。

## 4. GitHub OIDC 产物证明

GitHub 不向个人账户名下的私有仓库提供 artifact attestation，因此私有 v0.1.3
没有 OIDC 证明。发布工作流只在仓库公开时执行证明步骤；跳过证明不会跳过
测试、确定性构建、离线验证、Actions artifact 或 Release 发布。

如果未来某个 Release 的说明明确列出 OIDC 证明，联网并通过 GitHub CLI 登录后可以验证：

```powershell
gh attestation verify ".\WinIR-Collector-vX.Y.Z.zip" `
  --repo "TruthNian/WinIR-Collector"
```

对单文件采集器、外部 provenance 和 `SHA256SUMS` 也可执行同样命令。OIDC 证明是平台侧
来源证明，不替代本地 ZIP payload 验证；推荐先执行第 3 节，再验证 attestation。

## 5. 可选 SSH 发布签名

需要独立离线发布者身份认证时，维护者可以在受控机器构建：

```powershell
& .\build\New-WinIRRelease.ps1 `
  -OutputDirectory .\dist `
  -Version 0.1.3 `
  -SshSigningKeyPath "X:\MaintainerKeys\winir-release" `
  -SshSigningIdentity "maintainer@example.invalid"
```

验证方必须通过与发布下载不同的信任通道取得 allowed-signers 文件，然后执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Verify-WinIRRelease.ps1" `
  -ReleaseZipPath ".\WinIR-Collector-v0.1.3.zip" `
  -HashManifestPath ".\SHA256SUMS" `
  -SignaturePath ".\SHA256SUMS.sig" `
  -AllowedSignersPath "X:\IndependentTrust\winir.allowed_signers" `
  -SignerIdentity "maintainer@example.invalid" `
  -RequireSshSignature
```

此时必须得到 `SignatureVerified: True`。与 ZIP 同源下载的 allowed-signers 副本不能单独建立
首次信任。不要在测试、构建或日志中输出私钥内容；不要把个人登录密钥默认复制到 CI。

可选 SSH-signed tag 示例：

```powershell
git -c gpg.format=ssh tag -s `
  -u "X:/MaintainerKeys/winir-release" `
  -m "WinIR Collector v0.1.3" v0.1.3
```

## 6. 维护者默认构建流程

正式构建要求工作树干净、源码版本为 0.1.3、所有门禁通过：

```powershell
& .\tests\Run-Tests.ps1

Import-Module PSScriptAnalyzer -RequiredVersion 1.24.0 -Force
$findings = @(
  Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\.psscriptanalyzer.psd1
)
if ($findings.Count -gt 0) { throw "Analyzer gate failed" }

& .\build\New-WinIRRelease.ps1 `
  -OutputDirectory .\dist `
  -Version 0.1.3
```

默认发布目录不应出现 `SHA256SUMS.sig`。同一源码树在相同 Windows/.NET/PowerShell 压缩实现中
重复构建时，ZIP、单文件采集器、provenance 和 `SHA256SUMS` 应逐字节一致。

ZIP 条目按路径排序并使用固定的 1980-01-01 时间戳；provenance 的来源时间取自 Git commit，
不是当前时钟。跨 Windows/.NET 压缩实现可能产生不同的合法压缩字节，因此跨环境审计还应比较
每个 payload 的长度/哈希和 source commit/tree。

## 7. 密钥轮换与未来启用

默认 keyless 发布没有需要在多台开发设备间同步的发布私钥。未来启用可选 SSH 身份认证时：

1. 使用专用发布密钥，不复用 GitHub 登录或服务器登录密钥；
2. 独立发布公钥和指纹；
3. 只在受控发布设备或审批后的签名服务中保存私钥；
4. 泄露时停止使用、撤销信任并重新构建/签名受影响版本；
5. 历史公钥可以保留用于审计，但不得继续被当前 allowed-signers 接受。

## 8. 采集回执与发布来源是不同信任链

发布来源证明回答“哪个仓库/工作流或维护者发布了采集器”。采集回执 CMS 签名回答“哪个案件或
组织证书签署了某次已验证证据 ZIP 的最终状态”。二者不能互相替代。需要认证采集回执时仍应使用
`-ReceiptSigningCertificateThumbprint`，并在包验证时固定预期证书或 thumbprint。
