# WinIR Collector 发布、信任与离线验证指南

## 1. 不要把“哈希正确”误当成“发布者可信”

SHA-256 能证明拿到的字节与某个哈希一致，但如果 ZIP 和哈希来自同一个被劫持位置，
攻击者可以同时替换二者。v0.1.3 的发布信任链是：

```text
独立取得的 maintainer SSH 公钥/allowed-signers
  -> 验证 SHA256SUMS.sig 的签名者身份和 winir-release namespace
  -> SHA256SUMS 固定 ZIP、单文件采集器和外部 provenance
  -> release verifier 重算每个 ZIP payload，并核对源 commit/tree/版本
  -> 可选 GitHub OIDC attestation 提供第二条平台侧构建声明
```

发布包内附带的 `release-trust/maintainers.allowed_signers` 便于查看和轮换，但它和 ZIP
来自同一信任域，不能作为首次信任的唯一来源。首次使用前，应通过组织密钥目录、
线下指纹、已认证网站或其他独立通道固定维护者 SSH 公钥。

## 2. 发布物集合

`build/New-WinIRRelease.ps1` 生成且 `SHA256SUMS` 必须精确覆盖三项：

- `WinIR-Collector-v0.1.3.zip`：包含工具、schema、策略、文档和 provenance；
- `WinIR-Collector-v0.1.3.ps1`：可直接部署的单文件采集器；
- `WinIR-Collector-v0.1.3.provenance.json`：与 ZIP 内 provenance 字节一致。

另有：

- `SHA256SUMS`：三项发布物的 SHA-256；
- `SHA256SUMS.sig`：SSH 分离签名，namespace 固定为 `winir-release`；
- Git tag `v0.1.3`：应为 SSH 签名的 annotated tag；
- GitHub workflow attestation：发布流水线运行时使用 OIDC 生成。

验证器拒绝多余/缺失的哈希条目、大小写冲突、路径穿越、异常压缩比、总解压量超限、
未声明 payload、payload 哈希/长度不一致、外部/内嵌文件不一致、dirty 正式发布、版本与
tag 不一致，以及 source commit/tree 格式错误。

## 3. 操作员离线验证

1. 把发布目录和通过独立信任通道取得的 allowed-signers 文件放到离线验证主机。
2. 不要先运行采集脚本。
3. 执行：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Verify-WinIRRelease.ps1" `
  -ReleaseZipPath ".\WinIR-Collector-v0.1.3.zip" `
  -HashManifestPath ".\SHA256SUMS" `
  -SignaturePath ".\SHA256SUMS.sig" `
  -AllowedSignersPath "X:\IndependentTrust\winir.allowed_signers" `
  -SignerIdentity "77007515+TruthNian@users.noreply.github.com" `
  -RequireSshSignature
```

成功输出必须同时包含：

- `Verified: True`；
- `Version: 0.1.3`；
- `DirtyBuild: False`；
- `SignatureVerified: True`；
- 预期的 source commit/tree 与 ZIP SHA-256。

任一字段不符合预期时停止部署。不要用 `-AllowDirtyBuild` 验证正式发布；该参数只用于
开发测试 fixture。

## 4. 维护者构建与签名

正式构建要求工作树干净、版本元数据已是 0.1.3、所有门禁通过：

```powershell
& .\tests\Run-Tests.ps1

Import-Module PSScriptAnalyzer -RequiredVersion 1.24.0 -Force
$findings = @(
  Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\.psscriptanalyzer.psd1
)
if ($findings.Count -gt 0) { throw "Analyzer gate failed" }

& .\build\New-WinIRRelease.ps1 `
  -OutputDirectory .\dist `
  -Version 0.1.3 `
  -SshSigningKeyPath "X:\MaintainerKeys\winir-release" `
  -SshSigningIdentity "77007515+TruthNian@users.noreply.github.com"
```

然后用**不依赖构建输出目录的** allowed-signers 副本执行第 3 节验证。正式 tag：

```powershell
git -c gpg.format=ssh tag -s `
  -u "X:/MaintainerKeys/winir-release" `
  -m "WinIR Collector v0.1.3" v0.1.3

git -c gpg.format=ssh `
  -c gpg.ssh.allowedSignersFile="X:/IndependentTrust/winir.allowed_signers" `
  verify-tag v0.1.3
```

不要在测试、构建或验证脚本中输出私钥内容。CI 使用专用、最小权限的发布密钥；若
密钥需要交互式 passphrase，必须通过受控 agent/签名服务处理，不能把 passphrase
拼到命令行或日志。当前自动流水线要求在受保护的 `winir-release` GitHub Environment
中配置可非交互使用的 `WINIR_RELEASE_SSH_KEY`，并由 required reviewer 批准部署。

## 5. 可重复构建的准确含义

release ZIP 对条目排序并把每项时间固定为 1980-01-01；provenance 的源时间来自 Git
commit，而不是当前时钟。同一源树在同一 Windows/.NET/PowerShell 压缩实现中重复构建，
测试要求 ZIP、单文件采集器和 provenance 哈希相同。

不同 Windows/.NET 压缩实现可能产生不同的合法压缩字节，即使解压后的 payload 完全
相同。因此跨环境审计应首先比较 provenance 中每个 payload 的长度/哈希和嵌入的源
commit/tree；只有在构建镜像和压缩运行时也固定时，才要求 ZIP 自身逐字节相同。

## 6. 密钥轮换与吊销

allowed-signers 每行以 signer identity 开头，后接 SSH 公钥类型与公钥。轮换流程：

1. 通过独立通道发布新公钥和指纹；
2. 在一个过渡版本中同时允许旧/新身份或公钥；
3. 用旧信任链签名该过渡版本，并记录轮换原因；
4. 确认验证方更新后，从仓库和独立信任目录移除旧公钥；
5. 若旧密钥疑似泄露，立即停止使用，撤销尚未验证的发布并重新构建/签名；
6. Git 历史中的旧公钥不是秘密，但不得继续被当前 allowed-signers 接受。

## 7. 采集包回执与发布签名是两条不同链

发布 SSH 签名认证“哪位维护者发布了采集器”。采集回执 CMS 签名认证“哪张案件/组织
证书签署了某次已验证 ZIP 的最终状态”。二者不能互相替代。

采集时可指定：

```powershell
-ReceiptSigningCertificateThumbprint "<SHA1 thumbprint>" `
-ReceiptSigningCertificateStoreLocation CurrentUser
```

验证时应加入案件信任固定值：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Verify-WinIRPackage.ps1" `
  -ZipPath "E:\Evidence\case.zip" `
  -TrustedSignerCertificatePath "X:\CaseTrust\collector-signer.cer" `
  -RequireSignedReceipt `
  -RequirePinnedSigner
```

不要仅因为 Windows 链构建成功就信任任意签名证书；案件流程应固定允许的证书或
thumbprint，并记录证书有效期、用途与轮换。
