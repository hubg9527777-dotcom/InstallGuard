# Read-only compatibility inventory. No policy is applied by this script.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Console-Text.ps1')
$ProgressPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '请以管理员身份运行商城兼容性检查。' }
    $out = Join-Path ([Environment]::GetFolderPath('Desktop')) ('InstallGuard-商城兼容性报告-'+[Guid]::NewGuid().ToString('N')+'.txt')
    Import-Module (Join-Path $PSHOME 'Modules\Appx\Appx.psd1') -ErrorAction Stop
    Import-Module (Join-Path $PSHOME 'Modules\Dism\Dism.psd1') -ErrorAction Stop
    $packages = @(Appx\Get-AppxPackage -AllUsers -PackageTypeFilter Main,Framework,Resource,Bundle)
    if ($packages.Count -eq 0) { throw '没有取得已安装应用清单。' }
    # Only packages actually registered as Installed qualify for the candidate, not merely staged packages.
    $installed = @($packages | Where-Object { @($_.PackageUserInformation | Where-Object { [string]$_.InstallState -eq 'Installed' }).Count -gt 0 })
    $identities = @($installed | Where-Object { $_.Name -and $_.Publisher } | Select-Object Name,Publisher -Unique | Sort-Object Name,Publisher)
    foreach ($entry in $identities) {
        if ($entry.Name -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$' -or $entry.Publisher -match '[*?\x00-\x1f]') { throw '应用包身份异常，未生成审核策略。' }
    }
    if ($identities.Count -eq 0) { throw '没有取得有效的应用身份。' }
    $provisioned = @(Dism\Get-AppxProvisionedPackage -Online)
    $missing = @($provisioned | Where-Object { $_.DisplayName -and $_.DisplayName -notin $identities.Name })
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('InstallGuard V1.0.0 - 微软商城兼容性检查（只读）')
    $lines.Add('本检查不会启用、停止或修改任何安装保护。')
    $lines.Add(('当前已安装应用身份数量：{0}' -f $identities.Count))
    $lines.Add(('系统预配应用数量：{0}；未匹配身份数量：{1}' -f $provisioned.Count,$missing.Count))
    try {
        Import-Module (Join-Path $PSHOME 'Modules\AppLocker\AppLocker.psd1') -ErrorAction Stop
        [xml]$policy = Get-AppLockerPolicy -Effective -Xml
        $appx = @($policy.AppLockerPolicy.RuleCollection | Where-Object { $_.Type -eq 'Appx' })
        if ($appx.Count -eq 0) { $lines.Add('当前 Appx 规则：未配置。') }
        else {
            foreach ($collection in $appx) {
                $lines.Add(('当前 Appx 规则模式：{0}；规则数：{1}' -f $collection.EnforcementMode,@($collection.SelectNodes('FilePublisherRule')).Count))
                $all = @($collection.SelectNodes('FilePublisherRule[@Action="Allow"]/Conditions/FilePublisherCondition[@PublisherName="*" and @ProductName="*" and @BinaryName="*"]'))
                if ($all.Count -gt 0) { $lines.Add('发现允许所有签名应用的规则，商城新应用可能不受限制。') }
            }
        }
    } catch { $lines.Add('无法读取当前有效策略。请保留报告，不要手动修改系统规则。') }
    $lines.Add(''); $lines.Add('已安装应用身份（候选保留清单，允许版本更新不代表保证所有新依赖可用）：')
    foreach ($entry in $identities) { $lines.Add(('{0} | {1}' -f $entry.Name,$entry.Publisher)) }
    $lines.Add(''); $lines.Add('未匹配的系统预配应用（启用限制前必须核对）：')
    foreach ($entry in $missing) { $lines.Add([string]$entry.DisplayName) }
    $lines.Add(''); $lines.Add('结论：这是部署前兼容性资料，不是已生效的商城拦截策略。不要据此直接删除或替换现有 AppLocker 规则。')
    # Generate a standalone candidate collection; NEVER call Set-AppLockerPolicy here.
    # Same identity permits updates AND reinstalls; this is explicitly not scheme 2 enforcement.
    $candidate = [xml]'<AppLockerPolicy Version="1"><RuleCollection Type="Appx" EnforcementMode="AuditOnly" /></AppLockerPolicy>'
    foreach ($entry in $identities) {
        $rule = $candidate.CreateElement('FilePublisherRule')
        $rule.SetAttribute('Id',[Guid]::NewGuid().ToString('D'))
        $rule.SetAttribute('Name',('IG Store candidate '+$entry.Name))
        $rule.SetAttribute('Description','Offline audit candidate; not applied')
        $rule.SetAttribute('UserOrGroupSid','S-1-1-0')
        $rule.SetAttribute('Action','Allow')
        $conditions = $candidate.CreateElement('Conditions')
        $condition = $candidate.CreateElement('FilePublisherCondition')
        $condition.SetAttribute('PublisherName',$entry.Publisher)
        $condition.SetAttribute('ProductName',$entry.Name)
        $condition.SetAttribute('BinaryName','*')
        $range = $candidate.CreateElement('BinaryVersionRange'); $range.SetAttribute('LowSection','*'); $range.SetAttribute('HighSection','*')
        [void]$condition.AppendChild($range); [void]$conditions.AppendChild($condition); [void]$rule.AppendChild($conditions)
        [void]$candidate.DocumentElement.SelectSingleNode('RuleCollection').AppendChild($rule)
    }
    $candidatePath = [IO.Path]::ChangeExtension($out,'.candidate.xml')
    $candidateStream = [IO.File]::Open($candidatePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try { $candidate.Save($candidateStream) } finally { $candidateStream.Dispose() }
    $lines.Add(('审核候选文件（未应用）：'+$candidatePath))
    $lines.Add('同一包身份的版本更新和卸载后重装均可能匹配该规则；跨用户安装也可能匹配。不得作为方案二的正式策略使用。')
    $lines.Add('不得使用此独立 Appx 文件覆盖当前完整策略。实际审核和强制执行必须在虚拟机中验证，并具备回滚。')
    $stream = [IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try {
        $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true))
        try { foreach ($line in $lines) { $writer.WriteLine($line) } } finally { $writer.Dispose() }
    } finally { $stream.Dispose() }
    Write-IGMessage ('检查完成，报告：'+$out)
    exit 0
} catch {
    Write-IGMessage '商城兼容性检查未完成。请确认管理员权限及 Windows 应用管理组件可用。'
    exit 1
}
