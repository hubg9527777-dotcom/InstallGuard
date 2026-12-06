# Elevated bootstrap. No persistent policy changes; source/release is trusted by the initiating administrator.
param([string]$Mode = '')
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Console-Text.ps1')
$ProgressPreference = 'SilentlyContinue'
$stage = $null
$complete = $false
$lease = $null
function Assert-Plain([string]$path) {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw '不支持链接或重定向路径。' }
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
}
function Copy-Plain([string]$source,[string]$target) {
    Assert-Plain $source
    $inputFile = [IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $outputFile = [IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) } finally { $outputFile.Dispose() }
    } finally { $inputFile.Dispose() }
}
try {
    if ($Mode -notin @('','--uninstall')) { throw '启动参数无效。' }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '请以管理员身份运行。' }
    $release = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release).Release
    if ($release -lt 461808) { throw '需要 .NET Framework 4.7.2 或更高版本。' }
    $parent = [Environment]::GetFolderPath('ProgramFiles')
    Assert-Plain $parent
    $stage = Join-Path $parent ('InstallGuard-Bootstrap-'+[Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $stage) { throw '启动目录已存在，拒绝使用。' }
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $acl.SetOwner($admins)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $identity = [Security.Principal.SecurityIdentifier]::new($sid)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    [void][IO.Directory]::CreateDirectory($stage,$acl)
    Assert-Plain $stage
    $actual = Get-Acl -LiteralPath $stage
    if (-not $actual.AreAccessRulesProtected -or @([IO.Directory]::GetFileSystemEntries($stage)).Count -ne 0 -or $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') { throw '启动目录权限校验失败。' }
    foreach ($rule in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) { throw '启动目录存在非预期访问权限。' }
    }
    # A held exclusive lease distinguishes a live build from abandoned work.
    $lease = [IO.File]::Open((Join-Path $stage 'bootstrap.lock'),[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    [IO.File]::WriteAllText((Join-Path $stage 'bootstrap-owner.txt'),[Security.Principal.WindowsIdentity]::GetCurrent().User.Value,[Text.Encoding]::ASCII)
    foreach ($dir in @('src','assets','bin')) { [void][IO.Directory]::CreateDirectory((Join-Path $stage $dir)) }
    foreach ($name in @('Build-All.bat','build-core.bat','Console-Text.ps1')) { Copy-Plain (Join-Path $PSScriptRoot $name) (Join-Path $stage $name) }
    foreach ($name in @('Auth.cs','ChineseDialog.cs','ClientProgram.cs','Commands.cs','Common.cs','ExtensionInventory.cs','CrxFormat.cs','CrxPackage.cs','Launcher.cs','Maintenance.cs','MsiEntry.cs','MsiRelay.cs','MsiRoute.cs','OwnedPolicy.cs','PipeServer.cs','Policy.cs','Probe.cs','Program.cs','SelfTest.cs','Service.cs','Shared.cs','StartUi.cs','Totp.cs','UiLogic.cs','Unified.cs','UpdateCheck.cs','VersionInfo.cs','admin.manifest','msi-entry.manifest')) {
        Copy-Plain (Join-Path $PSScriptRoot ('src\'+$name)) (Join-Path $stage ('src\'+$name))
    }
    foreach ($name in @('maintenance.ico','protected.ico','warning.ico')) { Copy-Plain (Join-Path $PSScriptRoot ('assets\'+$name)) (Join-Path $stage ('assets\'+$name)) }
    # Rebuild from the protected source snapshot, never run binaries from Downloads/Desktop.
    # Do not route child console output through PowerShell's native-output decoder.
    $buildInfo = New-Object Diagnostics.ProcessStartInfo
    $buildInfo.FileName = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
    $buildInfo.Arguments = '/d /c Build-All.bat'
    $buildInfo.WorkingDirectory = $stage
    $buildInfo.UseShellExecute = $false
    if ($env:IG_GUI_LAUNCH -eq '1') { $buildInfo.CreateNoWindow = $true }
    $buildProc = [Diagnostics.Process]::Start($buildInfo)
    try { $buildProc.WaitForExit(); if ($buildProc.ExitCode -ne 0) { throw '受保护目录构建或自测失败。' } } finally { $buildProc.Dispose() }
    $exe = Join-Path $stage 'bin\IGUnified.exe'
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $exe
    $info.Arguments = $Mode
    $info.WorkingDirectory = Join-Path $stage 'bin'
    $info.UseShellExecute = $false
    $info.EnvironmentVariables['IG_REPORT_DIRECTORY'] = $PSScriptRoot
    $proc = [Diagnostics.Process]::Start($info)
    try { $proc.WaitForExit(); if ($proc.ExitCode -ne 0) { throw '管理窗口未正常结束。' } } finally { $proc.Dispose() }
    $complete = $true
    exit 0
} catch {
    Write-IGMessage ('启动未完成：'+$_.Exception.Message)
    if ($stage) {
        Write-IGMessage ('诊断目录：'+$stage)
        if ($env:IG_GUI_LAUNCH -eq '1') { Write-IGMessage ('IG_GUI_DIAGNOSTIC='+$stage) }
    }
    exit 1
} finally {
    if ($lease) { $lease.Dispose() }
    if ($complete -and $stage) {
        # Workspace contains only our snapshot; do not follow links in cleanup.
        try {
            Assert-Plain $stage
            foreach ($item in Get-ChildItem -LiteralPath $stage -Force -Recurse) { Assert-Plain $item.FullName }
            Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
        } catch { Write-IGMessage ('启动目录未清理，请联系管理员：'+$stage) }
    }
}
