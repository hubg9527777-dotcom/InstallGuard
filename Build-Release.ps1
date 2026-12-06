# Requires Windows PowerShell 5.1, invoked after successful native C# build.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Console-Text.ps1')
$ProgressPreference = 'SilentlyContinue'
Set-Location -LiteralPath $PSScriptRoot
if ((Get-Content -LiteralPath 'bin\release-ready.txt' -Raw).Trim() -ne '1.0.0') { throw '未确认本版本构建成功。' }
$dist = Join-Path $PSScriptRoot 'dist'
[void][IO.Directory]::CreateDirectory($dist)
$stage = Join-Path ([IO.Path]::GetTempPath()) ('InstallGuard-release-' + [Guid]::NewGuid().ToString('N'))
$zip = Join-Path $dist 'InstallGuard-v1.0.0-Windows-x64.zip'
if (Test-Path -LiteralPath $zip) { throw '发布包已存在，请移走旧 ZIP 后重新执行。' }
try {
  [void][IO.Directory]::CreateDirectory($stage)
  foreach ($name in @('Start.bat','Console-Text.ps1','Start-Protected.ps1','Uninstall.bat','Recover.bat','Check-Only.bat','Repair-Existing.bat','Run-InstallGuard.bat','Build-All.bat','build-core.bat','README-CN.txt')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $stage
  }
  foreach ($dir in @('src','assets','bin','BrowserHelper')) { [void][IO.Directory]::CreateDirectory((Join-Path $stage $dir)) }
  foreach ($name in @('Auth.cs','ChineseDialog.cs','ClientProgram.cs','Commands.cs','Common.cs','ExtensionInventory.cs','CrxFormat.cs','CrxPackage.cs','Launcher.cs','Maintenance.cs','MsiEntry.cs','MsiRelay.cs','MsiRoute.cs','OwnedPolicy.cs','PipeServer.cs','Policy.cs','Probe.cs','Program.cs','SelfTest.cs','Service.cs','Shared.cs','StartUi.cs','Totp.cs','UiLogic.cs','Unified.cs','UpdateCheck.cs','VersionInfo.cs','admin.manifest','msi-entry.manifest')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('src\'+$name)) -Destination (Join-Path $stage 'src')
  }
  foreach ($name in @('manifest.json','popup.html','popup.js')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('BrowserHelper\'+$name)) -Destination (Join-Path $stage 'BrowserHelper') }
  foreach ($name in @('protected.ico','maintenance.ico','warning.ico')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('assets\'+$name)) -Destination (Join-Path $stage 'assets') }
  foreach ($name in @('IGUnified.exe','IGMsiEntry.exe','IGProbe.exe','InstallGuard.exe','InstallGuardClient.exe')) {
    $file = Join-Path $PSScriptRoot ('bin\'+$name)
    if ((Get-Item -LiteralPath $file).VersionInfo.FileVersion -ne '1.0.0.0') { throw ('二进制版本不匹配：'+$name) }
    Copy-Item -LiteralPath $file -Destination (Join-Path $stage 'bin')
  }
  $launcher = Join-Path $PSScriptRoot 'bin\Start-InstallGuard.exe'
  if ((Get-Item -LiteralPath $launcher).VersionInfo.FileVersion -ne '1.0.0.0') { throw '启动程序版本不匹配。' }
  Copy-Item -LiteralPath $launcher -Destination (Join-Path $stage 'Start-InstallGuard.exe')
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'bin\release-ready.txt') -Destination (Join-Path $stage 'bin')
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [IO.Compression.ZipFile]::CreateFromDirectory($stage,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
  $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
  [IO.File]::WriteAllText(($zip+'.sha256'),($hash+'  '+[IO.Path]::GetFileName($zip)+"`n"),[Text.Encoding]::ASCII)
  Write-IGMessage ('已生成：'+$zip)
} finally { if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force } }
