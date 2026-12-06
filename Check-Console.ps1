# Read-only system diagnostics. Run without administrator privileges.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
. (Join-Path $PSScriptRoot 'Console-Text.ps1')
$report = New-Object 'System.Collections.Generic.List[string]'
$sample = '中文显示测试：安装保护已开启。'
$samplePath = Join-Path $PSScriptRoot 'console-sample.txt'
$reportPath = Join-Path $PSScriptRoot 'console-diagnostic.txt'
$utf8 = [System.Text.UTF8Encoding]::new($true)
$report.Add('InstallGuard console diagnostic / V1.0.0')
$report.Add(('OS version: ' + [Environment]::OSVersion.Version))
$report.Add(('PowerShell: ' + $PSVersionTable.PSVersion))
$report.Add(('UI culture: ' + [Globalization.CultureInfo]::CurrentUICulture.Name))
$report.Add(('System default encoding: ' + [Text.Encoding]::Default.CodePage))
$report.Add(('Managed output encoding: ' + [Console]::OutputEncoding.CodePage))
$report.Add(('Managed output redirected: ' + [Console]::IsOutputRedirected))
$report.Add(('Expected sample code points: ' + (($sample.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join ' ')))
$rc = 0
try {
    [IO.File]::WriteAllText($samplePath, $sample + [Environment]::NewLine, $utf8)
    $report.Add(('Sample file round-trip: ' + ([IO.File]::ReadAllText($samplePath).TrimEnd() -ceq $sample)))
    Initialize-IGConsole
    $h = [IGConsole.Native]::GetStdHandle(-11)
    $mode = [uint32]0
    $attached = [IGConsole.Native]::GetConsoleMode($h, [ref]$mode)
    $report.Add(('Native console attached: ' + $attached))
    $report.Add(('Native input CP: ' + [IGConsole.Native]::GetConsoleCP()))
    $report.Add(('Native output CP: ' + [IGConsole.Native]::GetConsoleOutputCP()))
    if ($attached) {
        $report.Add(('Console font face: ' + [IGConsole.Native]::FontFace($h)))
        $line = $sample + [Environment]::NewLine
        $written = [uint32]0
        $ok = [IGConsole.Native]::WriteConsoleW($h, $line, [uint32]$line.Length, [ref]$written, [IntPtr]::Zero)
        $nativeError = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $report.Add(('WriteConsoleW success: ' + $ok))
        $report.Add(('UTF-16 units written/expected: ' + $written + '/' + $line.Length))
        if (-not $ok) { $report.Add(('WriteConsoleW Win32 error: ' + $nativeError)); $rc = 1 }
    } else { $report.Add('Native display test skipped: stdout is not a console.'); $rc = 1 }
    # Independently exercise the actual helper with redirected stdout.
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $PSHOME 'powershell.exe'
    $helper = Join-Path $PSScriptRoot 'Console-Text.ps1'
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($sample))
    $psi.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $helper + '" -MessageBase64 ' + $payload
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false,$true)
    $proc = [Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(30000)) { $proc.Kill(); throw 'Redirected helper timed out.' }
        $actual = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $match = ($actual.TrimEnd() -ceq $sample)
        $report.Add(('Redirected helper exit: ' + $proc.ExitCode))
        $report.Add(('Redirected UTF-8 exact match: ' + $match))
        if ($stderr) { $report.Add(('Redirected stderr: ' + $stderr)) }
        if (-not $match -or $proc.ExitCode -ne 0) { $rc = 1 }
    } finally { $proc.Dispose() }
} catch {
    $report.Add(('Diagnostic error: ' + $_.Exception.ToString()))
    $rc = 1
} finally {
    [IO.File]::WriteAllLines($reportPath, $report.ToArray(), $utf8)
}
[Console]::WriteLine('Open console-sample.txt in Notepad. Compare it with the Chinese line above.')
exit $rc
