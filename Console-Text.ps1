param([string]$MessageBase64)
$ProgressPreference = 'SilentlyContinue'
function Initialize-IGConsole {
    if ('IGConsole.Native' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace IGConsole {
    [StructLayout(LayoutKind.Sequential)] public struct Coord { public short X, Y; }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct FontInfo {
        public uint cbSize, nFont;
        public Coord dwFontSize;
        public uint FontFamily, FontWeight;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=32)] public string FaceName;
    }
    public static class Native {
        [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr GetStdHandle(int id);
        [DllImport("kernel32.dll", SetLastError=true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool GetConsoleMode(IntPtr handle, out uint mode);
        [DllImport("kernel32.dll")] public static extern uint GetConsoleCP();
        [DllImport("kernel32.dll")] public static extern uint GetConsoleOutputCP();
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)] [return: MarshalAs(UnmanagedType.Bool)] public static extern bool GetCurrentConsoleFontEx(IntPtr handle, [MarshalAs(UnmanagedType.Bool)] bool maximum, ref FontInfo info);
        [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode, ExactSpelling=true)]
        [return: MarshalAs(UnmanagedType.Bool)] public static extern bool WriteConsoleW(IntPtr handle, string text, uint length, out uint written, IntPtr reserved);
        public static string FontFace(IntPtr handle) {
            FontInfo info = new FontInfo(); info.cbSize = (uint)Marshal.SizeOf(typeof(FontInfo));
            if (!GetCurrentConsoleFontEx(handle, false, ref info)) return "Unavailable (Win32 error " + Marshal.GetLastWin32Error() + ")";
            return info.FaceName;
        }
    }
}
'@
}
function Write-IGMessage([string]$Message) {
    $line = $Message + [Environment]::NewLine
    try {
        Initialize-IGConsole
        $handle = [IGConsole.Native]::GetStdHandle(-11)
        $mode = [uint32]0
        if ([IGConsole.Native]::GetConsoleMode($handle, [ref]$mode)) {
            $written = [uint32]0
            $ok = [IGConsole.Native]::WriteConsoleW($handle, $line, [uint32]$line.Length, [ref]$written, [IntPtr]::Zero)
            if ($ok -and $written -eq $line.Length) { return }
            # Do not duplicate partial output or silently convert it to a legacy code page.
            [Console]::Error.WriteLine('InstallGuard: Unicode console write failed. See README-CN.txt.')
            return
        }
    } catch {
        if (-not [Console]::IsOutputRedirected) {
            [Console]::Error.WriteLine('InstallGuard: Unicode console API unavailable. See README-CN.txt.')
            return
        }
    }
    # Pipes and files are byte streams. Keep them UTF-8; no per-message BOM.
    $bytes = [Text.Encoding]::UTF8.GetBytes($line)
    $stream = [Console]::OpenStandardOutput()
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
}
if ($MessageBase64) {
    Write-IGMessage ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($MessageBase64)))
}
