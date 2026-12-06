// Launcher.cs - starts a program as SYSTEM inside the requesting user's interactive session.
// Session 0 SYSTEM exemption was measured with PolicyScope=0; interactive launch remains to be tested.
using System;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;

namespace InstallGuard
{
    internal static class Launcher
    {
        const uint MAXIMUM_ALLOWED = 0x02000000;
        const uint TOKEN_ALL_ACCESS = 0xF01FF;
        const int SecurityImpersonation = 2;
        const int TokenPrimary = 1;
        const int TokenSessionId = 12;
        const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct PROCESS_INFORMATION
        {
            public IntPtr hProcess, hThread;
            public int dwProcessId, dwThreadId;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool DuplicateTokenEx(IntPtr existingToken, uint desiredAccess, IntPtr tokenAttributes,
            int impersonationLevel, int tokenType, out IntPtr newToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool SetTokenInformation(IntPtr tokenHandle, int tokenInformationClass,
            ref uint tokenInformation, uint tokenInformationLength);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool CreateProcessAsUser(IntPtr token, string applicationName, StringBuilder commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
            IntPtr environment, string currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInformation);

        [DllImport("userenv.dll", SetLastError = true)]
        static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

        [DllImport("userenv.dll", SetLastError = true)]
        static extern bool DestroyEnvironmentBlock(IntPtr environment);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

        /// <summary>Session id of the process on the other end of the pipe (the user's GUI client).</summary>
        public static bool TryGetClientSession(NamedPipeServerStream pipe, out uint sessionId)
        {
            sessionId = 0;
            uint pid;
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out pid)) return false;
            return ProcessIdToSessionId(pid, out sessionId);
        }

        public static bool StartInSession(string applicationName, string commandLine, string workingDir, uint sessionId, out string error)
        {
            error = null;
            IntPtr hProc = Process.GetCurrentProcess().Handle;
            IntPtr hTok = IntPtr.Zero, hDup = IntPtr.Zero, env = IntPtr.Zero;
            try
            {
                if (!OpenProcessToken(hProc, TOKEN_ALL_ACCESS, out hTok))
                { error = "OpenProcessToken failed: " + Marshal.GetLastWin32Error(); return false; }
                if (!DuplicateTokenEx(hTok, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out hDup))
                { error = "DuplicateTokenEx failed: " + Marshal.GetLastWin32Error(); return false; }

                uint sid = sessionId;
                if (!SetTokenInformation(hDup, TokenSessionId, ref sid, (uint)sizeof_uint))
                { error = "SetTokenInformation(session) failed: " + Marshal.GetLastWin32Error(); return false; }

                if (!CreateEnvironmentBlock(out env, hDup, false))
                { error = "CreateEnvironmentBlock failed: " + Marshal.GetLastWin32Error(); return false; }

                var si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = @"winsta0\default";

                PROCESS_INFORMATION pi;
                if (!CreateProcessAsUser(hDup, applicationName, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false,
                        CREATE_UNICODE_ENVIRONMENT, env, workingDir, ref si, out pi))
                { error = "CreateProcessAsUser failed: " + Marshal.GetLastWin32Error(); return false; }

                CloseHandle(pi.hProcess);
                CloseHandle(pi.hThread);
                return true;
            }
            finally
            {
                if (env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                if (hDup != IntPtr.Zero) CloseHandle(hDup);
                if (hTok != IntPtr.Zero) CloseHandle(hTok);
            }
        }

        const int sizeof_uint = 4;
    }
}
