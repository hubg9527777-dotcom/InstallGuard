using System;
using System.Diagnostics;
using System.ComponentModel;
static class Probe {
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern uint SetErrorMode(uint mode);
    static int Main(string[] args) {
        SetErrorMode(0x8003);
        if(args.Length==0)return 73;
        if(args.Length!=2||args[0]!="--run")return 2;
        try{using(var p=Process.Start(new ProcessStartInfo(args[1]){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory})){if(!p.WaitForExit(10000)){Console.WriteLine("TIMEOUT");return 3;}Console.WriteLine("STARTED:"+p.ExitCode);return 0;}}
        catch(Win32Exception e){Console.WriteLine("WIN32:"+e.NativeErrorCode);return 0;}
    }
}
