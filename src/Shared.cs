// Shared.cs - compiled into BOTH InstallGuard.exe (service/CLI) and InstallGuardClient.exe (GUI).
// Keep this file free of Windows-service-only dependencies.
using System;
using System.IO;
using System.Collections.Generic;
using System.IO.Pipes;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace InstallGuard
{
    internal static class Wire
    {
        public const string PipeName = "InstallGuardPipe";
    }

    internal sealed class Request
    {
        public string Command;
        public string Arg;
        public string Code; // decoded plain-text code/password
    }

    /// <summary>
    /// Line protocol over the named pipe (UTF-8, one request line, one response line).
    ///   PING
    ///   STATUS
    ///   RUN|&lt;path to .exe/.msi&gt;|&lt;base64(utf8(code))&gt;
    ///   EXT|&lt;extension id&gt;|&lt;base64(utf8(code))&gt;
    /// Response: "OK|message" or "ERR|message".
    /// The code is base64 so a password may contain any character, including '|'.
    /// Windows paths cannot contain '|', so the arg is safe.
    /// </summary>
    internal static class Protocol
    {
        public static string EncodeCode(string code)
        {
            return Convert.ToBase64String(new UTF8Encoding(false).GetBytes(code ?? ""));
        }

        // One bounded UTF-8 message per connection, with a whole-message deadline.
        internal static string ReadBoundedLine(Stream stream,int timeoutMs)
        {
            const int maxBytes=65536;
            var clock=Stopwatch.StartNew(); byte[] block=new byte[1024];
            using(var result=new MemoryStream()){
                while(true){int left=timeoutMs-(int)Math.Min(Int32.MaxValue,clock.ElapsedMilliseconds);
                    if(left<=0)throw new TimeoutException("Message read timed out");
                    var read=stream.ReadAsync(block,0,block.Length);if(!read.Wait(left))throw new TimeoutException("Message read timed out");
                    int count=read.Result;if(count==0)throw new EndOfStreamException("Incomplete message");
                    for(int i=0;i<count;i++){
                        if(block[i]==10)return new UTF8Encoding(false,true).GetString(result.ToArray()).TrimEnd('\r');
                        if(result.Length>=maxBytes)throw new InvalidDataException("Message too large");
                        result.WriteByte(block[i]);
                    }
                }
            }
        }

        internal static void WriteBoundedLine(Stream stream,string line,int timeoutMs)
        {
            if(line==null||line.Length>16384||line.IndexOfAny(new[]{'\r','\n','\0'})>=0)throw new InvalidDataException("Invalid message line");
            byte[] bytes=new UTF8Encoding(false,true).GetBytes(line+"\n");
            var write=stream.WriteAsync(bytes,0,bytes.Length);
            if(!write.Wait(timeoutMs))throw new TimeoutException("Message write timed out");
        }

        public static bool TryParse(string line, out Request req)
        {
            req = null;
            if (string.IsNullOrEmpty(line) || line.Length > 16384) return false;
            line = line.TrimEnd('\r', '\n');
            if(line.IndexOfAny(new char[]{'\r','\n','\0'})>=0)return false;
            int first = line.IndexOf('|');
            if (first < 0)
            {
                req = new Request();
                req.Command = line.Trim().ToUpperInvariant();
                return req.Command == "PING" || req.Command == "STATUS" || req.Command == "MAINTSTATUS" || req.Command == "MAINTEND";
            }
            int last = line.LastIndexOf('|');
            if (last == first || line.IndexOf('|', first + 1) != last) return false; // auth commands need arg AND code
            string code;
            try
            {
                if(line.Length-last-1>2048)return false;
                code = new UTF8Encoding(false,true).GetString(Convert.FromBase64String(line.Substring(last + 1)));
                if(code.Length>512)return false;
            }
            catch (FormatException) { return false; }
            catch (DecoderFallbackException) { return false; }
            req = new Request();
            req.Command = line.Substring(0, first).Trim().ToUpperInvariant();
            req.Arg = line.Substring(first + 1, last - first - 1);
            req.Code = code;
            return (req.Command == "RUN" || req.Command == "RUNHASH" || req.Command == "FILEAUTH" || req.Command == "FILEMAINT" || req.Command == "MAINTSTART" || req.Command == "EXT" || req.Command == "EXTBATCH" || req.Command == "LOCAL") && !string.IsNullOrEmpty(req.Arg) && !string.IsNullOrEmpty(req.Code);
        }

        public static string Ok(string m) { return "OK|" + Clean(m); }
        public static string Err(string m) { return "ERR|" + Clean(m); }
        static string Clean(string m) { string clean=(m ?? "").Replace("\r", " ").Replace("\n", " ").Replace("\0", " "); return clean.Length>2048?clean.Substring(0,2048):clean; }
    }

    internal static class ExtensionBatch
    {
        internal static bool TryParse(string text,bool allowEmpty,out List<string> ids){
            ids=new List<string>();if(text==null||text.Length>12000)return false;
            if(text.Length==0)return allowEmpty;
            var seen=new HashSet<string>(StringComparer.Ordinal);
            foreach(string id in text.Split(';')){
                if(ids.Count>=256||!(ExtId.IsChromium(id)||ExtId.IsFirefox(id))||!seen.Add(id)){ids.Clear();return false;}
                ids.Add(id);
            }return true;
        }
    }
    internal static class ExtId
    {
        static readonly Regex ChromeId = new Regex(@"\A[a-p]{32}\z");

        public static bool IsChromium(string id) { return id != null && ChromeId.IsMatch(id); }
        public static bool IsFirefox(string id)
        {
            Guid guid;
            return id != null && id.Length <= 128 && (Guid.TryParseExact(id,"B",out guid) || Regex.IsMatch(id,@"\A[A-Za-z0-9._-]+@[A-Za-z0-9._-]+\z"));
        }

        /// <summary>
        /// Accepts a raw extension id (Chrome/Edge 32 chars a-p, or Firefox "name@domain"/"{uuid}")
        /// or a Chrome Web Store / Edge Add-ons URL. Returns null if it can't be understood.
        /// </summary>
        public static string Normalize(string input)
        {
            if (input == null) return null;
            input = input.Trim();
            if (input.StartsWith("http", StringComparison.OrdinalIgnoreCase))
            {
                Uri uri;
                if (!Uri.TryCreate(input, UriKind.Absolute, out uri) || uri.Scheme != "https" || !uri.IsDefaultPort || uri.UserInfo.Length!=0 ||
                    !(uri.Host == "chromewebstore.google.com" || uri.Host == "chrome.google.com" || uri.Host == "microsoftedge.microsoft.com")) return null;
                string pattern=uri.Host=="chromewebstore.google.com"?@"\A/detail/(?:[^/]+/)?([a-p]{32})/?\z":uri.Host=="chrome.google.com"?@"\A/webstore/detail/(?:[^/]+/)?([a-p]{32})/?\z":@"\A/addons/detail/(?:[^/]+/)?([a-p]{32})/?\z";
                Match match=Regex.Match(uri.AbsolutePath,pattern);return match.Success?match.Groups[1].Value:null;
            }
            return (IsChromium(input) || IsFirefox(input)) ? input : null;
        }
    }

    internal static class PipeClient
    {
        // Do not send a password to a same-name pipe opened by an unrelated process.
        [StructLayout(LayoutKind.Sequential)]
        struct ServiceStatusProcess { public uint serviceType,currentState,controlsAccepted,win32ExitCode,serviceSpecificExitCode,checkPoint,waitHint,processId,serviceFlags; }
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string database,uint access);
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
        [DllImport("advapi32.dll",SetLastError=true)] static extern bool QueryServiceStatusEx(IntPtr service,int level,out ServiceStatusProcess status,uint size,out uint needed);
        [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out uint pid);
        static void VerifyServer(NamedPipeClientStream pipe)
        {
            uint pid;if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(),out pid)||pid==0)throw new IOException("无法确认授权服务身份");
            IntPtr scm=OpenSCManager(null,null,1);if(scm==IntPtr.Zero)throw new IOException("无法查询授权服务身份");
            try{IntPtr svc=OpenService(scm,"InstallGuard",4);if(svc==IntPtr.Zero)throw new IOException("授权服务不存在或无法查询");
                try{ServiceStatusProcess status;uint needed;if(!QueryServiceStatusEx(svc,0,out status,(uint)Marshal.SizeOf(typeof(ServiceStatusProcess)),out needed)||status.currentState!=4||status.processId!=pid)throw new IOException("授权服务身份不匹配，未发送密码");}
                finally{CloseServiceHandle(svc);}
            }finally{CloseServiceHandle(scm);}
        }
        public static string Send(string line, int timeoutMs)
        {
            using (var c = new NamedPipeClientStream(".", Wire.PipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous, System.Security.Principal.TokenImpersonationLevel.Identification))
            {
                c.Connect(timeoutMs); // throws TimeoutException if the service is not running
                VerifyServer(c);
                Protocol.WriteBoundedLine(c,line,5000);
                return Protocol.ReadBoundedLine(c,120000);
            }
        }
    }
}
