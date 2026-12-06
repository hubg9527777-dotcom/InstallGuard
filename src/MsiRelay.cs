using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace InstallGuard {
    // Local, same-user, same-session UI relay. No password, token, executable
    // command, or authorization result crosses this pipe. The elevated manager
    // still runs its original file validation, hash check and authorization gate.
    internal sealed class MsiRelay : IDisposable {
        internal const string Accepted="OK", Busy="BUSY", Unavailable="UNAVAILABLE";
        readonly string owner,name; readonly Func<string,string> route; readonly Action<string> log;
        readonly object sync=new object(); volatile bool stopping; NamedPipeServerStream current;
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeClientProcessId(IntPtr pipe,out uint pid);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool ProcessIdToSessionId(uint pid,out uint session);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool WaitNamedPipe(string name,uint timeout);
        static string Name(string sid){return "InstallGuard-MsiUi-v100-"+sid+"-"+Process.GetCurrentProcess().SessionId;}
        internal MsiRelay(string sid,Func<string,string> callback,Action<string> logger){owner=sid;name=Name(sid);route=callback;log=logger;var t=new Thread(Loop){IsBackground=true,Name="InstallGuard MSI UI relay"};t.Start();}
        static bool Valid(string path){
            if(String.IsNullOrEmpty(path)||path.Length>4096||path.Length<=3||!((path[0]>='A'&&path[0]<='Z')||(path[0]>='a'&&path[0]<='z'))||path[1]!=':'||path[2]!='\\'||path.IndexOf(':',2)>=0||path.IndexOfAny(new[]{'"','*','?','|','<','>','/'})>=0)return false;
            foreach(char c in path)if(Char.IsControl(c))return false;
            foreach(string part in path.Split('\\'))if(part=="."||part=="..")return false;
            try{return String.Equals(Path.GetExtension(path),".msi",StringComparison.OrdinalIgnoreCase);}catch(ArgumentException){return false;}
        }
        static string Read(PipeStream p){var clock=Stopwatch.StartNew();byte[] b=new byte[512];using(var data=new MemoryStream()){
            while(true){int left=3000-(int)clock.ElapsedMilliseconds;if(left<=0)throw new TimeoutException();var task=p.ReadAsync(b,0,b.Length);if(!task.Wait(left))throw new TimeoutException();int n=task.Result;if(n==0)throw new EndOfStreamException();for(int i=0;i<n;i++){if(b[i]==10)return new UTF8Encoding(false,true).GetString(data.ToArray());if(data.Length>=16384)throw new InvalidDataException();data.WriteByte(b[i]);}}
        }}
        static void Write(PipeStream p,string value){byte[] bytes=new UTF8Encoding(false,true).GetBytes(value+"\n");var t=p.WriteAsync(bytes,0,bytes.Length);if(!t.Wait(2000))throw new TimeoutException();}
        PipeSecurity Security(){var s=new PipeSecurity();s.SetAccessRuleProtection(true,false);s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid,null),PipeAccessRights.FullControl,AccessControlType.Deny));foreach(var type in new[]{WellKnownSidType.LocalSystemSid,WellKnownSidType.BuiltinAdministratorsSid})s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(type,null),PipeAccessRights.FullControl,AccessControlType.Allow));s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(owner),PipeAccessRights.ReadWrite,AccessControlType.Allow));return s;}
        bool SameClient(NamedPipeServerStream p){uint pid,session;if(!GetNamedPipeClientProcessId(p.SafePipeHandle.DangerousGetHandle(),out pid)||!ProcessIdToSessionId(pid,out session)||session!=(uint)Process.GetCurrentProcess().SessionId)return false;string sid=null;p.RunAsClient(delegate{using(var id=WindowsIdentity.GetCurrent(true)){if(id!=null&&id.User!=null)sid=id.User.Value;}});return sid==owner;}
        void Loop(){while(!stopping){try{using(var p=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,Security())){lock(sync){if(stopping)return;current=p;}p.WaitForConnection();if(stopping)return;string path=Read(p);if(!SameClient(p)||!Valid(path)){Write(p,Busy);continue;}Write(p,route(path));}}
            catch(Exception e){if(!stopping){log("MSI_RELAY_ERROR="+e.GetType().Name);Thread.Sleep(300);}}finally{lock(sync){current=null;}}}}
        internal static string Forward(string path){if(!Valid(path))return Busy;string sid;using(var id=WindowsIdentity.GetCurrent())sid=id.User.Value;
            string name=Name(sid);
            // Only a missing endpoint permits the original elevated fallback.
            // A busy or inaccessible existing endpoint must not create a duplicate prompt.
            if(!WaitNamedPipe(@"\\.\pipe\"+name,750))return Marshal.GetLastWin32Error()==2?Unavailable:Busy;
            using(var p=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification)){
                try{p.Connect(750);}catch(TimeoutException){return Busy;}catch(IOException){return Busy;}catch(UnauthorizedAccessException){return Busy;}
                // Once connected, never start a second authorization on an ambiguous reply.
                try{Write(p,path);return Read(p)==Accepted?Accepted:Busy;}catch{return Busy;}
            }}
        internal static bool SelfTest(){return Valid(@"C:\测试\安装.msi")&&Valid(@"D:\Setup.MSI")&&!Valid(@"C:\Setup.exe")&&!Valid(@"\\server\share\Setup.msi")&&!Valid(@"C:\Setup.msi:stream")&&!Valid("C:\\bad\nname.msi")&&!Valid(@"C:relative.msi")&&!Valid(@"1:\setup.msi")&&!Valid(@"C:\temp\..\setup.msi")&&!Valid("C:\\bad\tname.msi");}
        public void Dispose(){lock(sync){stopping=true;if(current!=null)try{current.Dispose();}catch{}}}
    }
}
