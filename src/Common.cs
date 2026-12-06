// Common.cs - paths, logging, config files, state.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Xml.Linq;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace InstallGuard
{
    internal sealed class OperationGate : IDisposable
    {
        readonly System.Threading.Mutex mutex;
        OperationGate()
        {
            var security = new MutexSecurity();
            foreach (WellKnownSidType sid in new WellKnownSidType[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(sid,null),MutexRights.FullControl,AccessControlType.Allow));
            bool created;
            mutex = new System.Threading.Mutex(false, @"Global\InstallGuard-v02-Policy",out created,security);
            try { if (!mutex.WaitOne(30000)) throw new TimeoutException("Policy operation busy"); }
            catch (System.Threading.AbandonedMutexException) { }
            catch { mutex.Dispose(); throw; }
        }
        public static OperationGate Enter() { return new OperationGate(); }
        public void Dispose() { mutex.ReleaseMutex(); mutex.Dispose(); }
    }

    // Store entry lease. All writes occur under OperationGate; EXE rules never change.
    internal static class StoreEntry
    {
        internal const string RuleId="d6a2fe18-0f3d-4ad4-a9d4-2349394ccf63";
        internal const string Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US";
        internal const string Package="Microsoft.WindowsStore";
        static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"InstallGuard-Unified-v062-Trial");
        internal static string OpenFile {get{return Path.Combine(Root,"store-open.xml");}}
        static string LockedFile {get{return Path.Combine(Root,"trial.xml");}}
        static string Resident {get{return Path.Combine(Root,"resident.ready");}}
        static DateTime checkedAt=DateTime.MinValue;
        static bool checkedOpen;
        internal static XElement DenyRule(){return new XElement("FilePublisherRule",new XAttribute("Id",RuleId),new XAttribute("Name","InstallGuard Microsoft Store entry"),new XAttribute("Description","Restrict Microsoft Store package only"),new XAttribute("UserOrGroupSid","S-1-1-0"),new XAttribute("Action","Deny"),new XElement("Conditions",new XElement("FilePublisherCondition",new XAttribute("PublisherName",Publisher),new XAttribute("ProductName",Package),new XAttribute("BinaryName","*"),new XElement("BinaryVersionRange",new XAttribute("LowSection","*"),new XAttribute("HighSection","*")))));}
        static string Attr(XAttribute a){string v=a.Value;Guid g;if(a.Name.LocalName=="Id"&&Guid.TryParse(v,out g))return g.ToString("D");if(a.Name.LocalName=="PublisherName"||a.Name.LocalName=="ProductName"||a.Name.LocalName=="BinaryName")return v.ToUpperInvariant();if(a.Name.LocalName=="Path")return v.Replace("%OSDRIVE%",Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\')).ToUpperInvariant();return v;}
        // Length-prefix every value and include qualified names; attribute punctuation
        // must not make different policies compare equal. Ignore insignificant whitespace.
        static string Frame(string value){return value.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)+":"+value;}
        static string Canon(XElement e){
            return Frame(e.Name.ToString())+Frame(String.Concat(e.Attributes().Where(a=>!a.IsNamespaceDeclaration).OrderBy(a=>a.Name.ToString(),StringComparer.Ordinal).Select(a=>Frame(a.Name.ToString())+Frame(Attr(a)))))+
                Frame(String.Concat(e.Elements().Select(Canon).OrderBy(v=>v,StringComparer.Ordinal).Select(Frame)))+
                Frame(String.Concat(e.Nodes().OfType<XText>().Where(t=>!String.IsNullOrWhiteSpace(t.Value)).Select(t=>Frame(t.Value))));
        }
        static string Signature(XDocument x){if(x.Root==null||x.Root.Name!="AppLockerPolicy")throw new InvalidDataException("AppLocker 策略异常");return Frame(String.Concat(x.Root.Attributes().Where(a=>!a.IsNamespaceDeclaration).OrderBy(a=>a.Name.ToString(),StringComparer.Ordinal).Select(a=>Frame(a.Name.ToString())+Frame(Attr(a)))))+String.Concat(x.Root.Elements().Where(c=>c.Name!="RuleCollection"||c.HasElements||((string)c.Attribute("EnforcementMode")??"NotConfigured")!="NotConfigured").Select(Canon).OrderBy(v=>v,StringComparer.Ordinal).Select(Frame));}
        internal static bool Same(XDocument a,XDocument b){return Signature(a)==Signature(b);}
        static bool MatchesRuleId(XElement e){Guid id;return Guid.TryParse((string)e.Attribute("Id"),out id)&&id==new Guid(RuleId);}
        static XElement FindDeny(XDocument x){var matches=x.Root.Descendants().Where(MatchesRuleId).ToList();if(matches.Count==0)return null;if(matches.Count!=1||matches[0].Parent==null||(string)matches[0].Parent.Attribute("Type")!="Appx"||Canon(matches[0])!=Canon(DenyRule()))throw new InvalidDataException("微软商城规则归属无法确认");return matches[0];}
        internal static bool HasDeny(XDocument x){return FindDeny(x)!=null;}
        internal static XDocument WithoutDeny(XDocument locked){var x=new XDocument(locked);var rule=FindDeny(x);if(rule==null)throw new InvalidDataException("缺少微软商城规则");rule.Remove();return x;}
        internal static bool IsOpenVariant(XDocument candidate,XDocument locked){return HasDeny(locked)&&Same(candidate,WithoutDeny(locked));}
        static XDocument Parse(string text){var settings=new System.Xml.XmlReaderSettings{DtdProcessing=System.Xml.DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=64L*1024*1024};using(var input=new StringReader(text))using(var reader=System.Xml.XmlReader.Create(input,settings))return XDocument.Load(reader);}
        static XDocument Load(string file){if((File.GetAttributes(Root)&FileAttributes.ReparsePoint)!=0||(File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0||new FileInfo(file).Length>8L*1024*1024)throw new IOException("商城恢复文件异常");return Parse(File.ReadAllText(file));}
        static string PS(string body,int timeout){
            string script="$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; Import-Module (Join-Path $PSHOME 'Modules\\AppLocker\\AppLocker.psd1') -ErrorAction Stop; "+body;
            var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),"-NoLogo -NoProfile -NonInteractive -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(script))){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
            using(var p=Process.Start(info)){var output=p.StandardOutput.ReadToEndAsync();var error=p.StandardError.ReadToEndAsync();if(!p.WaitForExit(timeout)){try{p.Kill();p.WaitForExit(5000);}catch{}throw new TimeoutException("商城策略操作超时");}if(!System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[]{output,error},3000)||p.ExitCode!=0)throw new IOException("商城策略操作失败");return output.Result;}
        }
        static XDocument[] ReadPair(int timeout=15000){string body="foreach($scope in @('Local','Effective')){if($scope -eq 'Local'){$v=Get-AppLockerPolicy -Local -Xml}else{$v=Get-AppLockerPolicy -Effective -Xml}; $bytes=[Text.Encoding]::UTF8.GetBytes([string]$v); if($bytes.Length -gt 8388608){throw 'Policy snapshot exceeds limit'}; [Console]::WriteLine([Convert]::ToBase64String($bytes))}";
            var lines=PS(body,timeout).Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);if(lines.Length!=2)throw new IOException("商城策略回读异常");return lines.Select(s=>{if(s.Length>11184812)throw new IOException("商城策略回读过大");byte[] bytes=Convert.FromBase64String(s);if(bytes.Length>8*1024*1024)throw new IOException("商城策略回读过大");return Parse(new UTF8Encoding(false,true).GetString(bytes));}).ToArray();}
        [System.Runtime.InteropServices.DllImport("userenv.dll",SetLastError=true)] static extern bool RefreshPolicyEx(bool machine,uint options);
        static bool TrySnapshots(out XDocument locked,out XDocument open){locked=null;open=null;
            if(!File.Exists(Resident))return false; // setup or authoritative uninstall owns the policy
            if((File.GetAttributes(Root)&FileAttributes.ReparsePoint)!=0||(File.GetAttributes(Resident)&FileAttributes.ReparsePoint)!=0||File.ReadAllText(Resident).Trim()!="IG080-resident"||!File.Exists(LockedFile))throw new IOException("商城保护记录异常");
            locked=Load(LockedFile);if(!HasDeny(locked)){if(File.Exists(OpenFile))throw new IOException("商城锁定规则缺失");return false;} // old deployments retain their original behavior
            open=Load(OpenFile);if(!IsOpenVariant(open,locked))throw new IOException("商城授权策略文件异常");return true;
        }
        static bool Match(XDocument[] pair,XDocument desired){return pair.All(x=>Same(x,desired));}
        static bool Owned(XDocument[] pair,XDocument locked,XDocument open){return pair.All(x=>Same(x,locked)||Same(x,open));}
        static void VerifyEngine(){
            using(var service=new System.ServiceProcess.ServiceController("AppIDSvc")){
                if(service.Status!=System.ServiceProcess.ServiceControllerStatus.Running)throw new IOException("应用程序标识服务未运行，安装限制无法确认");
            }
        }
        internal static void Apply(bool allow){checkedAt=DateTime.MinValue;XDocument locked,open;if(!TrySnapshots(out locked,out open)){if(allow&&!File.Exists(Resident))throw new IOException("保护尚未完成或正在恢复");return;}
            if(allow)VerifyEngine();
            var desired=allow?open:locked;var pair=ReadPair();if(!Owned(pair,locked,open))throw new IOException("发现非本工具策略，不修改商城限制");
            if(!Match(pair,desired)){
                // The only difference is the one Store deny. No merge and no changes to EXE rules.
                string file=allow?OpenFile:LockedFile;
                PS("Set-AppLockerPolicy -XmlPolicy '"+file.Replace("'","''")+"'",25000);
            }
            // Retry the refresh even when the local policy is already correct (e.g. a prior failed notification).
            if(!RefreshPolicyEx(true,1u))throw new IOException("商城策略刷新请求失败");
            bool matched=false;for(int i=0;i<3;i++){pair=ReadPair(7000);if(Match(pair,desired)){matched=true;break;}if(!Owned(pair,locked,open))throw new IOException("发现非本工具策略，不继续刷新");if(i<2)System.Threading.Thread.Sleep(1000);}if(!matched)throw new IOException("商城策略回读不一致");
            VerifyEngine();checkedOpen=allow;checkedAt=DateTime.UtcNow;Log.Audit("STORE_LEASE_POLICY_VERIFIED open="+allow);
        }
        internal static void Verify(bool allow){XDocument locked,open;if(!TrySnapshots(out locked,out open)){if(File.Exists(LockedFile)&&HasDeny(Load(LockedFile))&&!File.Exists(Resident))throw new IOException("安装保护正在恢复或尚未初始化");return;}
            VerifyEngine(); // Never let the policy cache mask a stopped enforcement service.
            var age=DateTime.UtcNow-checkedAt;if(checkedOpen==allow&&age>=TimeSpan.Zero&&age<TimeSpan.FromSeconds(15))return;
            if(!Match(ReadPair(),allow?open:locked)){if(!allow){Apply(false);return;}throw new IOException("商城保护策略异常");}checkedOpen=allow;checkedAt=DateTime.UtcNow;
        }
    }

    // Recovery must distinguish a missing task from a failed query. A successful
    // full task inventory is required before declaring an owned task absent.
    internal static class RecoveryChecks
    {
        // Root-folder task names are fixed by InstallGuard. Query the Task Scheduler
        // API directly, including hidden tasks; never treat a query failure as absence.
        internal static bool TryRootTaskAbsent(string name,out bool absent,out string error)
        {
            absent=false;error="";object service=null,folder=null,tasks=null;
            try {
                string target=name.TrimStart('\\');
                if(String.IsNullOrEmpty(target)||target.IndexOf('\\')>=0)throw new ArgumentException("Not a root task name");
                Type type=Type.GetTypeFromProgID("Schedule.Service",true);
                service=Activator.CreateInstance(type);
                service.GetType().InvokeMember("Connect",System.Reflection.BindingFlags.InvokeMethod,null,service,new object[]{null,null,null,null});
                folder=service.GetType().InvokeMember("GetFolder",System.Reflection.BindingFlags.InvokeMethod,null,service,new object[]{"\\"});
                tasks=folder.GetType().InvokeMember("GetTasks",System.Reflection.BindingFlags.InvokeMethod,null,folder,new object[]{1});
                int count=Convert.ToInt32(tasks.GetType().InvokeMember("Count",System.Reflection.BindingFlags.GetProperty,null,tasks,null));
                if(count<0)throw new IOException("Invalid task count");
                for(int i=1;i<=count;i++) {
                    object task=null;
                    try {
                        task=tasks.GetType().InvokeMember("Item",System.Reflection.BindingFlags.GetProperty,null,tasks,new object[]{i});
                        string actual=Convert.ToString(task.GetType().InvokeMember("Name",System.Reflection.BindingFlags.GetProperty,null,task,null));
                        if(String.IsNullOrEmpty(actual))throw new IOException("Invalid task name");
                        if(String.Equals(actual,target,StringComparison.OrdinalIgnoreCase))return true;
                    } finally { ReleaseCom(task); }
                }
                absent=true;return true;
            } catch(Exception ex){error=ex.GetBaseException().Message;return false;}
            finally {ReleaseCom(tasks);ReleaseCom(folder);ReleaseCom(service);}
        }
        static void ReleaseCom(object value){if(value!=null&&System.Runtime.InteropServices.Marshal.IsComObject(value))try{System.Runtime.InteropServices.Marshal.ReleaseComObject(value);}catch{}}
        internal static bool TaskInventoryValid(string csv)
        {
            int count=0;
            foreach(string raw in csv.Replace("\0","").Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries)){
                string line=raw.Trim().TrimStart('\uFEFF');if(line.Length==0)continue;
                if(!line.StartsWith("\"\\",StringComparison.Ordinal))return false;
                int end=line.IndexOf('"',1);if(end<3||end+1>=line.Length||line[end+1]!=',')return false;
                count++;
            }
            return count>0;
        }
        internal static bool TaskListed(string csv,string name)
        {
            string expected="\\"+name.TrimStart('\\');
            foreach(string raw in csv.Replace("\0","").Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries))
            {
                string line=raw.Trim().TrimStart('\uFEFF');
                if(!line.StartsWith("\"",StringComparison.Ordinal))continue;
                int end=line.IndexOf('"',1);
                if(end>1&&String.Equals(line.Substring(1,end-1),expected,StringComparison.OrdinalIgnoreCase))return true;
            }
            return false;
        }
        internal static void PlainTree(string path)
        {
            if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("拒绝清理链接或重解析点："+path);
            foreach(string f in Directory.GetFiles(path))if((File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0)throw new IOException("拒绝清理链接文件："+f);
            foreach(string d in Directory.GetDirectories(path))PlainTree(d);
        }
        internal static bool ServiceAbsent()
        {
            using(var b=Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine,Microsoft.Win32.RegistryView.Registry64))
            using(var k=b.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\InstallGuard"))if(k!=null)return false;
            var services=System.ServiceProcess.ServiceController.GetServices();
            try { foreach(var svc in services)if(String.Equals(svc.ServiceName,"InstallGuard",StringComparison.OrdinalIgnoreCase))return false;return true; }
            finally { foreach(var svc in services)svc.Dispose(); }
        }
    }

    internal static class Paths
    {
        public const string ServiceName = "InstallGuard";

        public static readonly string DataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "InstallGuard");
        public static readonly string InstallDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "InstallGuard");

        public static string VersionFile { get { return Path.Combine(DataDir, "version-v02-trial"); } }
        public static string SecretFile { get { return Path.Combine(DataDir, "secret.bin"); } }
        public static string PasswordFile { get { return Path.Combine(DataDir, "password.hash"); } }
        public static string StateFile { get { return Path.Combine(DataDir, "state.ini"); } }
        public static string BlockedFile { get { return Path.Combine(DataDir, "blocked_paths.txt"); } }
        public static string ExceptionsFile { get { return Path.Combine(DataDir, "exceptions.txt"); } }
        public static string AllowedExtFile { get { return Path.Combine(DataDir, "allowed_extensions.txt"); } }
        public static string AuditLog { get { return Path.Combine(DataDir, "audit.log"); } }
    }

    internal static class Log
    {
        static readonly object L = new object();
        public static void Info(string m) { Write("INFO", m); }
        public static void Error(string m) { Write("ERROR", m); }
        public static void Audit(string m) { Write("AUDIT", m); }

        static void Write(string level, string msg)
        {
            try
            {
                lock (L)
                {
                    if (!Directory.Exists(Paths.DataDir) || (File.GetAttributes(Paths.DataDir)&FileAttributes.ReparsePoint)!=0) return;
                    string f = Paths.AuditLog;
                    string old = f + ".1";
                    if (File.Exists(f) && (File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0) return;
                    if (File.Exists(old) && (File.GetAttributes(old)&FileAttributes.ReparsePoint)!=0) return;
                    // Audit logs stay bounded even if a malformed request yields a huge error.
                    if(msg!=null && msg.Length>8192)msg=msg.Substring(0,8192)+" [truncated]";
                    if (File.Exists(f) && new FileInfo(f).Length > 5 * 1024 * 1024)
                    {
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(f, old);
                    }
                    File.AppendAllText(f, string.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}{3}",
                        DateTime.Now, level, (msg??"").Replace("\r"," ").Replace("\n"," ").Replace("\0",""), Environment.NewLine), Encoding.UTF8);
                }
            }
            catch { /* logging must never break the service */ }
        }
    }

    /// <summary>Simple "one entry per line, # comments" text files.</summary>
    internal static class LineFile
    {
        public static List<string> Read(string path)
        {
            var res = new List<string>();
            if (!File.Exists(path)) return res;
            foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
            {
                string l = raw.Trim();
                if (l.Length == 0 || l.StartsWith("#")) continue;
                res.Add(l);
            }
            return res;
        }

        public static void AtomicWrite(string path, byte[] bytes)
        {
            string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try { using (var f = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { f.Write(bytes,0,bytes.Length); f.Flush(true); }
                if (File.Exists(path)) File.Replace(tmp,path,null); else File.Move(tmp,path); }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }

        public static void Write(string path, IEnumerable<string> lines, string header)
        {
            var sb = new StringBuilder();
            if (!string.IsNullOrEmpty(header))
                foreach (string h in header.Split('\n')) sb.AppendLine("# " + h.TrimEnd('\r'));
            foreach (string l in lines) sb.AppendLine(l);
            AtomicWrite(path, new UTF8Encoding(false).GetBytes(sb.ToString()));
        }
    }

    internal sealed class State
    {
        public string ProfileRoot = "";
        public bool Enabled = false;     // master switch (admin troubleshooting: "disable")
        public bool Browser = true;     // browser extension policies
        public bool Srp = true;         // path-based execution blocking (Software Restriction Policies)
        public bool BlockStore = false; // Owned Store entry policy on supported editions only

        public static State Load()
        {
            var s = new State();
            foreach (string line in LineFile.Read(Paths.StateFile))
            {
                int i = line.IndexOf('=');
                if (i <= 0) continue;
                string k = line.Substring(0, i).Trim().ToLowerInvariant();
                string v = line.Substring(i + 1).Trim();
                bool b = v == "1" || v.Equals("true", StringComparison.OrdinalIgnoreCase);
                switch (k)
                {
                    case "profile_root": s.ProfileRoot = v; break;
                    case "enabled": s.Enabled = b; break;
                    case "browser": s.Browser = b; break;
                    case "srp": s.Srp = b; break;
                    case "block_store": s.BlockStore = b; break;
                }
            }
            return s;
        }

        public void Save()
        {
            LineFile.Write(Paths.StateFile, new string[] {
                "profile_root=" + ProfileRoot,
                "enabled=" + (Enabled ? 1 : 0),
                "browser=" + (Browser ? 1 : 0),
                "srp=" + (Srp ? 1 : 0),
                "block_store=" + (BlockStore ? 1 : 0)
            }, "InstallGuard state. Edit with care, then run: InstallGuard.exe apply");
        }
    }

    internal static class LocalExtensions
    {
        static string FileName { get { return Path.Combine(Paths.DataDir,"local_extensions.txt"); } }
        public static List<string> Load() { return LineFile.Read(FileName).FindAll(ExtId.IsChromium); }
        public static bool Change(string id, bool add)
        {
            if (!ExtId.IsChromium(id)) return false;
            var ids = Load(); bool changed = add ? !ids.Contains(id) : ids.Remove(id);
            if (!changed) return false;
            if (add) ids.Add(id);
            LineFile.Write(FileName,ids,"Chrome signed local extension IDs"); return true;
        }
    }

    internal static class AllowedExtensions
    {
        static readonly object L = new object();

        public static List<string> Load()
        {
            lock (L)
            {
                var res = new List<string>();
                foreach (string s in LineFile.Read(Paths.AllowedExtFile))
                    if (!res.Contains(s)) res.Add(s);
                return res;
            }
        }

        public static void Replace(IEnumerable<string> ids)
        {
            lock(L){
                var validated=new List<string>();var seen=new HashSet<string>(StringComparer.Ordinal);
                foreach(string id in ids){if(!(ExtId.IsChromium(id)||ExtId.IsFirefox(id)))throw new InvalidDataException("扩展 ID 无效");if(seen.Add(id))validated.Add(id);}
                if(validated.Count>4096)throw new InvalidDataException("授权扩展数量超限");
                LineFile.Write(Paths.AllowedExtFile,validated,HeaderText);
            }
        }
        public static bool Add(string id)
        {
            lock (L)
            {
                var list = Load();
                if (list.Contains(id)) return false;
                list.Add(id);
                Replace(list);
                return true;
            }
        }

        public static bool Remove(string id)
        {
            lock (L)
            {
                var list = Load();
                if (!list.Remove(id)) return false;
                LineFile.Write(Paths.AllowedExtFile, list, HeaderText);
                return true;
            }
        }

        public const string HeaderText =
            "Allowed browser extension IDs, one per line.\n" +
            "Chrome/Edge/Brave: 32-char id (a-p). Firefox: add-on id like name@domain or {uuid}.\n" +
            "Manage with: InstallGuard.exe allow-ext / revoke-ext / list-ext";
    }

    /// <summary>Expands the %VARS% used in blocked_paths.txt for a given user profile (used by `scan`).</summary>
    internal static class PathTemplate
    {
        static string ReplaceCI(string s, string token, string value)
        {
            return Regex.Replace(s, Regex.Escape(token), value.Replace("$", "$$"), RegexOptions.IgnoreCase);
        }

        public static string Expand(string template, string profileDir)
        {
            string p = profileDir.TrimEnd('\\');
            string s = template;
            s = ReplaceCI(s, "%LOCALAPPDATA%", p + @"\AppData\Local");
            s = ReplaceCI(s, "%APPDATA%", p + @"\AppData\Roaming");
            s = ReplaceCI(s, "%TEMP%", p + @"\AppData\Local\Temp");
            s = ReplaceCI(s, "%TMP%", p + @"\AppData\Local\Temp");
            s = ReplaceCI(s, "%USERPROFILE%", p);
            s = ReplaceCI(s, "%PUBLIC%", @"C:\Users\Public");
            return s;
        }

        /// <summary>Turns a real path under a profile back into a %VAR% template (for suggestions).</summary>
        public static string ToTemplate(string fullPath, string profileDir)
        {
            string p = profileDir.TrimEnd('\\');
            string[][] map = new string[][] {
                new string[] { p + @"\AppData\Local", "%LOCALAPPDATA%" },
                new string[] { p + @"\AppData\Roaming", "%APPDATA%" },
                new string[] { p, "%USERPROFILE%" }
            };
            foreach (string[] m in map)
                if (fullPath.Equals(m[0], StringComparison.OrdinalIgnoreCase) || fullPath.StartsWith(m[0] + "\\", StringComparison.OrdinalIgnoreCase))
                    return m[1] + fullPath.Substring(m[0].Length);
            return fullPath;
        }
    }

    internal static class DataStore
    {
        public static readonly string[] DefaultBlocked = new string[] {
            @"%USERPROFILE%\Downloads",
            @"%USERPROFILE%\Desktop",
            @"%USERPROFILE%\Documents",
            @"%LOCALAPPDATA%\Temp"
        };

        // More specific path wins over the broader blocked path, so these stay runnable.
        public static readonly string[] DefaultExceptions = new string[] {

        };

        public static void EnsureDefaults(bool fresh=false, State initialState=null)
        {
            Directory.CreateDirectory(Paths.DataDir, RestrictedSecurity());
            if((File.GetAttributes(Paths.DataDir)&FileAttributes.ReparsePoint)!=0)throw new IOException("拒绝使用重解析点作为授权数据目录");
            if(fresh){
                var info=new DirectoryInfo(Paths.DataDir);var acl=info.GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner);
                var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
                using(var identity=WindowsIdentity.GetCurrent()){
                    var owner=(SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier));
                    if(owner==null||(!owner.Equals(system)&&!owner.Equals(admins)&&!owner.Equals(identity.User)))throw new IOException("授权数据目录所有者异常");
                }
                if(!acl.AreAccessRulesProtected||Directory.GetFileSystemEntries(Paths.DataDir).Length!=0)throw new IOException("首次部署数据目录不是空的受保护目录");
                foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))
                    if(rule.AccessControlType==AccessControlType.Allow&&!rule.IdentityReference.Equals(system)&&!rule.IdentityReference.Equals(admins))throw new IOException("首次部署数据目录含非预期访问权限");
            }
            Lockdown();
            // Record ownership immediately after validating the new protected directory,
            // before any default files/credentials/service are created.
            if(fresh&&initialState!=null)LineFile.AtomicWrite(Paths.VersionFile,Encoding.ASCII.GetBytes(initialState.Srp?"v0.2 trial":"v0.7.1 unified"));
            if (!File.Exists(Paths.BlockedFile))
                LineFile.Write(Paths.BlockedFile, DefaultBlocked,
                    "Trial SRP executable locations (EXE, MSI and selected related types).\n" +
                    "Supported variables: %USERPROFILE% %APPDATA% %LOCALAPPDATA% %TEMP% %PUBLIC%\n" +
                    "Trial: use only fixed paths recorded at installation.");
            if (!File.Exists(Paths.ExceptionsFile))
                LineFile.Write(Paths.ExceptionsFile, DefaultExceptions,
                    "Legacy file; not used by v0.2.");
            if (!File.Exists(Paths.AllowedExtFile))
                LineFile.Write(Paths.AllowedExtFile, new string[0], AllowedExtensions.HeaderText);
            if (!File.Exists(Paths.StateFile))
                (initialState??new State()).Save();
        }

        /// <summary>Only SYSTEM and Administrators may read/write the data dir (secret, hashes, config).</summary>
        static DirectorySecurity RestrictedSecurity()
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            return sec;
        }
        public static void Lockdown()
        {
            if((File.GetAttributes(Paths.DataDir)&FileAttributes.ReparsePoint)!=0)throw new IOException("授权数据目录不是普通目录");
            new DirectoryInfo(Paths.DataDir).SetAccessControl(RestrictedSecurity());
        }
    }
}
