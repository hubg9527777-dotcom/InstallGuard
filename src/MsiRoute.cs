using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace IGUnified06
{
    // Current-user Explorer entry experiment. Never writes HKLM or UserChoice.
    static class MsiRoute
    {
        const string ClassPath = @"Software\Classes\Msi.Package";
        const string ShellPath = ClassPath + @"\shell";
        const string Verb = "InstallGuardUnifiedV062";
        const string VerbPath = ShellPath + @"\" + Verb;
        const string CommandPath = VerbPath + @"\command";
        const string Label = "InstallGuard 安装授权（实验）";
        const string OwnerName = "InstallGuardUnifiedOwner";
        const string OwnerValue = "InstallGuard-Unified-v0.6.2-msi-route";
        static string Journal { get { return Path.Combine(Trial.Root,"msi-route.pending"); } }
        static string RestoredSnapshot { get { return Path.Combine(Trial.Root,"msi-route.restored"); } }
        internal static string InstalledExe { get { return Trial.MsiEntry; } }
        static string CommandFor(string verb) { return "\"" + InstalledExe + "\" --msi-" + verb + " \"%1\""; }
        static string Command { get { return CommandFor("default"); } }
        static string PathFor(string verb) { return ShellPath + @"\" + verb + @"\command"; }
        static bool InstallVerb(string name) { return name.Equals("open",StringComparison.OrdinalIgnoreCase)||name.Equals("install",StringComparison.OrdinalIgnoreCase); }
        sealed class Snapshot { internal string Default; internal readonly Dictionary<string,string> Verbs=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase); }

        [DllImport("shlwapi.dll", CharSet=CharSet.Unicode)]
        static extern int AssocQueryString(uint flags,uint str,string assoc,string extra,StringBuilder output,ref uint count);
        [DllImport("shell32.dll")]
        static extern void SHChangeNotify(uint ev,uint flags,IntPtr item1,IntPtr item2);
        static void Notify() { SHChangeNotify(0x08000000,0,IntPtr.Zero,IntPtr.Zero); }
        static string Read(RegistryKey root,string path,string name)
        {
            using(var k=root.OpenSubKey(path)) { if(k==null) return null; return k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string; }
        }
        static RegistryKey UserRoot { get { return Trial.IsSystem?Registry.Users:Registry.CurrentUser; } }
        static string UserPath(string path) {
            if(!Trial.IsSystem)return path;
            string sid=new System.Security.Principal.SecurityIdentifier(Trial.RouteOwner).Value;
            const string prefix=@"Software\Classes\";
            if(!path.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))throw new IOException("无效恢复路径");
            using(var key=Registry.Users.OpenSubKey(sid+"_Classes"))if(key==null)throw new IOException("用户文件关联注册表未加载，请登录后手动恢复或还原快照");
            return sid+"_Classes\\"+path.Substring(prefix.Length);
        }
        static string ReadUser(string path,string name){return Read(UserRoot,UserPath(path),name);}
        static bool Exists(string path) { using(var k=UserRoot.OpenSubKey(UserPath(path))) return k!=null; }
        static void Write(string path,string name,string value)
        { using(var k=UserRoot.CreateSubKey(UserPath(path))) { if(k==null) throw new IOException("无法写入当前用户文件关联。"); k.SetValue(name,value,RegistryValueKind.String); k.Flush(); } }
        static string Query(string verb)
        {
            uint n=0;
            AssocQueryString(0,1,".msi",verb,null,ref n);
            if(n==0 || n>32768) return "";
            var b=new StringBuilder((int)n);
            return AssocQueryString(0,1,".msi",verb,b,ref n)==0?b.ToString():"";
        }
        static string DefaultCommand() { return Query(null); }
        static bool Same(string a,string b) { return String.Equals(a,b,StringComparison.OrdinalIgnoreCase); }
        static bool StandardInstall(string s)
        {
            if(String.IsNullOrEmpty(s)) return false;
            var m=Regex.Match(s,"^\\s*(?:\"([^\"]+)\"|(\\S+))\\s+/(?:i|package)\\s+\"%1\"(?:\\s+%\\*)?\\s*$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
            if(!m.Success) return false;
            string exe=Environment.ExpandEnvironmentVariables(m.Groups[1].Success?m.Groups[1].Value:m.Groups[2].Value);
            return Same(exe,"msiexec.exe") || Same(exe,Path.Combine(Environment.SystemDirectory,"msiexec.exe"));
        }
        static void CheckParser()
        {
            string exe=Path.Combine(Environment.SystemDirectory,"msiexec.exe");
            string standard="\""+exe+"\" /i \"%1\" %*";
            bool ok=StandardInstall(standard)&&StandardInstall("msiexec.exe /I \"%1\"")&&StandardInstall("\"%SystemRoot%\\System32\\msiexec.exe\" /package \"%1\" %*")&&
                !StandardInstall("msiexec.exe /x \"%1\"")&&!StandardInstall("msiexec.exe /i \"%1\" /quiet")&&!StandardInstall("other.exe /i \"%1\"")&&!StandardInstall("msiexec.exe /i %1")&&!StandardInstall("");
            Trial.Log("MSI_COMMAND_PARSER_SELFTEST="+ok);
            if(!ok) throw new InvalidOperationException("安装命令自检未通过，未修改关联。");
        }
        static void DumpHandlers()
        {
            string[] roots={@"Msi.Package\shellex\ContextMenuHandlers",@".msi\shellex\ContextMenuHandlers",@"SystemFileAssociations\.msi\shellex\ContextMenuHandlers"};
            foreach(string root in roots) using(var k=Registry.ClassesRoot.OpenSubKey(root)) {
                if(k==null) { Trial.Log("MSI_CONTEXT_HANDLER path="+root+" absent"); continue; }
                foreach(string n in k.GetSubKeyNames()) using(var sub=k.OpenSubKey(n)) Trial.Log("MSI_CONTEXT_HANDLER path="+root+" name="+n+" value="+(sub==null?"":Convert.ToString(sub.GetValue(""))));
            }
        }
        static Snapshot Capture()
        {
            var s=new Snapshot(); s.Default=DefaultCommand();
            using(var k=Registry.ClassesRoot.OpenSubKey(@"Msi.Package\shell")) {
                if(k==null) throw new InvalidOperationException("未找到标准 MSI 操作入口。");
                foreach(string name in k.GetSubKeyNames()) {
                    if(!Regex.IsMatch(name,@"^[A-Za-z0-9_ .-]{1,100}$")) throw new InvalidOperationException("MSI 存在非标准操作名称，拒绝修改。");
                    s.Verbs.Add(name,Query(name));
                    Trial.Log("MSI_VERB_BASELINE name="+name+" command="+s.Verbs[name]);
                }
            }
            return s;
        }
        static void Save(Snapshot s)
        {
            var lines=new List<string>(); lines.Add(OwnerValue); lines.Add(s.Default);
            foreach(var p in s.Verbs) lines.Add(p.Key+"|"+Convert.ToBase64String(Encoding.UTF8.GetBytes(p.Value)));
            string tmp=Journal+".tmp";
            File.WriteAllLines(tmp,lines.ToArray(),new UTF8Encoding(true)); File.Move(tmp,Journal);
        }
        static Snapshot Load(string file=null)
        {
            file=file??Journal;
            if(!File.Exists(file)) return null;
            if((File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0||new FileInfo(file).Length>1024*1024)throw new InvalidDataException("安装关联恢复资料异常");
            var lines=File.ReadAllLines(file);
            if(lines.Length<3 || lines[0]!=OwnerValue || !StandardInstall(lines[1])) throw new InvalidDataException("恢复记录无效，请保留文件并联系管理员。");
            var s=new Snapshot(); s.Default=lines[1]; int routes=0;
            for(int i=2;i<lines.Length;i++) {
                int sep=lines[i].IndexOf('|'); if(sep<=0) throw new InvalidDataException("恢复记录格式无效。");
                string name=lines[i].Substring(0,sep);
                if(!Regex.IsMatch(name,@"^[A-Za-z0-9_ .-]{1,100}$") || Same(name,Verb)) throw new InvalidDataException("恢复记录操作名称无效。");
                string cmd=Encoding.UTF8.GetString(Convert.FromBase64String(lines[i].Substring(sep+1)));
                if(InstallVerb(name)) { if(!StandardInstall(cmd)) throw new InvalidDataException("恢复记录安装命令无效。"); routes++; }
                s.Verbs.Add(name,cmd);
            }
            if(routes==0) throw new InvalidDataException("恢复记录缺少安装入口。");
            return s;
        }
        static bool OwnsDefault() { return ReadUser(ShellPath,"")==Verb && ReadUser(VerbPath,OwnerName)==OwnerValue && ReadUser(CommandPath,"")==Command; }
        internal static bool Configured()
        {
            if(!OwnsDefault()) return false;
            var s=Load(); if(s==null) return false;
            foreach(var p in s.Verbs) if(InstallVerb(p.Key) && ReadUser(PathFor(p.Key),"")!=CommandFor(p.Key.ToLowerInvariant())) return false;
            return true;
        }
        internal static bool RouteValid(string route)
        {
            if(!Configured()) return false;
            if(route=="default") return Same(DefaultCommand(),Command);
            if(!InstallVerb(route)) return false;
            var s=Load(); return s.Verbs.ContainsKey(route) && Same(Query(route),CommandFor(route));
        }
        internal static bool CleanBaseline(){
            if(Pending()||Exists(ClassPath)||!StandardInstall(DefaultCommand()))return false;
            // SYSTEM cannot verify the original user's merged Explorer association.
            // Keep the baseline until the interactive owner confirms it.
            if(File.Exists(RestoredSnapshot)){
                if(Trial.IsSystem)return false;
                var original=Load(RestoredSnapshot);return original!=null&&CheckEffective(original,false);
            }
            return true;
        }
        internal static bool Pending() { return File.Exists(Journal)||File.Exists(Journal+".tmp")||ReadUser(VerbPath,OwnerName)==OwnerValue; }
        static bool CheckEffective(Snapshot s,bool enabled)
        {
            string actual=DefaultCommand(); bool pass=Same(actual,enabled?Command:s.Default);
            Trial.Log("MSI_DEFAULT_MATCH="+pass+" command="+actual);
            foreach(var p in s.Verbs) {
                bool install=InstallVerb(p.Key); string expected=enabled&&install?CommandFor(p.Key.ToLowerInvariant()):p.Value;
                string cmd=Query(p.Key); bool ok=Same(cmd,expected); pass=ok&&pass;
                Trial.Log("MSI_VERB_CHECK name="+p.Key+" target="+install+" match="+ok+" command="+cmd);
            }
            return pass;
        }
        internal static string Status()
        {
            var s=Load(); bool configured=Configured(); bool ok=configured&&s!=null&&CheckEffective(s,true);
            Trial.Log("MSI_ROUTE_CONFIGURED="+configured+" EFFECTIVE_COMMAND_MATCH="+ok);
            return ok?"双击及标准安装菜单已配置（仍需实际点击验证）":Pending()?"入口未完整配置或需恢复，请查看报告":"MSI 安装入口未启用";
        }
        internal static void Enable()
        {
            if(Pending() || Exists(ClassPath)) throw new InvalidOperationException("存在当前用户 MSI 关联（可能是旧版实验），拒绝覆盖。请先用原版本恢复或恢复快照。");
            if(Exists(@"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.msi\UserChoice")) throw new InvalidOperationException("存在用户自选 MSI 默认应用，本实验不修改它。");
            if(!Same(Read(Registry.ClassesRoot,".msi",""),"Msi.Package")) throw new InvalidOperationException("当前 MSI 文件类型不是标准 Msi.Package。");
            CheckParser(); DumpHandlers();
            var s=Capture(); if(!StandardInstall(s.Default)) throw new InvalidOperationException("原始 MSI 默认命令不是标准安装命令，未修改。");
            int count=0;
            foreach(var p in s.Verbs) if(InstallVerb(p.Key)) {
                if(!StandardInstall(p.Value)) throw new InvalidOperationException("存在非标准安装菜单命令，未修改。");
                using(var k=Registry.ClassesRoot.OpenSubKey(@"Msi.Package\shell\"+p.Key)) {
                    if(k==null) throw new InvalidOperationException("安装菜单已改变，未修改。");
                    foreach(string sub in k.GetSubKeyNames()) if(!Same(sub,"command")) throw new InvalidOperationException("安装菜单含动态或其他处理器，未修改。");
                    using(var c=k.OpenSubKey("command")) {
                        if(c==null || !StandardInstall(c.GetValue("",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string)) throw new InvalidOperationException("原始安装命令异常，未修改。");
                        foreach(string v in c.GetValueNames()) if(v!="") throw new InvalidOperationException("安装菜单含附加处理器，未修改。");
                    }
                }
                count++;
            }
            if(count==0 || s.Verbs.ContainsKey(Verb)) throw new InvalidOperationException("找不到可安全试验的标准安装菜单，未修改。");
            if(!File.Exists(InstallGuard.Paths.PasswordFile)) throw new InvalidOperationException("请先设置临时测试密码。");
            if(!File.Exists(InstalledExe))throw new IOException("缺少受保护授权程序");
            Save(s);
            try {
                Write(VerbPath,OwnerName,OwnerValue); Write(VerbPath,"",Label); Write(CommandPath,"",Command);
                foreach(var p in s.Verbs) if(InstallVerb(p.Key)) Write(PathFor(p.Key),"",CommandFor(p.Key.ToLowerInvariant()));
                Write(ShellPath,"",Verb); Notify();
                bool match=CheckEffective(s,true)&&Configured();
                Trial.Log("MSI_ROUTE_ALL_MATCH="+match+" ROUTED_VERBS="+count);
                if(!match) throw new InvalidOperationException("系统未选用全部预期入口，或其他菜单受影响，已尝试恢复。请发送报告。");
            } catch { try { Restore(); } catch(Exception ex) { Trial.Log("MSI_ROUTE_ROLLBACK_ERROR="+ex); } throw; }
        }
        static bool RemoveExact(string path,string name,string expected)
        {
            using(var k=UserRoot.OpenSubKey(UserPath(path),true)) {
                if(k==null || Array.IndexOf(k.GetValueNames(),name)<0) return true;
                if(k.GetValueKind(name)!=RegistryValueKind.String || !String.Equals(k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string,expected,StringComparison.Ordinal)) return false;
                k.DeleteValue(name,false); k.Flush(); return true;
            }
        }
        static void Prune(string path)
        {
            bool empty; using(var k=UserRoot.OpenSubKey(UserPath(path))) { empty=k!=null&&k.ValueCount==0&&k.SubKeyCount==0; }
            if(empty) UserRoot.DeleteSubKey(UserPath(path),false);
        }
        internal static bool Restore()
        {
            var s=Load();
            if(s==null) {
                Trial.Log("MSI_ROUTE_RESTORE_NO_JOURNAL");
                // .tmp precedes the journal rename; no registry writes occur before that rename.
                if(!Exists(ClassPath)&&File.Exists(Journal+".tmp"))File.Delete(Journal+".tmp");
                return !Pending()&&!Exists(ClassPath);
            }
            bool ok=RemoveExact(ShellPath,"",Verb);
            foreach(var p in s.Verbs) if(InstallVerb(p.Key)) {
                ok=RemoveExact(PathFor(p.Key),"",CommandFor(p.Key.ToLowerInvariant()))&&ok;
                Prune(PathFor(p.Key)); Prune(ShellPath+@"\"+p.Key);
            }
            ok=RemoveExact(CommandPath,"",Command)&&ok; ok=RemoveExact(VerbPath,"",Label)&&ok; ok=RemoveExact(VerbPath,OwnerName,OwnerValue)&&ok;
            Prune(CommandPath); Prune(VerbPath); Prune(ShellPath); Prune(ClassPath); Notify();
            bool restored=ok&&!Exists(ClassPath)&&(Trial.IsSystem||CheckEffective(s,false)); if(Trial.IsSystem)Trial.Log("MSI_RESTORE_INTERACTIVE_ASSOC_QUERY_NOT_TESTED");
            Trial.Log("MSI_ROUTE_RESTORE_OK="+restored);
            if(restored) { File.Copy(Journal,RestoredSnapshot,true); File.Delete(Journal); }
            return restored;
        }
    }
}
