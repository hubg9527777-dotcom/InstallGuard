using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using System.Xml.Linq;
using Microsoft.Win32;
using InstallGuard;
using System.ComponentModel;

namespace IGUnified06 {
static class Trial {
    const string TaskName="InstallGuard-Unified-v062-Rollback";
    const string Channel="Microsoft-Windows-AppLocker/EXE and DLL";
    internal static readonly string Root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"InstallGuard-Unified-v062-Trial");
    internal static readonly string Baseline=Path.Combine(Root,"baseline.xml"), Policy=Path.Combine(Root,"trial.xml"), Journal=Path.Combine(Root,"pending"), Copy=Path.Combine(Root,"IGUnified.exe"), TaskXml=Path.Combine(Root,"task.xml"), RecoveryLog=Path.Combine(Root,"recovery.txt");
    static string reportDirectory, lastReport;
    static bool cleanupWorkspaceRemaining;
    static string CleanupHint(){return cleanupWorkspaceRemaining?"\n发现旧启动目录仍未确认清理，请联系管理员。"+ReportHint():"";}
    static readonly Dictionary<string,DateTime> ReportTimes=new Dictionary<string,DateTime>();
    static readonly Queue<string> ReportTrace=new Queue<string>();
    static string ReportPathFile { get { return Path.Combine(Root,"report-directory.txt"); } }
    static void InitReportDirectory(){
        if(system)return;
        try {
            if(Directory.Exists(Root)&&File.Exists(ReportPathFile)&&(File.GetAttributes(Root)&FileAttributes.ReparsePoint)==0&&(File.GetAttributes(ReportPathFile)&FileAttributes.ReparsePoint)==0&&new FileInfo(ReportPathFile).Length<=4096&&File.Exists(Path.Combine(Root,"route-user.txt"))&&RouteOwner==Sid)
                reportDirectory=File.ReadAllText(ReportPathFile).Trim();
            else reportDirectory=Environment.GetEnvironmentVariable("IG_REPORT_DIRECTORY");
        }catch{reportDirectory=null;}
    }
    static string ReportHint(){return lastReport==null?"\n错误报告未能保存到安装包目录，请确认该目录仍存在且可写。":"\n错误报告："+lastReport;}

    static bool system;
    static string recoveryCoreOverride;
    static string recoveryFailure="";
    internal static bool IsSystem { get { return system; } }
    internal static string RouteOwner { get { return File.ReadAllText(Path.Combine(Root,"route-user.txt")).Trim(); } }
    static string ExePending { get { return Path.Combine(Root,"exe.pending"); } }
    static string ExeReady { get { return Path.Combine(Root,"exe.ready"); } }
    static string Expiry { get { return Path.Combine(Root,"expires.txt"); } }
    static string ExeStatus="未检查", MsiStatus="未检查";
    static string ResidentMarker { get { return Path.Combine(Root,"resident.ready"); } }
    static bool ResidentCommitted(){return File.Exists(ResidentMarker)&&File.ReadAllText(ResidentMarker).Trim()=="IG080-resident"&&File.Exists(Journal);}
    static DateTime ResidentDeadline(){return DateTime.SpecifyKind(DateTime.MaxValue,DateTimeKind.Utc);}
    static DateTime ReadExpiry(){return DateTime.ParseExact(File.ReadAllText(Expiry),"o",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind).ToUniversalTime();}
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern uint SetErrorMode(uint mode);

    static readonly object ReportLock=new object();
    static string Sid { get { using(var id=WindowsIdentity.GetCurrent()) return id.User.Value; } }
    static bool Admin(){using(var id=WindowsIdentity.GetCurrent())return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);}
    internal static void Log(string s){lock(ReportLock)try{
        string line=DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff")+" "+(s??"").Replace("\r"," ").Replace("\n"," ").Replace("\0","");
        if(system){if(!Directory.Exists(Root)||(File.GetAttributes(Root)&FileAttributes.ReparsePoint)!=0)return;if(File.Exists(RecoveryLog)&&(File.GetAttributes(RecoveryLog)&FileAttributes.ReparsePoint)!=0)return;File.AppendAllText(RecoveryLog,line+Environment.NewLine,new UTF8Encoding(true));}
        else{
            // Record only event names and safe numeric/status values, not raw exception text,
            // user paths, event XML, authorization codes or command-line arguments.
            string raw=s??"";
            var match=System.Text.RegularExpressions.Regex.Match(raw,@"\A([A-Z][A-Z0-9_]{1,60})(?:[= :]|$)");
            if(!match.Success)return;
            string key=match.Groups[1].Value;
            string summary=key;
            if(key=="GP_REFRESH"||key=="GP_REFRESH_TIMEOUT"){
                foreach(System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(raw,@"(?:EXIT|ELAPSED_MS)=-?[0-9]+"))summary+=" "+m.Value;
            }
            if(ReportTrace.Count>=100)ReportTrace.Dequeue();ReportTrace.Enqueue(DateTime.Now.ToString("HH:mm:ss")+" "+summary);
            bool failure=key.EndsWith("_ERROR",StringComparison.Ordinal)||key.EndsWith("_TIMEOUT",StringComparison.Ordinal)||key=="ERROR"||key=="RESTORE_FAILURE_STAGE";
            DateTime previous;
            if(failure&&(!ReportTimes.TryGetValue(key,out previous)||DateTime.UtcNow-previous>=TimeSpan.FromMinutes(5))){
                ReportTimes[key]=DateTime.UtcNow;
                lastReport=null;string saved=ErrorReport.Save(reportDirectory,key,"系统版本："+Environment.OSVersion.Version+"\r\n最近诊断事件（不含密码、密钥、路径）：\r\n"+String.Join("\r\n",ReportTrace.ToArray()));
                lastReport=saved;
            }
        }
    }catch{}}
    static string Q(string s){return "\""+s+"\"";}
    static string PsLiteral(string s){return "'"+s.Replace("'","''")+"'";}
    sealed class Result {public int Exit;public string Out,Err;}
    static Result Run(string exe,string args,int ms,bool utf8){var pi=new ProcessStartInfo(exe,args){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory,RedirectStandardOutput=true,RedirectStandardError=true};if(utf8){pi.StandardOutputEncoding=Encoding.UTF8;pi.StandardErrorEncoding=Encoding.UTF8;}using(var p=Process.Start(pi)){var a=p.StandardOutput.ReadToEndAsync();var b=p.StandardError.ReadToEndAsync();if(!p.WaitForExit(ms)){try{p.Kill();}catch{}throw new System.TimeoutException("系统命令超时："+Path.GetFileName(exe));}if(!System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[]{a,b},5000))throw new System.TimeoutException("读取系统命令输出超时");return new Result{Exit=p.ExitCode,Out=a.Result,Err=b.Result};}}
    static string PS(string body){string script="$ErrorActionPreference='Stop'; try { Import-Module (Join-Path $PSHOME 'Modules\\AppLocker\\AppLocker.psd1') -ErrorAction Stop; "+body+"; exit 0 } catch { Write-Error $_ -ErrorAction Continue; exit 1 }";var r=Run(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),"-NoProfile -NonInteractive -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(script)),45000,true);if(r.Exit!=0){Log("APPLOCKER_COMMAND_ERROR="+r.Err+" "+r.Out);throw new InvalidOperationException("AppLocker 命令失败。请保留报告，不会继续启用。");}return r.Out.Trim('\uFEFF',' ','\r','\n','\t');}
    // Policy/task/event XML must never resolve external entities or accept DTDs.
    static System.Xml.XmlReaderSettings PolicyXmlSettings(){return new System.Xml.XmlReaderSettings{DtdProcessing=System.Xml.DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=64L*1024*1024};}
    static XDocument ParsePolicyXml(string text){using(var input=new StringReader(text))using(var reader=System.Xml.XmlReader.Create(input,PolicyXmlSettings()))return XDocument.Load(reader);}
    static XDocument LoadPolicyXml(string path){using(var input=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))using(var reader=System.Xml.XmlReader.Create(input,PolicyXmlSettings()))return XDocument.Load(reader);}
    static XDocument ReadPolicy(bool effective){string s=PS("Get-AppLockerPolicy -"+(effective?"Effective":"Local")+" -Xml");var x=ParsePolicyXml(s);if(x.Root==null||x.Root.Name.LocalName!="AppLockerPolicy")throw new InvalidDataException("AppLocker 策略输出异常");return x;}
    static void SetPolicy(string path){PS("Set-AppLockerPolicy -XmlPolicy "+PsLiteral(path));}
    // A slow computer-policy refresh is not proof of either success or failure to enforce.
    sealed class PolicyRefreshException:IOException {
        public PolicyRefreshException():base("Windows 组策略刷新未完成，请运行只读检查并保留报告。"){}
    }
    static void RefreshPolicy(string phase,bool recovering=false){
        var watch=Stopwatch.StartNew();
        try{
            var r=Run(Path.Combine(Environment.SystemDirectory,"gpupdate.exe"),"/target:computer /force /wait:120",150000,false);
            Log("GP_REFRESH phase="+phase+" EXIT="+r.Exit+" ELAPSED_MS="+watch.ElapsedMilliseconds+" "+r.Out+" "+r.Err);
            if(r.Exit==0)return;
        }catch(System.TimeoutException ex){Log("GP_REFRESH_TIMEOUT phase="+phase+" ELAPSED_MS="+watch.ElapsedMilliseconds+" "+ex.Message);}
        // Enable/login must never claim success when refresh failed. Recovery may
        // continue the converter and independent policy/probe checks; it must
        // not discard recovery records just because a refresh was attempted.
        if(!recovering)throw new PolicyRefreshException();
        Log("GP_REFRESH_RECOVERY_UNCONFIRMED phase="+phase+"; continuing independent restoration verification");
    }

    // VM-only: use the OS-owned policy converter task, not a new task or driver.
    const string ConverterTask=@"\Microsoft\Windows\AppID\PolicyConverter";
    static string ConverterBefore { get { return Path.Combine(Root,"converter-before.txt"); } }
    static bool ReadConverterEnabled(){
        var r=Run(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),"/Query /TN "+Q(ConverterTask)+" /XML",20000,false);
        Log("CONVERTER_QUERY_EXIT="+r.Exit+" "+r.Err);
        if(r.Exit!=0)throw new IOException("系统 PolicyConverter 任务无法读取");
        var doc=ParsePolicyXml(r.Out.Replace("\0","").Trim('\uFEFF',' ','\r','\n','\t'));
        var ns=doc.Root.Name.Namespace;
        var actions=doc.Root.Element(ns+"Actions");
        if(actions==null||actions.Elements().Count()!=1)throw new IOException("系统转换任务操作异常，不修改");
        var exec=actions.Element(ns+"Exec");
        if(exec==null)throw new IOException("系统转换任务不是预期的 EXE 操作，不修改");
        string command=((string)exec.Element(ns+"Command")??"").Trim().Trim('"');
        string expected=Path.Combine(Environment.SystemDirectory,"appidpolicyconverter.exe");
        if(!String.Equals(Environment.ExpandEnvironmentVariables(command),expected,StringComparison.OrdinalIgnoreCase)||!File.Exists(expected)||!String.IsNullOrWhiteSpace((string)exec.Element(ns+"Arguments")))throw new IOException("系统转换任务命令不符合预期，不修改");
        var settings=doc.Root.Element(ns+"Settings");
        if(settings==null)throw new IOException("系统转换任务设置缺失");
        string raw=(string)settings.Element(ns+"Enabled")??"true";
        bool enabled=System.Xml.XmlConvert.ToBoolean(raw);
        Log("CONVERTER_TASK_ENABLED="+enabled+" COMMAND="+command);
        return enabled;
    }
    static void RequestConverter(string phase){
        // Preserve the original enabled flag before any task changes. Recovery
        // runs the same OS task after restoring the policy, then restores the flag.
        if(!File.Exists(ConverterBefore)){
            bool before=ReadConverterEnabled();
            File.WriteAllText(ConverterBefore,before?"true":"false",Encoding.ASCII);
        }
        if(!ReadConverterEnabled()){
            if(Task("/Change /TN "+Q(ConverterTask)+" /Enable")!=0||!ReadConverterEnabled())throw new IOException("系统转换任务临时启用失败");
        }
        int rc=Task("/Run /TN "+Q(ConverterTask));
        Log("CONVERTER_RUN phase="+phase+" EXIT="+rc);
        if(rc!=0)throw new IOException("系统转换任务启动失败");
        // /Run reports submission, not completion. The actual probe remains decisive.
        Thread.Sleep(3000);
        Task("/Query /TN "+Q(ConverterTask)+" /V /FO LIST");
    }
    static bool RestoreConverter(){
        if(!File.Exists(ConverterBefore))return true;
        try{
            bool before=Boolean.Parse(File.ReadAllText(ConverterBefore));
            bool now=ReadConverterEnabled();
            if(now!=before&&Task("/Change /TN "+Q(ConverterTask)+(before?" /Enable":" /Disable"))!=0)return false;
            bool ok=ReadConverterEnabled()==before;
            Log("CONVERTER_TASK_RESTORED="+ok);
            if(ok)File.Delete(ConverterBefore);
            return ok;
        }catch(Exception ex){Log("CONVERTER_RESTORE_ERROR="+ex.Message);return false;}
    }
    static void DiagnoseExe(DateTime since){
        try{Task("/Query /TN "+Q(ConverterTask)+" /V /FO LIST");}catch(Exception ex){Log("CONVERTER_DIAG_ERROR="+ex.Message);}
        foreach(string channel in new[]{Channel,"Microsoft-Windows-AppLocker/MSI and Script"})try{var r=Run(Path.Combine(Environment.SystemDirectory,"wevtutil.exe"),"gl "+Q(channel),10000,false);Log("CHANNEL_CONFIG "+channel+" "+r.Out+" "+r.Err);}catch(Exception ex){Log("CHANNEL_DIAG_ERROR="+ex.Message);}
        try{string folder=Path.Combine(Environment.SystemDirectory,"AppLocker");if(Directory.Exists(folder))foreach(string f in Directory.GetFiles(folder))Log("CONVERTED_POLICY_FILE="+Path.GetFileName(f)+" bytes="+new FileInfo(f).Length+" UTC="+File.GetLastWriteTimeUtc(f).ToString("o"));}catch(Exception ex){Log("CONVERTED_POLICY_DIAG_ERROR="+ex.Message);}
        foreach(string service in new[]{"AppIDSvc","AppID","AppLockerFltr"})try{
            var r=Run(Path.Combine(Environment.SystemDirectory,"sc.exe"),"query "+service,10000,false);
            Log("APPLOCKER_COMPONENT "+service+" EXIT="+r.Exit+" "+r.Out+" "+r.Err);
        }catch(Exception ex){Log("APPLOCKER_COMPONENT_ERROR="+ex.Message);}
        foreach(string key in new[]{@"HKLM\Software\Policies\Microsoft\Windows\AppidPlugins",@"HKLM\System\CurrentControlSet\Control\Srp"})try{
            var d=Run(Path.Combine(Environment.SystemDirectory,"reg.exe"),"query "+Q(key)+" /s",10000,false);string output=d.Out+" "+d.Err;
            Log("APPLOCKER_REG_DIAG "+key+" EXIT="+d.Exit+" "+output.Substring(0,Math.Min(output.Length,16000)));
        }catch(Exception ex){Log("APPLOCKER_REG_DIAG_ERROR="+ex.Message);}
        foreach(string channel in new[]{Channel,"Microsoft-Windows-AppLocker/MSI and Script"})try{
            var q=new EventLogQuery(channel,PathType.LogName,"*[System[(EventID=8000 or EventID=8001 or EventID=8002 or EventID=8003 or EventID=8004 or EventID=8008)]]"){ReverseDirection=true};
            int count=0;using(var reader=new EventLogReader(q))for(int i=0;i<30;i++)using(var rec=reader.ReadEvent()){
                if(rec==null||!rec.TimeCreated.HasValue||rec.TimeCreated.Value.ToUniversalTime()<since.AddSeconds(-2))break;
                count++;Log("APPLOCKER_DIAG_EVENT channel="+channel+" id="+rec.Id+" xml="+rec.ToXml());
            }
            Log("APPLOCKER_DIAG_COUNT channel="+channel+" count="+count);
        }catch(Exception ex){Log("APPLOCKER_DIAG_ERROR="+ex.Message);}
    }
    // Give only the initiating user access to the entry and manager executable.
    // Recovery journals, service configuration and staged packages inherit the original admin/SYSTEM ACL.
    static void GrantEntryRead(){
        var user=new SecurityIdentifier(Sid);
        var dir=Directory.GetAccessControl(Root);
        dir.AddAccessRule(new FileSystemAccessRule(user,FileSystemRights.ReadAndExecute,InheritanceFlags.None,PropagationFlags.None,AccessControlType.Allow));
        Directory.SetAccessControl(Root,dir);
        foreach(string path in new[]{MsiEntry,Copy}){
            var acl=File.GetAccessControl(path);
            acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null));
            acl.AddAccessRule(new FileSystemAccessRule(user,FileSystemRights.ReadAndExecute,AccessControlType.Allow));
            File.SetAccessControl(path,acl);
        }
        Log("MSI_ENTRY_USER_RX_ONLY=True");
    }
    static IEnumerable<XElement> Collections(XDocument x){return x.Root.Elements("RuleCollection");}
    static bool Empty(XDocument x){return !x.Root.Elements().Any(e=>e.Name.LocalName!="RuleCollection")&&Collections(x).All(c=>!c.HasElements&&((string)c.Attribute("EnforcementMode")=="NotConfigured"||c.Attribute("EnforcementMode")==null));}
    // Compare semantic XML; ignore formatting and empty NotConfigured collections added by OS.
    static bool Same(XDocument a,XDocument b){return StoreEntry.Same(a,b);}
    static bool Legacy(){using(var lite=Registry.CurrentUser.OpenSubKey(@"Software\Classes\Msi.Package"))if(lite!=null)return true;using(var b=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))using(var p=b.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"))using(var s=b.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\InstallGuard"))using(var u=b.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System")){return Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"InstallGuard-Unified-v06-Trial"))||Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"InstallGuard-Unified-v061-Trial"))||Directory.Exists(Paths.InstallDir)||Directory.Exists(Paths.DataDir)||File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"InstallGuard-Direct-v05-Trial\pending"))||(p!=null&&p.GetValue("DefaultLevel")!=null)||s!=null||u==null||Convert.ToInt32(u.GetValue("ConsentPromptBehaviorAdmin",-1))==1;}}
    static T Locked<T>(Func<T> f){var sec=new MutexSecurity();foreach(var s in new[]{new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})sec.AddAccessRule(new MutexAccessRule(s,MutexRights.FullControl,AccessControlType.Allow));bool created,held=false;using(var m=new Mutex(false,@"Global\IG-Unified-v062-Operation",out created,sec)){try{try{held=m.WaitOne(90000);}catch(AbandonedMutexException){held=true;}if(!held)throw new System.TimeoutException("另一个设置或恢复操作正在执行");return f();}finally{if(held)m.ReleaseMutex();}}}
    static void SafeRoot(){if(!Directory.Exists(Root)||(File.GetAttributes(Root)&FileAttributes.ReparsePoint)!=0)throw new IOException("恢复目录异常");foreach(string f in new[]{Baseline,Policy,Journal,Copy})if(!File.Exists(f)||(File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0)throw new IOException("恢复文件缺失或异常："+Path.GetFileName(f));}
    static void CreateRoot(){if(Directory.Exists(Root)||File.Exists(Root))throw new IOException("存在上次保护记录，请先使用独立恢复工具");var sec=new DirectorySecurity();sec.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null));sec.SetAccessRuleProtection(true,false);foreach(var s in new[]{new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})sec.AddAccessRule(new FileSystemAccessRule(s,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));Directory.CreateDirectory(Root,sec);if((File.GetAttributes(Root)&FileAttributes.ReparsePoint)!=0)throw new IOException("保护目录异常");}
    static int Task(string a){var r=Run(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),a,20000,false);Log("SCHTASKS exit="+r.Exit+" "+a+" "+r.Out+" "+r.Err);return r.Exit;}
    static bool TaskExists(){return Task("/Query /TN "+Q(TaskName))==0;}
    static bool TaskAbsentVerified(string name){
        bool absent;string error;
        if(RecoveryChecks.TryRootTaskAbsent(name,out absent,out error)){Log("TASK_ABSENT_API name="+name+" result="+absent);return absent;}
        Log("TASK_ABSENT_API_UNAVAILABLE name="+name+" error="+error);
        var r=Run(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),"/Query /FO CSV /NH",30000,false);bool ok=r.Exit==0&&RecoveryChecks.TaskInventoryValid(r.Out)&&!RecoveryChecks.TaskListed(r.Out,name);Log("TASK_ABSENT_VERIFIED name="+name+" result="+ok+" inventory_exit="+r.Exit);return ok;
    }
    static bool RollbackTaskOwned(DateTime? deadline=null){
        var r=Run(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),"/Query /TN "+Q(TaskName)+" /XML",20000,false);if(r.Exit!=0)return false;
        var x=ParsePolicyXml(r.Out.Replace("\0","").Trim('\uFEFF',' ','\r','\n','\t'));var ns=x.Root.Name.Namespace;var actions=x.Root.Element(ns+"Actions");if(actions==null||actions.Elements().Count()!=1)return false;
        var exec=actions.Element(ns+"Exec");bool owned=exec!=null&&String.Equals(((string)exec.Element(ns+"Command")??"").Trim().Trim('"'),Copy,StringComparison.OrdinalIgnoreCase)&&(string)exec.Element(ns+"Arguments")=="--auto-restore";
        if(!owned||!deadline.HasValue)return owned;
        var principals=x.Root.Element(ns+"Principals");var triggers=x.Root.Element(ns+"Triggers");var settings=x.Root.Element(ns+"Settings");
        if(principals==null||principals.Elements().Count()!=1||triggers==null||triggers.Elements().Count()!=1||settings==null)return false;
        var principal=principals.Element(ns+"Principal");var trigger=triggers.Element(ns+"TimeTrigger");if(principal==null||trigger==null)return false;
        string account=(string)principal.Element(ns+"UserId");SecurityIdentifier sid;
        try{try{sid=new SecurityIdentifier(account);}catch(ArgumentException){sid=(SecurityIdentifier)new NTAccount(account).Translate(typeof(SecurityIdentifier));}}catch{return false;}
        DateTimeOffset at;return sid.IsWellKnown(WellKnownSidType.LocalSystemSid)&&System.Xml.XmlConvert.ToBoolean((string)settings.Element(ns+"Enabled")??"true")&&System.Xml.XmlConvert.ToBoolean((string)trigger.Element(ns+"Enabled")??"true")&&DateTimeOffset.TryParse((string)trigger.Element(ns+"StartBoundary"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeLocal,out at)&&Math.Abs((at.UtcDateTime-deadline.Value.ToUniversalTime()).TotalSeconds)<=1.0;
    }
    const string TrayTaskName="InstallGuard-Unified-v077-Tray";
    static string TrayTaskXml { get { return Path.Combine(Root,"tray-task.xml"); } }
    static bool TaskUserIsOwner(string value){
        if(String.IsNullOrEmpty(value))return false;
        try{SecurityIdentifier actual;try{actual=new SecurityIdentifier(value);}catch(ArgumentException){actual=(SecurityIdentifier)new NTAccount(value).Translate(typeof(SecurityIdentifier));}return actual.Value==RouteOwner;}catch{return false;}
    }
    static bool OwnTrayTask(bool verifyDeadline=false){
        if(!File.Exists(TrayTaskXml)||!File.Exists(Path.Combine(Root,"route-user.txt")))return false;
        var r=Run(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),"/Query /TN "+Q(TrayTaskName)+" /XML",20000,false);if(r.Exit!=0)return false;
        var x=ParsePolicyXml(r.Out.Replace("\0","").Trim('\uFEFF',' ','\r','\n','\t'));var ns=x.Root.Name.Namespace;
        var actions=x.Root.Element(ns+"Actions");var triggers=x.Root.Element(ns+"Triggers");var principals=x.Root.Element(ns+"Principals");
        if(actions==null||actions.Elements().Count()!=1||triggers==null||triggers.Elements().Count()!=1||principals==null||principals.Elements().Count()!=1)return false;
        var a=actions.Element(ns+"Exec");var t=triggers.Element(ns+"LogonTrigger");var principal=principals.Element(ns+"Principal");
        bool owned=a!=null&&t!=null&&principal!=null&&String.Equals(((string)a.Element(ns+"Command")??"").Trim().Trim('"'),Copy,StringComparison.OrdinalIgnoreCase)&&(string)a.Element(ns+"Arguments")=="--resume-ui"&&TaskUserIsOwner((string)t.Element(ns+"UserId"))&&TaskUserIsOwner((string)principal.Element(ns+"UserId"))&&(string)principal.Element(ns+"LogonType")=="InteractiveToken"&&(string)principal.Element(ns+"RunLevel")=="HighestAvailable";
        if(!owned||!verifyDeadline)return owned;
        var settings=x.Root.Element(ns+"Settings");
        return settings!=null&&System.Xml.XmlConvert.ToBoolean((string)settings.Element(ns+"Enabled")??"true")&&System.Xml.XmlConvert.ToBoolean((string)t.Element(ns+"Enabled")??"true")&&t.Element(ns+"EndBoundary")==null&&(string)settings.Element(ns+"ExecutionTimeLimit")=="PT0S";
    }
    static bool RemoveTrayTask(){
        if(!File.Exists(TrayTaskXml))return TaskAbsentVerified(TrayTaskName);
        if(!TaskAbsentVerified(TrayTaskName)){if(!OwnTrayTask()||Task("/Delete /TN "+Q(TrayTaskName)+" /F")!=0)return false;}
        if(!TaskAbsentVerified(TrayTaskName))return false;
        File.Delete(TrayTaskXml);Log("TRAY_TASK_REMOVED=True");return true;
    }
    static bool ArmTrayTask(DateTime until){
        try{
            if(!File.Exists(Journal)||DateTime.UtcNow>=until||Sid!=RouteOwner)throw new IOException("保护会话已结束，不能注册登录启动");
            if(!TaskAbsentVerified(TrayTaskName))throw new IOException("登录启动任务名称已占用");
            string owner=System.Security.SecurityElement.Escape(RouteOwner);
            string xml="<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><LogonTrigger><Enabled>true</Enabled><UserId>"+owner+"</UserId></LogonTrigger></Triggers><Principals><Principal id=\"Owner\"><UserId>"+owner+"</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings><Actions Context=\"Owner\"><Exec><Command>"+System.Security.SecurityElement.Escape(Copy)+"</Command><Arguments>--resume-ui</Arguments></Exec></Actions></Task>";
            File.WriteAllText(TrayTaskXml,xml,Encoding.Unicode);
            if(Task("/Create /TN "+Q(TrayTaskName)+" /XML "+Q(TrayTaskXml))!=0||!OwnTrayTask(true))throw new IOException("登录启动任务未核实");
            Log("TRAY_TASK_CONFIGURED=True");return true;
        }catch(Exception ex){Log("TRAY_TASK_ERROR="+ex.Message);try{RemoveTrayTask();}catch(Exception cleanup){Log("TRAY_TASK_CLEANUP_ERROR="+cleanup.Message);}return false;}
    }
    static bool RemoveRollbackTask(){if(!TaskAbsentVerified(TaskName)){if(!RollbackTaskOwned()||Task("/Delete /TN "+Q(TaskName)+" /F")!=0)return false;}return TaskAbsentVerified(TaskName);}
    const string MaintenanceTaskName="InstallGuard-Unified-v068-MaintenanceEnd";
    static DateTime Arm(){DateTime at=DateTime.Now.AddMinutes(15);string xml="<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><TimeTrigger><StartBoundary>"+at.ToString("yyyy-MM-ddTHH:mm:ss",CultureInfo.InvariantCulture)+"</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers><Principals><Principal id=\"System\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><Enabled>true</Enabled><ExecutionTimeLimit>PT15M</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>5</Count></RestartOnFailure></Settings><Actions Context=\"System\"><Exec><Command>"+System.Security.SecurityElement.Escape(Copy)+"</Command><Arguments>--auto-restore</Arguments></Exec></Actions></Task>";File.WriteAllText(TaskXml,xml,Encoding.Unicode);if(Task("/Create /TN "+Q(TaskName)+" /XML "+Q(TaskXml)+" /RU SYSTEM")!=0||!RollbackTaskOwned(at))throw new InvalidOperationException("未建立或核实初始化恢复任务，不启用策略");Log("ROLLBACK_ARMED="+at.ToString("o"));return at.ToUniversalTime();}
    internal static string MsiEntry { get { return Path.Combine(Root,"IGMsiEntry.exe"); } }
    static string Core { get { return Path.Combine(Root,"core","InstallGuard.exe"); } }
    static string BrowserMarker { get { return Path.Combine(Root,"browser.pending"); } }
    static string StageRoot { get { return Path.Combine(Root,"authorized"); } }
    static string ProbeRecord { get { return Path.Combine(Root,"probe-path.txt"); } }
    static string Probe { get { return Path.Combine(Root,"IGProbe.exe"); } }
    static string Client { get { return Path.Combine(Paths.InstallDir,"InstallGuardClient.exe"); } }
    static XElement Rule(string name,string sid,string path){return new XElement("FilePathRule",new XAttribute("Id",Guid.NewGuid()),new XAttribute("Name",name),new XAttribute("Description","InstallGuard v062 VM trial"),new XAttribute("UserOrGroupSid",sid),new XAttribute("Action","Allow"),new XElement("Conditions",new XElement("FilePathCondition",new XAttribute("Path",path))));}
    static XElement Collection(string kind,params XElement[] rules){return new XElement("RuleCollection",new XAttribute("Type",kind),new XAttribute("EnforcementMode","Enabled"),rules);}
    static XDocument MakePolicy(){
        var exe=Collection("Exe",Rule("IG062 Windows","S-1-1-0",@"%WINDIR%\*"),Rule("IG062 installed programs","S-1-1-0",@"%PROGRAMFILES%\*"),Rule("IG062 system account","S-1-5-18","*"));
        
        var appx=Collection("Appx",new XElement("FilePublisherRule",new XAttribute("Id",Guid.NewGuid()),new XAttribute("Name","IG062 allow signed packaged apps"),new XAttribute("Description","Allow other signed packaged apps"),new XAttribute("UserOrGroupSid","S-1-1-0"),new XAttribute("Action","Allow"),new XElement("Conditions",new XElement("FilePublisherCondition",new XAttribute("PublisherName","*"),new XAttribute("ProductName","*"),new XAttribute("BinaryName","*"),new XElement("BinaryVersionRange",new XAttribute("LowSection","*"),new XAttribute("HighSection","*"))))));
        appx.Add(StoreEntry.DenyRule());
        return new XDocument(new XElement("AppLockerPolicy",new XAttribute("Version","1"),exe,appx));
    }
    static string Hash(Stream stream){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant();}
    internal static string Hash(string path){using(var f=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read))return Hash(f);}
    static string ExpandPolicyPath(string path){
        if(String.IsNullOrEmpty(path))return "";
        string drive=Path.GetPathRoot(Environment.SystemDirectory).TrimEnd('\\');
        string value=System.Text.RegularExpressions.Regex.Replace(path,@"\A%OSDRIVE%",m=>drive,System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        value=System.Text.RegularExpressions.Regex.Replace(value,@"\A%WINDIR%",m=>Environment.GetFolderPath(Environment.SpecialFolder.Windows),System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        if(value.StartsWith(@"\\?\",StringComparison.Ordinal)||value.StartsWith(@"\??\",StringComparison.Ordinal))value=value.Substring(4);
        value=System.Text.RegularExpressions.Regex.Replace(value,@"\A%PROGRAMFILES%",m=>Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return value;
    }
    static string EventNode(XDocument doc,string name){var n=doc.Descendants().FirstOrDefault(x=>x.Name.LocalName==name||(x.Name.LocalName=="Data"&&(string)x.Attribute("Name")==name));return n==null?"":n.Value;}
    static string EventUser(XDocument doc){return EventNode(doc,"TargetUser").Trim();}
    static string EventFile(XDocument doc){string p=ExpandPolicyPath(EventNode(doc,"FullFilePath"));if(p.Length<3||p[1]!=':'||!File.Exists(p))p=ExpandPolicyPath(EventNode(doc,"FilePath"));return p;}
    static string CheckedFile(string p){
        if(String.IsNullOrWhiteSpace(p))throw new ArgumentException("文件路径为空。");
        p=Path.GetFullPath(p);string ext=Path.GetExtension(p).ToLowerInvariant();
        if(p.Length<3||p[1]!=':'||p.IndexOf(':',2)>=0||p.IndexOfAny(new[]{'|','\r','\n','*','?'})>=0||(ext!=".exe"&&ext!=".msi")||!File.Exists(p))throw new IOException("仅支持本地磁盘上的 EXE/MSI 文件。");
        for(string x=p;!String.IsNullOrEmpty(x);x=Path.GetDirectoryName(x))if((File.GetAttributes(x)&FileAttributes.ReparsePoint)!=0)throw new IOException("暂不支持链接或重定向文件路径。");
        if(p.StartsWith(Root+"\\",StringComparison.OrdinalIgnoreCase)||p.StartsWith(Paths.InstallDir+"\\",StringComparison.OrdinalIgnoreCase))throw new IOException("不能授权管控程序自身。");
        return p;
    }
    static string AppIdBefore { get { return Path.Combine(Root,"appidsvc-before.txt"); } }
    static void EnsureService(){using(var s=new ServiceController("AppIDSvc")){Log("APPIDSVC_BEFORE="+s.Status);File.WriteAllText(AppIdBefore,s.Status.ToString(),Encoding.ASCII);if(s.Status==ServiceControllerStatus.Stopped)s.Start();s.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(20));Log("APPIDSVC_RUNNING=True");}}
    static bool RestoreAppId(){if(!File.Exists(AppIdBefore))return true;try{using(var svc=new ServiceController("AppIDSvc")){
        string before=File.ReadAllText(AppIdBefore).Trim();
        if(before=="Stopped"&&svc.Status!=ServiceControllerStatus.Stopped){if(svc.CanStop&&svc.Status!=ServiceControllerStatus.StopPending)svc.Stop();svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(20));}
        else if(before=="Running"&&svc.Status==ServiceControllerStatus.Stopped){svc.Start();svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(20));}
        svc.Refresh();bool ok=svc.Status.ToString()==before;Log("APPIDSVC_AFTER="+svc.Status+" BEFORE="+before+" VERIFIED="+ok);return ok;
        }}catch(Exception ex){Log("APPIDSVC_STATE_NOT_RESTORED="+ex.Message);return false;}}
    static bool ServicePresent(){return !RecoveryChecks.ServiceAbsent();}
    static Result CoreRun(string args){string executable=args=="uninstall --purge"&&recoveryCoreOverride!=null?recoveryCoreOverride:Core;var r=Run(executable,args,120000,true);Log("CORE_COMMAND="+args+" EXIT="+r.Exit+"\n"+r.Out+"\n"+r.Err);return r;}
    static void CoreRequired(string args){var r=CoreRun(args);if(r.Exit!=0)throw new InvalidOperationException("授权服务操作失败："+args+"（详见报告）");}
    static void InstallProvisioned(string pw,string seed,string approvedIds){
        var pi=new ProcessStartInfo(Core,"install --trial --no-srp --quiet-enroll --admin-credentials-stdin"){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Path.GetDirectoryName(Core),RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
        using(var proc=Process.Start(pi)){
            var a=proc.StandardOutput.ReadToEndAsync();var b=proc.StandardError.ReadToEndAsync();
            proc.StandardInput.WriteLine(Convert.ToBase64String(Encoding.UTF8.GetBytes(pw)));proc.StandardInput.WriteLine(seed);proc.StandardInput.WriteLine(approvedIds);proc.StandardInput.Close();
            if(!proc.WaitForExit(120000)){try{proc.Kill();}catch{}throw new System.TimeoutException("授权服务初始化超时");}
            if(!System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[]{a,b},5000))throw new System.TimeoutException("授权服务输出超时");
            Log("PROVISIONED_INSTALL_EXIT="+proc.ExitCode); // Do not copy provisioning stdout/stderr into report.
            if(proc.ExitCode!=0)throw new InvalidOperationException("授权服务初始化失败，未开启保护。");
            Log("ADMIN_CREDENTIALS_PROVISIONED=True");
        }
    }
    static void DeleteProbe(){
        if(!File.Exists(ProbeRecord))return;
        string p=File.ReadAllText(ProbeRecord).Trim();
        if(File.Exists(p)){
            if(!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(p),@"\AIG062-Probe-[0-9a-f]{32}\.exe\z",System.Text.RegularExpressions.RegexOptions.IgnoreCase)||!File.Exists(Probe)||Hash(p)!=Hash(Probe))throw new IOException("测试探针归属未确认，保留原文件");
            for(string x=Path.GetFullPath(p);!String.IsNullOrEmpty(x);x=Path.GetDirectoryName(x))if((File.GetAttributes(x)&FileAttributes.ReparsePoint)!=0)throw new IOException("测试探针路径存在链接，拒绝删除");
            File.Delete(p);if(File.Exists(p))throw new IOException("测试探针仍存在");
        }
        File.Delete(ProbeRecord);
    }
    static string RecoveryPassword { get { return Path.Combine(Root,"recovery-password.hash"); } }
    static string RecoveryAttempts { get { return Path.Combine(Root,"recovery-attempts.txt"); } }
    static bool CheckRecoveryPassword(string value){return Locked(delegate{
        if(!File.Exists(Journal))return true; // no active policy: cleanup only
        SafeRoot();if(Sid!=RouteOwner)throw new InvalidOperationException("请使用部署时的管理员账户。");
        // The legacy fallback supports a still-active v0.7.2 deployment; new ones
        // retain an independent verifier even if the service has already been removed.
        string verifier=File.Exists(RecoveryPassword)?RecoveryPassword:Paths.PasswordFile;
        if(!File.Exists(verifier))throw new IOException("缺少恢复密码验证记录，无法确认授权。请保留恢复资料并由管理员排障。");
        if((File.GetAttributes(verifier)&FileAttributes.ReparsePoint)!=0||new FileInfo(verifier).Length>512)throw new IOException("恢复验证记录异常");
        int failures=0;long lockedUntil=0;
        if(File.Exists(RecoveryAttempts)){
            if((File.GetAttributes(RecoveryAttempts)&FileAttributes.ReparsePoint)!=0||new FileInfo(RecoveryAttempts).Length>64)throw new IOException("恢复尝试记录异常");
            string[] parts=File.ReadAllText(RecoveryAttempts).Split('|');
            if(parts.Length!=2||!Int32.TryParse(parts[0],out failures)||!Int64.TryParse(parts[1],out lockedUntil)||failures<0||failures>4||lockedUntil<0||lockedUntil>DateTime.MaxValue.Ticks)throw new IOException("恢复尝试记录异常");
        }
        long now=DateTime.UtcNow.Ticks;
        if(now<lockedUntil)throw new InvalidOperationException("卸载授权暂时锁定，请5分钟后重试。");
        string stored=File.ReadAllText(verifier);bool upgrade;
        if(value!=null&&value.Length>=8&&value.Length<=128&&PasswordStore.Verify(value,stored,out upgrade)){
            // Preserve an authenticated legacy verifier before deleting its service data, so a partial recovery can be retried.
            if(upgrade||!File.Exists(RecoveryPassword))LineFile.AtomicWrite(RecoveryPassword,Encoding.ASCII.GetBytes(upgrade?PasswordStore.Hash(value):stored));
            if(File.Exists(RecoveryAttempts))File.Delete(RecoveryAttempts);Log("MANUAL_RECOVERY_AUTH=True");return true;
        }
        failures++;if(failures>=5){failures=0;lockedUntil=DateTime.UtcNow.AddMinutes(5).Ticks;}else lockedUntil=0;
        LineFile.AtomicWrite(RecoveryAttempts,Encoding.ASCII.GetBytes(failures.ToString(CultureInfo.InvariantCulture)+"|"+lockedUntil.ToString(CultureInfo.InvariantCulture)));
        Log("MANUAL_RECOVERY_AUTH=False");return false;
    });}
    static bool AuthorizeManualRecovery(IWin32Window owner){
        if(!File.Exists(Journal))return true;
        if(system)throw new InvalidOperationException("系统自动恢复必须使用专用入口");
        using(var form=new Form()){
            Init(form,"管理员授权 · 停止保护",560,235);
            form.Controls.Add(L("停止保护或卸载将解除全部 InstallGuard 限制。请输入管理员独立固定密码（不接受6位动态码）。",20,16,520,66));
            var field=new TextBox{Left=20,Top=88,Width=520,UseSystemPasswordChar=true,MaxLength=128};form.Controls.Add(field);
            var msg=L("",20,125,520,34);form.Controls.Add(msg);
            var cancel=B("取消",20,174,135,40);cancel.DialogResult=DialogResult.Cancel;form.Controls.Add(cancel);form.CancelButton=cancel;
            var ok=B("授权并停止保护",305,174,235,40);Accent(ok);form.Controls.Add(ok);form.AcceptButton=ok;
            ok.Click+=delegate{string value=field.Text;field.Clear();try{if(CheckRecoveryPassword(value)){form.DialogResult=DialogResult.OK;return;}msg.Text="密码错误，保护未关闭。";}catch(Exception ex){msg.Text=ex.Message;}msg.ForeColor=Color.Firebrick;field.Focus();};
            return (owner==null?form.ShowDialog():form.ShowDialog(owner))==DialogResult.OK;
        }
    }
    static bool Restore(){return Locked(RestoreCore);}
    static bool RestoreAbortedSetup(){return Locked(delegate{if(ResidentCommitted()){Log("SETUP_WATCHDOG_SKIPPED_COMMITTED");return true;}return RestoreCore();});}
    static DateTime CommitResident(DateTime setupDeadline){return Locked(delegate{
        if(DateTime.UtcNow>=setupDeadline||!File.Exists(Journal)||!File.Exists(ExeReady)||!MsiRoute.Configured()||!File.Exists(BrowserMarker)||PipeClient.Send("PING",5000)!="OK|pong")throw new IOException("保护模块尚未全部通过配置验证，不能启用长期保护。");
        if(!ArmTrayTask(setupDeadline))throw new IOException("登录启动任务未确认，不能启用长期保护。");
        DateTime permanent=ResidentDeadline();
        LineFile.AtomicWrite(Expiry,Encoding.ASCII.GetBytes(permanent.ToString("o",CultureInfo.InvariantCulture)));
        LineFile.AtomicWrite(ResidentMarker,Encoding.ASCII.GetBytes("IG080-resident"));
        if(!RemoveRollbackTask()){
            File.Delete(ResidentMarker);LineFile.AtomicWrite(Expiry,Encoding.ASCII.GetBytes(setupDeadline.ToString("o",CultureInfo.InvariantCulture)));
            throw new IOException("初始化恢复任务未确认移除，不能启用长期保护。");
        }
        Log("RESIDENT_COMMITTED=True; no session expiry");return permanent;
    });}
    // Recovery of this trial only. An empty policy can leave the converted
    // kernel policy stale. Retain the journal until both execution probes pass.
    static XDocument RecoveryAuditPolicy(XDocument ours){
        var copy=new XDocument(ours);foreach(var c in Collections(copy))c.SetAttributeValue("EnforcementMode","AuditOnly");return copy;
    }
    static bool OwnedRecoveryPolicy(XDocument x,XDocument original,XDocument ours,XDocument audit){return Same(x,original)||Same(x,ours)||Same(x,audit)||StoreEntry.IsOpenVariant(x,ours);}
    static void VerifyRecoveryOwnership(XDocument original,XDocument ours,XDocument audit){
        if(!Empty(original)||!OwnedRecoveryPolicy(ReadPolicy(false),original,ours,audit)||!OwnedRecoveryPolicy(ReadPolicy(true),original,ours,audit))throw new IOException("发现非本工具策略，停止自动恢复，不覆盖其他规则。");
    }
    static string AuditTransition { get { return Path.Combine(Root,"restore-audit.xml"); } }
    static void EnsureRecoveryService(){
        // Never overwrite AppIdBefore during a retry.
        using(var svc=new ServiceController("AppIDSvc")){
            if(svc.Status==ServiceControllerStatus.StopPending)svc.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(20));
            if(svc.Status==ServiceControllerStatus.Stopped)svc.Start();
            svc.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(20));
        }
    }
    static void WaitRestoreConverter(string phase){
        // A successful /Run means submission only. Poll the native task API;
        // the actual executable probe remains the final source of truth.
        object service=null,folder=null,task=null;
        try{
            service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true));
            var flags=System.Reflection.BindingFlags.InvokeMethod;
            service.GetType().InvokeMember("Connect",flags,null,service,new object[]{null,null,null,null});
            folder=service.GetType().InvokeMember("GetFolder",flags,null,service,new object[]{@"\Microsoft\Windows\AppID"});
            task=folder.GetType().InvokeMember("GetTask",flags,null,folder,new object[]{"PolicyConverter"});
            for(int i=0;i<20;i++){
                int state=Convert.ToInt32(task.GetType().InvokeMember("State",System.Reflection.BindingFlags.GetProperty,null,task,null));
                if(state!=2&&state!=4){int result=Convert.ToInt32(task.GetType().InvokeMember("LastTaskResult",System.Reflection.BindingFlags.GetProperty,null,task,null));Log("RECOVERY_CONVERTER_RESULT phase="+phase+" state="+state+" result="+result);return;}
                Thread.Sleep(1000);
            }Log("RECOVERY_CONVERTER_WAIT_TIMEOUT phase="+phase);
        }catch(Exception ex){Log("RECOVERY_CONVERTER_WAIT_UNCONFIRMED="+ex.GetBaseException().Message);}
        finally{foreach(object value in new[]{task,folder,service})if(value!=null&&System.Runtime.InteropServices.Marshal.IsComObject(value))try{System.Runtime.InteropServices.Marshal.ReleaseComObject(value);}catch{}}
    }
    static void ConvertRestoredPolicy(string phase){EnsureRecoveryService();RefreshPolicy(phase,true);RequestConverter(phase);WaitRestoreConverter(phase);}
    static bool RestoreProbePassed(int attempts){
        if(!File.Exists(ProbeRecord)||!File.Exists(Probe))throw new IOException("缺少原始探针记录，无法核实实际恢复。");
        string path=File.ReadAllText(ProbeRecord).Trim();
        if(!File.Exists(path))throw new IOException("原始探针缺失，保留恢复记录。");
        if(!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(path),@"\AIG062-Probe-[0-9a-f]{32}\.exe\z",System.Text.RegularExpressions.RegexOptions.IgnoreCase))throw new IOException("恢复探针路径异常");
        for(string x=Path.GetFullPath(path);!String.IsNullOrEmpty(x);x=Path.GetDirectoryName(x))if((File.GetAttributes(x)&FileAttributes.ReparsePoint)!=0)throw new IOException("恢复探针路径存在链接");
        using(var verified=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
        if(Hash(verified)!=Hash(Probe))throw new IOException("原始探针内容不一致，保留恢复记录。");
        for(int i=0;i<attempts;i++){
            string direct=ProbeDirect(path),fresh=ProbeFresh(path),control=ProbeDirect(Probe);
            Log("EXE_RESTORE_PROBE attempt="+i+" DIRECT="+direct+" FRESH="+fresh+" CONTROL="+control);
            if(direct=="STARTED:73"&&fresh=="STARTED:73"&&control=="STARTED:73")return true;
            Thread.Sleep(1500);
        }return false;}
    }
    static bool RestoreExe(){
        if(!File.Exists(ExePending)){if(File.Exists(AuditTransition))throw new IOException("发现未确认的审核过渡记录，请使用独立恢复工具核查。");return RestoreConverter()&&RestoreAppId();}
        try{
            var original=LoadPolicyXml(Baseline);var ours=LoadPolicyXml(Policy);var audit=RecoveryAuditPolicy(ours);
            VerifyRecoveryOwnership(original,ours,audit);
            if(!File.Exists(AppIdBefore))throw new IOException("缺少 Application Identity 原始状态记录");
            if(!system&&Same(ReadPolicy(false),original)&&Empty(ReadPolicy(true))&&RestoreProbePassed(1)){
                if(!RestoreConverter()||!RestoreAppId()||!RestoreProbePassed(2))return false;
                if(File.Exists(AuditTransition))File.Delete(AuditTransition);
                if(File.Exists(ExeReady))File.Delete(ExeReady);File.Delete(ExePending);Log("EXE_RESTORE_ALREADY_CLEARED=True");return true;
            }
            EnsureRecoveryService();
            if(!Same(ReadPolicy(false),original))SetPolicy(Baseline);
            // Keep the service alive while clearing the converted rules.
            ConvertRestoredPolicy("restore");
            bool local=Same(ReadPolicy(false),original),effective=Empty(ReadPolicy(true));
            Log("LOCAL_BASELINE_RESTORED="+local+" EFFECTIVE_EMPTY="+effective);
            if(!local||!effective)throw new IOException("策略回读未恢复原状");
            bool pass=!system&&RestoreProbePassed(6);
            if(!system&&!pass){
                // Only when the original policy was empty and the current policy
                // is still ours/empty: publish our own rules in audit mode so
                // the converter sees a nonempty collection, then restore empty.
                VerifyRecoveryOwnership(original,ours,audit);
                audit.Save(AuditTransition);Log("EXE_RESTORE_AUDIT_TRANSITION_BEGIN");
                try{SetPolicy(AuditTransition);ConvertRestoredPolicy("restore-audit");Log("EXE_RESTORE_AUDIT_PROBE="+RestoreProbePassed(6));}
                finally{VerifyRecoveryOwnership(original,ours,audit);SetPolicy(Baseline);ConvertRestoredPolicy("restore-empty-after-audit");}
                if(!Same(ReadPolicy(false),original)||!Empty(ReadPolicy(true)))throw new IOException("审核过渡后原始策略未恢复");
                pass=RestoreProbePassed(6);
            }
            // Service state is restored even if the preceding probe was blocked.
            // Do not change driver startup types or delete Windows policy cache files.
            if(!RestoreConverter())throw new IOException("系统策略转换任务状态未恢复");
            if(!RestoreAppId())throw new IOException("Application Identity 原始服务状态未恢复");
            if(!Same(ReadPolicy(false),original)||!Empty(ReadPolicy(true)))throw new IOException("服务恢复后策略发生变化");
            if(system){Log("EXE_RESTORE_USER_VERIFICATION_REQUIRED: 已尝试恢复系统策略；需由部署账户实际执行探针核验，不能以 SYSTEM 代替。");return false;}
            bool finalProbe=RestoreProbePassed(6);
            Log("EXE_RESTORE_LIVE_VERIFIED="+finalProbe+" BEFORE_SERVICE_RESTORE="+pass);
            if(!finalProbe){Log("RECOVERY_RETRY_REQUIRED: 原始规则已恢复，但内核仍可能缓存限制；请正常重启后再次运行独立恢复工具。");return false;}
            if(File.Exists(AuditTransition))File.Delete(AuditTransition);
            if(File.Exists(ExeReady))File.Delete(ExeReady);File.Delete(ExePending);return true;
        }catch(Exception ex){Log("APPLOCKER_RESTORE_ERROR="+ex);return false;}
    }
    static bool RecoveryFailed(string reason){recoveryFailure=reason;Log("RESTORE_FAILURE_STAGE="+reason);return false;}
    static bool RestoreCore(){
        recoveryFailure="";
        if(!File.Exists(Journal)){
            Log("NO_PENDING_POLICY");bool clean=!File.Exists(AuditTransition)&&!File.Exists(ExePending)&&!File.Exists(ExeReady)&&!File.Exists(ConverterBefore)&&!File.Exists(BrowserMarker)&&!File.Exists(ProbeRecord)&&!ServicePresent()&&!Directory.Exists(Paths.DataDir)&&TaskAbsentVerified(TaskName)&&TaskAbsentVerified(MaintenanceTaskName)&&TaskAbsentVerified(TrayTaskName);return clean||RecoveryFailed("无待恢复记录，但仍有管控组件或任务未确认清除");
        }
        SafeRoot();if(!system&&Sid!=RouteOwner)throw new InvalidOperationException("请使用开启保护的同一管理员账户恢复");bool policyOk=false,browserOk=false,msiOk=false;
        var phaseClock=Stopwatch.StartNew();
        using(var gate=OperationGate.Enter()){if(File.Exists(ResidentMarker))File.Delete(ResidentMarker);try{policyOk=RestoreExe();}catch(Exception ex){Log("EXE_RESTORE_EXCEPTION="+ex);}}Log("RESTORE_STAGE_EXE="+policyOk);
        Log("TIMING_EXE_RESTORE_MS="+phaseClock.ElapsedMilliseconds);phaseClock.Restart();
        try{msiOk=!MsiRoute.Pending()||MsiRoute.Restore();Log("MSI_ROUTE_RESTORE="+msiOk);}catch(Exception ex){Log("MSI_ROUTE_RESTORE_ERROR="+ex);}
        Log("TIMING_MSI_RESTORE_MS="+phaseClock.ElapsedMilliseconds);phaseClock.Restart();
        try{
            if(File.Exists(BrowserMarker)){
                if(File.Exists(Paths.VersionFile)){
                    try{if(File.Exists(Paths.AuditLog))foreach(string line in File.ReadLines(Paths.AuditLog).Where(x=>x.Contains("MAINT_")||x.Contains("maintenance file authorization")||x.Contains("BROWSER_REFRESH_REQUEST reason=maintenance-")).Take(1000))Log("SERVICE_AUDIT "+line);}catch(Exception ex){Log("MAINT_AUDIT_COPY_ERROR="+ex.Message);}
                    CoreRequired("uninstall --purge");
                }
                browserOk=!ServicePresent()&&!Directory.Exists(Paths.DataDir);
                if(browserOk){File.Delete(BrowserMarker);Log("BROWSER_SERVICE_AND_DATA_REMOVED=True");}
            }else browserOk=!ServicePresent()&&!Directory.Exists(Paths.DataDir);
        }catch(Exception ex){Log("BROWSER_RESTORE_ERROR="+ex);}
        Log("TIMING_BROWSER_RESTORE_MS="+phaseClock.ElapsedMilliseconds);
        if(!policyOk||!browserOk||!msiOk){Log("RESTORE_COMPLETE=False EXE="+policyOk+" MSI="+msiOk+" BROWSER="+browserOk);return RecoveryFailed("恢复分项：软件执行限制"+(policyOk?"已恢复":"未确认")+"；MSI"+(msiOk?"已恢复":"未确认")+"；浏览器及服务"+(browserOk?"已恢复":"未确认")); }
        try{DeleteProbe();}catch(Exception ex){Log("PROBE_CLEANUP_ERROR="+ex);return RecoveryFailed("测试探针清理失败");}
        if(!RestoreAppId())return RecoveryFailed("Application Identity 服务状态未恢复");
        if(!TaskAbsentVerified(MaintenanceTaskName))return RecoveryFailed("维护计划任务未确认清除");
        if(!RemoveTrayTask())return RecoveryFailed("登录启动任务未确认清除");
        if(!RemoveRollbackTask())return RecoveryFailed("初始化恢复任务未确认清除");
        File.Delete(Journal);Log("POLICY_RESTORE_COMPLETE=True; installed files require cleanup; browser live state not verified");return true;
    }
    static string ProbeDirect(string file){uint previous=SetErrorMode(0x8003);try{using(var p=Process.Start(new ProcessStartInfo(file){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory})){if(!p.WaitForExit(10000))return "TIMEOUT";return "STARTED:"+p.ExitCode;}}catch(Win32Exception e){return "WIN32:"+e.NativeErrorCode;}finally{SetErrorMode(previous);}}
    static string ProbeFresh(string file){var r=Run(Probe,"--run "+Q(file),15000,false);return r.Out.Trim();}
    static FileStream LockVerifiedProbe(string file){
        for(string x=Path.GetFullPath(file);!String.IsNullOrEmpty(x);x=Path.GetDirectoryName(x))if((File.GetAttributes(x)&FileAttributes.ReparsePoint)!=0)throw new IOException("测试文件路径存在链接");
        var stream=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read);
        try{if(Hash(stream)!=Hash(Probe))throw new IOException("测试文件内容不一致，拒绝执行");return stream;}catch{stream.Dispose();throw;}
    }
    static string VerifiedProbeDirect(string file){using(var guard=LockVerifiedProbe(file))return ProbeDirect(file);}
    static string VerifiedProbeFresh(string file){using(var guard=LockVerifiedProbe(file))return ProbeFresh(file);}
    static bool ProbeEvent(string file,DateTime since,int id,string channel){
        try{var query=new EventLogQuery(channel,PathType.LogName,"*[System[(EventID="+id+")]]"){ReverseDirection=true};using(var reader=new EventLogReader(query))for(int i=0;i<120;i++){
            using(var rec=reader.ReadEvent()){if(rec==null)break;if(!rec.TimeCreated.HasValue||rec.TimeCreated.Value.ToUniversalTime()<since.AddSeconds(-1))break;
                var x=ParsePolicyXml(rec.ToXml());string path=EventFile(x),user=EventUser(x);Log("PROBE_EVENT id="+id+" path="+path+" user="+user);
                if(String.Equals(path,file,StringComparison.OrdinalIgnoreCase)&&user==Sid)return true;
                Log("PROBE_EVENT_UNMATCHED_XML="+rec.ToXml());}
        }}catch(Exception ex){Log("PROBE_EVENT_READ_ERROR="+ex);}
        return false;
    }
    static bool BlockedExe(string result){int code;return result.StartsWith("WIN32:",StringComparison.Ordinal)&&Int32.TryParse(result.Substring(6),out code)&&(code==1260||code==5);}
    static string Decision(string file){string text=PS("Test-AppLockerPolicy -XmlPolicy "+PsLiteral(Policy)+" -Path "+PsLiteral(file)+" -User "+PsLiteral(Sid)+" | Select-Object -ExpandProperty PolicyDecision");Log("POLICY_SIMULATION path="+file+" decision="+text);return text;}
    static bool MatchesOwnedExePolicy(){var locked=LoadPolicyXml(Policy);var current=ReadPolicy(true);return Same(current,locked)||StoreEntry.IsOpenVariant(current,locked);}
    static bool VerifyResidentExe(){
        try{if(!ResidentCommitted()||!File.Exists(ExeReady)||!File.Exists(ProbeRecord)||!MatchesOwnedExePolicy())return false;
            EnsureRecoveryService();string file=File.ReadAllText(ProbeRecord).Trim();
            if(!File.Exists(file)||Hash(file)!=Hash(Probe))return false;
            DateTime since=DateTime.UtcNow;for(int i=0;i<5;i++){
                string direct=VerifiedProbeDirect(file),fresh=VerifiedProbeFresh(file),control=VerifiedProbeDirect(Probe);
                bool ok=BlockedExe(direct)&&BlockedExe(fresh)&&control=="STARTED:73"&&ProbeEvent(file,since,8004,Channel);
                Log("RESIDENT_EXE_VERIFY="+ok+" DIRECT="+direct+" FRESH="+fresh+" CONTROL="+control);if(ok)return true;if(i==0){RefreshPolicy("resident-login");RequestConverter("resident-login");WaitRestoreConverter("resident-login");}Thread.Sleep(1000);
            }
        }catch(Exception ex){Log("RESIDENT_EXE_VERIFY_ERROR="+ex.Message);}return false;
    }
    static void EnableExe(){
        var original=ReadPolicy(false);if(!Empty(original)||!Empty(ReadPolicy(true)))throw new InvalidOperationException("已有 AppLocker 策略，未修改");
        original.Save(Baseline);
        string test=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"IG062-Probe-"+Guid.NewGuid().ToString("N")+".exe");File.WriteAllText(ProbeRecord,test,Encoding.UTF8);File.Copy(Probe,test);
        string baseOld=VerifiedProbeDirect(test),baseFresh=VerifiedProbeFresh(test);Log("BASELINE_DIRECT="+baseOld+" FRESH="+baseFresh);if(baseOld!="STARTED:73"||baseFresh!="STARTED:73")throw new InvalidOperationException("EXE 基线探针无法启动");
        if(Decision(test)!="DeniedByDefault"||Decision(Probe)!="Allowed"||Decision(Copy)!="Allowed")throw new InvalidOperationException("EXE 策略模拟不符");
        string storeCheck=PS("Import-Module (Join-Path $PSHOME 'Modules\\Appx\\Appx.psd1') -ErrorAction Stop; $store=Get-AppxPackage -Name Microsoft.WindowsStore; if($store){$result=@($store | Test-AppLockerPolicy -XmlPolicy "+PsLiteral(Policy)+"); if($result.Count -eq 0 -or @($result | Where-Object {$_.PolicyDecision -ne 'Denied'}).Count -ne 0){throw 'Store simulation failed'} }; $other=@(Get-AppxPackage | Where-Object {$_.Name -ne 'Microsoft.WindowsStore'} | Test-AppLockerPolicy -XmlPolicy "+PsLiteral(Policy)+" -Filter Denied,DeniedByDefault); if($other.Count -ne 0){throw 'Unexpected packaged app denial'}; 'STORE_SIMULATION_OK'");
        if(storeCheck!="STORE_SIMULATION_OK")throw new IOException("微软商城策略模拟未通过");Log("STORE_SIMULATION_OK");
        EnsureService();if(!Same(ReadPolicy(false),original)||!Empty(ReadPolicy(true)))throw new InvalidOperationException("启用前策略已改变");
        File.WriteAllText(ExePending,"pending",Encoding.ASCII);
        DateTime since=DateTime.UtcNow;using(var b=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))using(var k=b.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")){if(k!=null)Log("APPLOCKER_OS_EDITION="+k.GetValue("EditionID")+" BUILD="+k.GetValue("CurrentBuildNumber")+" UBR="+k.GetValue("UBR"));}SetPolicy(Policy);RefreshPolicy("enable");
        try{RequestConverter("enable");}catch(Exception ex){Log("CONVERTER_ENABLE_ERROR="+ex.Message);}
        bool local=Same(ReadPolicy(false),LoadPolicyXml(Policy));Log("LOCAL_POLICY_MATCH="+local);if(!local)throw new InvalidOperationException("EXE 本地策略回读不一致");
        bool active=false;for(int i=0;i<8;i++){if(Same(ReadPolicy(true),LoadPolicyXml(Policy))){active=true;break;}Thread.Sleep(1000);}Log("EFFECTIVE_POLICY_MATCH="+active);if(!active)throw new InvalidOperationException("EXE 有效策略不一致");
        string oldResult="",fresh="",control="";bool eventOk=false;
        for(int i=0;i<5;i++){oldResult=VerifiedProbeDirect(test);fresh=VerifiedProbeFresh(test);control=VerifiedProbeDirect(Probe);Log("ENFORCE attempt="+i+" DIRECT="+oldResult+" FRESH="+fresh+" CONTROL="+control);eventOk=ProbeEvent(test,since,8004,Channel);if(BlockedExe(oldResult)&&BlockedExe(fresh)&&control=="STARTED:73"&&eventOk)break;Thread.Sleep(1000);}
        bool pass=BlockedExe(oldResult)&&BlockedExe(fresh)&&control=="STARTED:73"&&eventOk;Log("EXE_ENFORCEMENT_VERIFIED="+pass+" EVENT_8004="+eventOk);DiagnoseExe(since);if(!pass)throw new InvalidOperationException("EXE 实测未通过（直接="+oldResult+"，新进程="+fresh+"，对照="+control+"，事件="+eventOk+"）");
        File.WriteAllText(ExeReady,"verified",Encoding.ASCII);
    }
    // Only remove a completed, recognizable trial. Never use this to clear active policy.
    static void CheckPlainTree(string path){
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("清理目录含链接，拒绝处理："+path);
        foreach(string f in Directory.GetFiles(path))if((File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0)throw new IOException("清理文件含链接："+f);
        foreach(string d in Directory.GetDirectories(path))CheckPlainTree(d);
    }
    static string CleanupMarker { get { return Path.Combine(Root,"cleanup.pending"); } }
    static string PrepareMarker { get { return Path.Combine(Root,"prepare.pending"); } }
    static bool HasStaged(){return Directory.Exists(StageRoot)&&Directory.GetFileSystemEntries(StageRoot).Length!=0;}
    static bool ExternalManager(){return !Path.GetFullPath(Application.ExecutablePath).StartsWith(Root+"\\",StringComparison.OrdinalIgnoreCase);}
    static void CheckStages(){
        if(!Directory.Exists(StageRoot))return;
        foreach(string d in Directory.GetDirectories(StageRoot)){
            Guid id; if(!Guid.TryParseExact(Path.GetFileName(d),"N",out id)||Directory.GetDirectories(d).Length!=0)throw new IOException("安装副本目录含未知内容，不自动删除："+d);
            string[] files=Directory.GetFiles(d);if(files.Length>1||files.Any(f=>!new[]{".exe",".msi"}.Contains(Path.GetExtension(f),StringComparer.OrdinalIgnoreCase)))throw new IOException("安装副本目录含未知文件，不自动删除："+d);
            // Require exclusive access as a conservative in-use check. This is not proof
            // that a completed MSI never needs the source again.
            foreach(string f in files)using(var handle=File.Open(f,FileMode.Open,FileAccess.Read,FileShare.None)){}
        }
        if(Directory.GetFiles(StageRoot).Length!=0)throw new IOException("安装副本目录含未知文件");
        var installers=Process.GetProcessesByName("msiexec");try{if(installers.Length!=0)throw new IOException("仍有 Windows Installer 进程，请等待安装完成或取消后重试。不要强制结束进程。");}finally{foreach(var proc in installers)proc.Dispose();}
    }
    static bool ProtectedManagerRunning(){
        var processes=Process.GetProcessesByName("IGUnified");
        try{foreach(var proc in processes)try{if(proc.Id!=Process.GetCurrentProcess().Id&&String.Equals(proc.MainModule.FileName,Copy,StringComparison.OrdinalIgnoreCase)&&!proc.HasExited)return true;}catch(Win32Exception){}catch(InvalidOperationException){}return false;}
        finally{foreach(var proc in processes)proc.Dispose();}
    }
    static void CleanupCompleted(bool deleteStaged=false){
        if(!Directory.Exists(Root)){
            if(ServicePresent()||Directory.Exists(Paths.DataDir)||Directory.Exists(Paths.InstallDir)||!TaskAbsentVerified(TaskName)||!TaskAbsentVerified(MaintenanceTaskName)||!TaskAbsentVerified(TrayTaskName))throw new IOException("存在无法确认归属的残留，不自动删除");
            return;
        }
        if(system||!ExternalManager()||File.Exists(Journal)||File.Exists(AuditTransition)||File.Exists(ExePending)||File.Exists(ExeReady)||File.Exists(ConverterBefore)||File.Exists(BrowserMarker)||ServicePresent()||Directory.Exists(Paths.DataDir)||!TaskAbsentVerified(TaskName)||!TaskAbsentVerified(MaintenanceTaskName)||!TaskAbsentVerified(TrayTaskName))throw new IOException("恢复尚未完成，请关闭安装窗口后重试停止保护并清理。");
        CheckPlainTree(Root);
        var waitClock=Stopwatch.StartNew();
        while(ProtectedManagerRunning()&&waitClock.ElapsedMilliseconds<30000)Thread.Sleep(250);
        if(ProtectedManagerRunning())throw new IOException("登录启动的管理窗口仍在运行，请从托盘打开并关闭，再重试清理。");
        bool retry=File.Exists(CleanupMarker);
        if(retry){if(File.ReadAllText(CleanupMarker).Trim()!=Sid)throw new IOException("清理记录不属于当前管理员");}
        else if(File.Exists(PrepareMarker)&&!File.Exists(TaskXml)&&!File.Exists(Expiry)){
            if(File.ReadAllText(PrepareMarker).Trim()!=Sid||HasStaged()||Directory.Exists(Paths.InstallDir)||!Empty(ReadPolicy(false))||!Empty(ReadPolicy(true)))throw new IOException("初始化中断的目录未确认安全，不自动删除");
            Log("INTERRUPTED_PREPARATION_CLEANUP=True");
        }
        else{
            if(!File.Exists(Baseline)||!File.Exists(Policy)||!File.Exists(Copy)||!File.Exists(Path.Combine(Root,"route-user.txt"))||RouteOwner!=Sid)throw new IOException("无法确认上次保护目录的归属");
            if(!Same(ReadPolicy(false),LoadPolicyXml(Baseline))||!Empty(ReadPolicy(true))||!MsiRoute.CleanBaseline())throw new IOException("AppLocker 或 MSI 恢复状态未确认，保留原文件");
            if(!RestoreAppId())throw new IOException("Application Identity 服务状态未恢复");
        }
        if(!MsiRoute.CleanBaseline()||!Empty(ReadPolicy(true))||File.Exists(ProbeRecord))throw new IOException("策略或测试探针仍未确认恢复");
        if(HasStaged()&&!deleteStaged)throw new IOException("安装副本尚未清理。请点击完整卸载并确认删除；实际安装的软件不会被撤销。");
        if(HasStaged())CheckStages();
        // Validate every known file before deleting anything. No recursive delete of
        // arbitrary installer output, junctions or unknown application files.
        string[] allowed={"baseline.xml","trial.xml","store-open.xml","IGUnified.exe","IGMsiEntry.exe","IGProbe.exe","task.xml","recovery.txt","route-user.txt","expires.txt","appidsvc-before.txt","cleanup.pending","prepare.pending","msi-route.restored","recovery-password.hash","recovery-attempts.txt","resident.ready","report-directory.txt"};
        foreach(string f in Directory.GetFiles(Root))if(!allowed.Contains(Path.GetFileName(f),StringComparer.OrdinalIgnoreCase))throw new IOException("保护目录存在未知文件："+Path.GetFileName(f));
        foreach(string d in Directory.GetDirectories(Root)){
            string name=Path.GetFileName(d);
            if(name!="core"&&name!="authorized")throw new IOException("保护目录存在未知文件夹："+name);
            if(name=="core"&&(Directory.GetDirectories(d).Length!=0||Directory.GetFiles(d).Any(f=>!new[]{"InstallGuard.exe","InstallGuardClient.exe"}.Contains(Path.GetFileName(f),StringComparer.OrdinalIgnoreCase))))throw new IOException("实验核心目录含未知内容");
        }
        if(Directory.Exists(Paths.InstallDir)){
            CheckPlainTree(Paths.InstallDir);
            if(Directory.GetDirectories(Paths.InstallDir).Length!=0)throw new IOException("核心目录含其他文件夹，拒绝清理");
            foreach(string f in Directory.GetFiles(Paths.InstallDir)){
                string name=Path.GetFileName(f),original=Path.Combine(Path.GetDirectoryName(Core),name);
                if(!new[]{"InstallGuard.exe","InstallGuardClient.exe"}.Contains(name,StringComparer.OrdinalIgnoreCase)||!File.Exists(original)||Hash(f)!=Hash(original))throw new IOException("核心文件归属未确认："+name);
            }
        }
        // Stop on any failure; keep a protected marker for idempotent retry, and
        // never remove the core backup before its installed counterpart.
        if(!retry)File.WriteAllText(CleanupMarker,Sid,Encoding.ASCII);
        if(Directory.Exists(Paths.InstallDir)){foreach(string f in Directory.GetFiles(Paths.InstallDir))File.Delete(f);Directory.Delete(Paths.InstallDir,false);}
        if(Directory.Exists(StageRoot)){foreach(string d in Directory.GetDirectories(StageRoot)){foreach(string f in Directory.GetFiles(d))File.Delete(f);Directory.Delete(d,false);}Directory.Delete(StageRoot,false);}
        string coreDir=Path.GetDirectoryName(Core);if(Directory.Exists(coreDir)){foreach(string f in Directory.GetFiles(coreDir))File.Delete(f);Directory.Delete(coreDir,false);}
        foreach(string f in Directory.GetFiles(Root))if(!String.Equals(f,CleanupMarker,StringComparison.OrdinalIgnoreCase)&&!String.Equals(f,Copy,StringComparison.OrdinalIgnoreCase))File.Delete(f);
        if(File.Exists(Copy))File.Delete(Copy);
        File.Delete(CleanupMarker);try{Directory.Delete(Root,false);}catch{if(Directory.Exists(Root))File.WriteAllText(CleanupMarker,Sid,Encoding.ASCII);throw;}
        Log("COMPLETED_TEST_CLEANUP=True");
    }

    // Only remove abandoned workspaces created by this version, under Program Files,
    // for the same deployment account. Never sweep by a filename prefix alone.
    static void CleanupAbandonedBootstraps(){
        string parent=Path.GetDirectoryName(Root);
        string current=Path.GetDirectoryName(Path.GetDirectoryName(Application.ExecutablePath));
        string admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null).Value;
        string sys=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null).Value;
        foreach(string folder in Directory.GetDirectories(parent,"InstallGuard-Bootstrap-*")){
            try{
                string name=Path.GetFileName(folder);Guid id;
                if(!Guid.TryParseExact(name.Substring("InstallGuard-Bootstrap-".Length),"N",out id))continue;
                if(String.Equals(folder,current,StringComparison.OrdinalIgnoreCase))continue;
                if((File.GetAttributes(folder)&FileAttributes.ReparsePoint)!=0)continue;
                var acl=Directory.GetAccessControl(folder,AccessControlSections.Access|AccessControlSections.Owner);
                if(!acl.AreAccessRulesProtected||((SecurityIdentifier)acl.GetOwner(typeof(SecurityIdentifier))).Value!=admins)continue;
                if(acl.GetAccessRules(true,true,typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(r=>r.AccessControlType==AccessControlType.Allow&&r.IdentityReference.Value!=admins&&r.IdentityReference.Value!=sys))continue;
                string marker=Path.Combine(folder,"bootstrap-owner.txt"),lease=Path.Combine(folder,"bootstrap.lock");
                if(!File.Exists(marker)||!File.Exists(lease)){Log("OLD_BOOTSTRAP_UNVERIFIED_ERROR");continue;}
                CheckPlainTree(folder);
                if(new FileInfo(marker).Length>256||File.ReadAllText(marker).Trim()!=Sid)continue;
                // The lease owner may have crashed while its GUI child is still alive.
                bool activeImage=false;
                foreach(string image in new[]{"IGUnified","IGProbe","IGMsiEntry","InstallGuard","InstallGuardClient","Start-InstallGuard"}){
                    var processes=Process.GetProcessesByName(image);
                    try{foreach(var proc in processes)try{
                        if(proc.MainModule.FileName.StartsWith(folder+"\\",StringComparison.OrdinalIgnoreCase))activeImage=true;
                    }catch(Win32Exception){activeImage=true;}catch(InvalidOperationException){}}
                    finally{foreach(var proc in processes)proc.Dispose();}
                }
                if(activeImage){Log("BOOTSTRAP_RETAINED_ACTIVE_IMAGE");continue;}
                using(var lockFile=File.Open(lease,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){
                    var allowed=new HashSet<string>(StringComparer.OrdinalIgnoreCase){"bootstrap.lock","bootstrap-owner.txt","Build-All.bat","build-core.bat","Console-Text.ps1","build-log.txt"};
                    var children=new Dictionary<string,string[]>(StringComparer.OrdinalIgnoreCase){
                        {"src",new[]{"Auth.cs","ChineseDialog.cs","ClientProgram.cs","Commands.cs","Common.cs","CrxFormat.cs","CrxPackage.cs","Launcher.cs","Maintenance.cs","MsiEntry.cs","MsiRelay.cs","MsiRoute.cs","OwnedPolicy.cs","PipeServer.cs","Policy.cs","Probe.cs","Program.cs","SelfTest.cs","Service.cs","Shared.cs","StartUi.cs","Totp.cs","UiLogic.cs","Unified.cs","UpdateCheck.cs","VersionInfo.cs","admin.manifest","msi-entry.manifest"}},
                        {"assets",new[]{"maintenance.ico","protected.ico","warning.ico"}},
                        {"bin",new[]{"IGUnified.exe","IGMsiEntry.exe","IGProbe.exe","InstallGuard.exe","InstallGuardClient.exe","Start-InstallGuard.exe","release-ready.txt"}}
                    };
                    if(Directory.GetFiles(folder).Any(f=>!allowed.Contains(Path.GetFileName(f))))continue;
                    bool known=true;
                    foreach(string d in Directory.GetDirectories(folder)){
                        string[] files;
                        if(!children.TryGetValue(Path.GetFileName(d),out files)||Directory.GetDirectories(d).Length!=0||Directory.GetFiles(d).Any(f=>!files.Contains(Path.GetFileName(f),StringComparer.OrdinalIgnoreCase))){known=false;break;}
                    }
                    if(!known){Log("BOOTSTRAP_UNKNOWN_FILES_ERROR");continue;}
                    foreach(string d in Directory.GetDirectories(folder)){foreach(string f in Directory.GetFiles(d))File.Delete(f);Directory.Delete(d,false);}
                    foreach(string f in Directory.GetFiles(folder))if(f!=marker&&f!=lease)File.Delete(f);
                }
                File.Delete(marker);File.Delete(lease);Directory.Delete(folder,false);Log("ABANDONED_BOOTSTRAP_REMOVED");
            }catch(IOException){Log("BOOTSTRAP_RETAINED_IN_USE_OR_UNVERIFIED");}catch(UnauthorizedAccessException){Log("BOOTSTRAP_RETAINED_ACCESS_DENIED");}
        }
        cleanupWorkspaceRemaining=Directory.GetDirectories(parent,"InstallGuard-Bootstrap-*").Any(d=>!String.Equals(d,current,StringComparison.OrdinalIgnoreCase));
        if(cleanupWorkspaceRemaining)Log("BOOTSTRAP_RESIDUAL_ERROR");
    }
    static bool FullUninstall(bool deleteStaged){return Locked(delegate{
        if(!RestoreCore())return false;
        CleanupCompleted(deleteStaged);
        CleanupAbandonedBootstraps();
        bool ok=!Directory.Exists(Root)&&!Directory.Exists(Paths.InstallDir)&&!Directory.Exists(Paths.DataDir)&&!ServicePresent()&&TaskAbsentVerified(TaskName)&&TaskAbsentVerified(MaintenanceTaskName)&&TaskAbsentVerified(TrayTaskName)&&MsiRoute.CleanBaseline()&&Empty(ReadPolicy(true));
        foreach(string old in Directory.GetDirectories(Path.GetDirectoryName(Root),Path.GetFileName(Root)+"-completed-*")){Log("PREVIOUS_ARCHIVE_REMAINS="+old);ok=false;}
        // Private extension-signing keys and diagnostic reports are user data;
        // never erase them silently. Installed software/extensions are not rolled back.
        Log("UNINSTALL_MANAGED_COMPONENTS_COMPLETE="+ok+"; user signing keys and reports preserved; browser live verification required");return ok||RecoveryFailed("策略已恢复，但托管组件或历史归档的最终核验未通过");
    });}
    // Self-contained removal: the running resident image cannot delete itself.
    // Start a restricted, randomly named sibling copy only AFTER authenticated restoration.
    const string CleanupPrefix="InstallGuard-Cleanup-";
    [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode,SetLastError=true)]
    [return:System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    static extern bool MoveFileEx(string existing,string replacement,int flags);
    static string CleanupWorkerFolder(){
        string folder=Path.GetDirectoryName(Path.GetFullPath(Application.ExecutablePath));
        string parent=Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)).TrimEnd('\\');
        string name=Path.GetFileName(folder);Guid id;
        if(!String.Equals(Path.GetDirectoryName(folder),parent,StringComparison.OrdinalIgnoreCase)||!name.StartsWith(CleanupPrefix,StringComparison.Ordinal)||!Guid.TryParseExact(name.Substring(CleanupPrefix.Length),"N",out id)||!String.Equals(Path.GetFileName(Application.ExecutablePath),"IGUnified.exe",StringComparison.OrdinalIgnoreCase))throw new IOException("清理入口无效");
        CheckPlainTree(folder);
        if(Directory.GetDirectories(folder).Length!=0||Directory.GetFiles(folder).Length!=1)throw new IOException("清理目录含未知文件");
        return folder;
    }
    static void StartResidentCleanup(){
        if(system||ExternalManager()||File.Exists(Journal)||!String.Equals(Path.GetFullPath(Application.ExecutablePath),Copy,StringComparison.OrdinalIgnoreCase))throw new IOException("请先授权并恢复保护，再清理程序文件");
        CheckPlainTree(Root);
        if(!File.Exists(Path.Combine(Root,"route-user.txt"))||RouteOwner!=Sid)throw new IOException("清理记录不属于当前管理员");
        string parent=Path.GetDirectoryName(Root),folder=Path.Combine(parent,CleanupPrefix+Guid.NewGuid().ToString("N"));
        if((File.GetAttributes(parent)&FileAttributes.ReparsePoint)!=0||Directory.Exists(folder)||File.Exists(folder))throw new IOException("清理目录异常");
        var acl=new DirectorySecurity();acl.SetAccessRuleProtection(true,false);
        foreach(var type in new[]{WellKnownSidType.LocalSystemSid,WellKnownSidType.BuiltinAdministratorsSid})acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(type,null),FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        Directory.CreateDirectory(folder,acl);string worker=Path.Combine(folder,"IGUnified.exe");
        try{CheckPlainTree(folder);File.Copy(Copy,worker,false);if(Hash(worker)!=Hash(Copy))throw new IOException("清理程序校验失败");
            using(var proc=Process.Start(new ProcessStartInfo(worker,"--cleanup-resident"){UseShellExecute=false,WorkingDirectory=folder})){if(proc==null)throw new IOException("无法启动清理程序");}
            Log("RESIDENT_CLEANUP_STARTED folder="+folder);
        }catch{try{if(File.Exists(worker))File.Delete(worker);Directory.Delete(folder,false);}catch{}throw;}
    }
    static bool QueueCleanupWorkerRemoval(string folder){
        // Windows releases the executable image only after exit. Queue an exact,
        // nonrecursive deletion as a fallback, then try immediate cleanup in a
        // built-in PowerShell process after this process exits. No user input.
        string file=Path.Combine(folder,"IGUnified.exe");
        bool deferred=MoveFileEx(file,null,4);if(deferred)deferred=MoveFileEx(folder,null,4);
        Log("CLEANUP_WORKER_REBOOT_FALLBACK="+deferred);
        try{
            string script="$ErrorActionPreference='Stop'; $p=Get-Process -Id "+Process.GetCurrentProcess().Id.ToString(CultureInfo.InvariantCulture)+" -ErrorAction SilentlyContinue; if($p){$p.WaitForExit(120000)|Out-Null}; $f="+PsLiteral(file)+"; $d="+PsLiteral(folder)+"; for($i=0;$i -lt 10;$i++){try{if(Test-Path -LiteralPath $f){Remove-Item -LiteralPath $f -Force}; if(Test-Path -LiteralPath $d){[IO.Directory]::Delete($d,$false)}; exit 0}catch{Start-Sleep -Milliseconds 500}}; exit 1";
            using(var proc=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),"-NoProfile -NonInteractive -EncodedCommand "+Convert.ToBase64String(Encoding.Unicode.GetBytes(script))){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory})){if(proc==null)throw new IOException("无法启动最终清理");}
        }catch(Exception ex){Log("CLEANUP_WORKER_REMOVE_ERROR="+ex.Message);}
        return deferred;
    }
    static void RunResidentCleanup(){
        string folder=CleanupWorkerFolder();
        // Never accept a cleanup-only command while any protection journal exists.
        // CleanupCompleted independently verifies ownership, policy, service and tasks.
        bool ok=Locked(delegate{if(File.Exists(Journal))throw new IOException("安装保护仍在运行，不能直接清理");return FullUninstall(true);});
        if(!ok)throw new IOException("程序清理未完成。请关闭相关窗口后重试。"+recoveryFailure);
        bool queued=QueueCleanupWorkerRemoval(folder);
        ChineseDialog.Show("安装保护已移除。已安装的软件和扩展不会被删除。请重新打开浏览器。"+(queued?"\n清理工具将在关闭此窗口后移除；若文件仍被占用，将在下次重启时清除。":"\n清理工具将在关闭此窗口后尝试移除；若仍有残留，请联系管理员。")+CleanupHint(),"卸载完成",MessageBoxButtons.OK,MessageBoxIcon.Information);
    }
    static bool ConfirmStagedCleanup(){if(!HasStaged())return true;return ChineseDialog.Show("检测到已授权的安装包副本。删除副本不会卸载已安装的软件；部分 MSI 后续修复可能需要原始安装包。请先关闭所有安装窗口并确保保留原安装包。是否删除这些 InstallGuard 副本？", "安装副本清理",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes;}
    static DateTime Enable(string password,string seed,bool deleteStaged,string approvedIds){return Locked(delegate{
        if(Directory.Exists(Root)&&!File.Exists(Journal))CleanupCompleted(deleteStaged);
        if(Legacy()||Directory.Exists(Root)||TaskExists()||!TaskAbsentVerified(TrayTaskName))throw new InvalidOperationException("发现旧版残留，请先使用独立恢复工具，不会覆盖原始记录。");
        string source=Path.GetDirectoryName(Application.ExecutablePath);foreach(string name in new[]{"InstallGuard.exe","InstallGuardClient.exe","IGProbe.exe","IGMsiEntry.exe"})if(!File.Exists(Path.Combine(source,name)))throw new FileNotFoundException("缺少编译结果："+name);
        CreateRoot();File.WriteAllText(PrepareMarker,Sid,Encoding.ASCII);LineFile.AtomicWrite(RecoveryPassword,Encoding.ASCII.GetBytes(PasswordStore.Hash(password)));Directory.CreateDirectory(Path.GetDirectoryName(Core));Directory.CreateDirectory(StageRoot);
        File.Copy(Application.ExecutablePath,Copy);File.Copy(Path.Combine(source,"IGMsiEntry.exe"),MsiEntry);GrantEntryRead();File.Copy(Path.Combine(source,"IGProbe.exe"),Probe);File.Copy(Path.Combine(source,"InstallGuard.exe"),Core);File.Copy(Path.Combine(source,"InstallGuardClient.exe"),Path.Combine(Path.GetDirectoryName(Core),"InstallGuardClient.exe"));
        new XDocument(new XElement("AppLockerPolicy",new XAttribute("Version","1"))).Save(Baseline);var lockedPolicy=MakePolicy();lockedPolicy.Save(Policy);StoreEntry.WithoutDeny(lockedPolicy).Save(StoreEntry.OpenFile);
        File.WriteAllText(Path.Combine(Root,"route-user.txt"),Sid,Encoding.ASCII);if(!String.IsNullOrWhiteSpace(reportDirectory)&&reportDirectory.Length<=1024)File.WriteAllText(ReportPathFile,reportDirectory,new UTF8Encoding(true));File.WriteAllText(Journal,"IG062 pending",Encoding.ASCII);File.Delete(PrepareMarker);
        try{
            DateTime end=Arm();File.WriteAllText(Expiry,end.ToString("o",CultureInfo.InvariantCulture),Encoding.ASCII);
            File.WriteAllText(BrowserMarker,"browser service installation pending",Encoding.ASCII);
            var phaseClock=Stopwatch.StartNew();InstallProvisioned(password,seed,approvedIds);Log("TIMING_PROVISION_MS="+phaseClock.ElapsedMilliseconds);phaseClock.Restart();string ping=PipeClient.Send("PING",5000);Log("AUTH_SERVICE_PING="+ping);if(ping!="OK|pong")throw new IOException("授权服务不可用");
            try{EnableExe();ExeStatus="真实探针已通过";}
            catch(Exception ex){ExeStatus="未开启："+ex.Message;Log("EXE_MODULE_ERROR="+ex);throw;}
            Log("TIMING_EXE_ENABLE_MS="+phaseClock.ElapsedMilliseconds);phaseClock.Restart();
            try{var entry=Run(MsiEntry,"--probe",10000,false);Log("MSI_ENTRY_BINARY_PROBE="+entry.Exit);if(entry.Exit!=73)throw new IOException("MSI 授权入口启动自检失败");MsiRoute.Enable();MsiStatus="入口已配置，待实际双击验证";Log("MSI_SHELL_CONFIGURED=True");}
            catch(Exception ex){MsiStatus="未开启："+ex.Message;Log("MSI_SHELL_ERROR="+ex);if(File.Exists(Path.Combine(Root,"msi-route.pending"))&&!MsiRoute.Restore())throw new IOException("MSI 恢复未确认");throw new IOException("MSI 安装保护开启失败，正在恢复原有设置。",ex);}
            Log("TIMING_MSI_ENABLE_MS="+phaseClock.ElapsedMilliseconds);
            if(DateTime.UtcNow>=end)throw new IOException("初始化超时，未开启长期保护");
            Log("MODULE_RESULTS EXE="+ExeStatus+" MSI="+MsiStatus+" BROWSER_CONFIGURED=True REAL_TEST_PENDING");return end;
        }catch{try{RestoreCore();}catch(Exception ex){Log("ROLLBACK_ERROR="+ex);}throw;}
    });}
    static string AuthorizeAndLaunch(string target,string expected,string code,DateTime expires,bool maintenance){return Locked(delegate{
        if(DateTime.UtcNow>=expires||!File.Exists(Journal)||!File.Exists(BrowserMarker))return "ERR|保护已结束";
        target=CheckedFile(target);
        bool isMsi=Path.GetExtension(target).Equals(".msi",StringComparison.OrdinalIgnoreCase);
        if(isMsi){if(!MsiRoute.Configured())return "ERR|MSI 授权入口未开启";}
        else if(!File.Exists(ExeReady)||!MatchesOwnedExePolicy())return "ERR|EXE 授权管控未开启或策略已改变";
        string folder=Path.Combine(StageRoot,Guid.NewGuid().ToString("N"));Directory.CreateDirectory(folder);string staged=Path.Combine(folder,Path.GetFileName(target));bool launched=false;
        try{
            using(var f=File.Open(target,FileMode.Open,FileAccess.Read,FileShare.Read))using(var d=new FileStream(staged,FileMode.CreateNew,FileAccess.Write,FileShare.None))f.CopyTo(d);
            using(var f=File.Open(staged,FileMode.Open,FileAccess.Read,FileShare.Read)){
                if(Hash(f)!=expected)return "ERR|文件已更换，请重新确认";
                string resp=PipeClient.Send((maintenance?"FILEMAINT|":"FILEAUTH|")+expected+":"+target+"|"+Protocol.EncodeCode(maintenance?"confirm":code),5000);if(resp==null||!resp.StartsWith("OK|",StringComparison.Ordinal))return resp??"ERR|授权服务没有响应";
                if(DateTime.UtcNow>=expires)return "ERR|保护已到期";
                bool msi=Path.GetExtension(staged).Equals(".msi",StringComparison.OrdinalIgnoreCase);
                var info=msi?new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"msiexec.exe"),"/i "+Q(staged)):new ProcessStartInfo(staged);
                info.UseShellExecute=false;info.WorkingDirectory=folder;
                using(var proc=Process.Start(info)){if(proc==null)throw new IOException("未启动安装程序");launched=true;Log("AUTHORIZED_STAGED_LAUNCH pid="+proc.Id+" type="+(msi?"MSI":"EXE")+" sha256="+expected);}
            }
            return "OK|已启动授权文件，不代表安装完成";
        }finally{if(!launched)try{Directory.Delete(folder,true);}catch{}}
    });}
    [STAThread] static void Main(string[] args){using(var id=WindowsIdentity.GetCurrent())system=id.IsSystem;try{
        if(!Admin()&&!system)throw new InvalidOperationException("请以管理员身份运行 InstallGuard");InitReportDirectory();
        if(!system&&((args.Length==1&&args[0]=="--cleanup-resident")||(args.Length==0&&Path.GetFileName(Path.GetDirectoryName(Application.ExecutablePath)).StartsWith(CleanupPrefix,StringComparison.Ordinal)))){RunResidentCleanup();return;}
        if(args.Length==1&&args[0]=="--repair-existing"&&!system){
            string folder=Path.GetDirectoryName(Path.GetFullPath(Application.ExecutablePath));
            string parent=Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)).TrimEnd('\\');
            if(!String.Equals(Path.GetDirectoryName(folder),parent,StringComparison.OrdinalIgnoreCase)||!Path.GetFileName(folder).StartsWith("InstallGuard-Recovery-v074-",StringComparison.Ordinal)||!ExternalManager())throw new IOException("请使用本版 Repair-Existing.bat 创建独立恢复入口");
            CheckPlainTree(folder);recoveryCoreOverride=Path.Combine(folder,"InstallGuard.exe");if(!File.Exists(recoveryCoreOverride))throw new FileNotFoundException("独立恢复核心缺失");
            bool cleanupOnly=false;
            if(File.Exists(Journal)){
                SafeRoot();
                // Older v0.7.2 may have removed its sole password verifier after
                // restoring policies but before final task/probe cleanup. Do not
                // waive authorization if any live protection remains unverified.
                if(Sid==RouteOwner&&!File.Exists(RecoveryPassword)&&!File.Exists(Paths.PasswordFile)&&!File.Exists(ExePending)&&!File.Exists(ExeReady)&&!File.Exists(ConverterBefore)&&!File.Exists(BrowserMarker)&&!ServicePresent()&&!Directory.Exists(Paths.DataDir)&&!MsiRoute.Pending()&&MsiRoute.CleanBaseline()&&Same(ReadPolicy(false),LoadPolicyXml(Baseline))&&Empty(ReadPolicy(true))){
                    cleanupOnly=true;Log("LEGACY_CLEANUP_ONLY_VERIFIED=True");
                }
            }
            if(!cleanupOnly&&!AuthorizeManualRecovery(null)){Environment.ExitCode=2;return;}
            Log("INDEPENDENT_REPAIR_START");bool remove=ConfirmStagedCleanup();bool ok=FullUninstall(remove);
            ChineseDialog.Show(ok?"本工具托管的系统策略和组件已恢复并移除。请关闭旧管理窗口、重新打开浏览器。"+CleanupHint():"恢复未完成。原恢复记录已保留，请发送错误报告。","独立恢复结果");Environment.ExitCode=ok?0:1;return;
        }
        if(args.Length==1&&(args[0]=="--restore"||args[0]=="--auto-restore")){if(args[0]=="--auto-restore"&&!system)throw new InvalidOperationException("自动恢复仅限系统计划任务");if(!system&&!AuthorizeManualRecovery(null)){Environment.ExitCode=2;return;}bool ok=args[0]=="--auto-restore"?RestoreAbortedSetup():Restore();if(!system)ChineseDialog.Show(ok?"系统策略恢复已确认。请关闭安装窗口，再使用“停止保护并清理”移除程序文件。":"恢复未确认，恢复记录已保留。请使用部署时的管理员账户重试并发送报告。","恢复结果");Environment.ExitCode=ok?0:1;return;}
        if(args.Length==1&&args[0]=="--uninstall"&&!system){if(!AuthorizeManualRecovery(null)){Environment.ExitCode=2;return;}bool remove=ConfirmStagedCleanup();if(!remove){Environment.ExitCode=2;return;}if(!ExternalManager()){if(!Restore())throw new IOException("系统恢复未完成："+recoveryFailure);StartResidentCleanup();return;}bool ok=FullUninstall(remove);ChineseDialog.Show(ok?"InstallGuard 管控组件已移除。请重新打开浏览器核实原有策略；已安装软件、扩展及自研签名密钥不会自动删除。":"恢复未确认，已保留恢复记录。请关闭相关窗口后重试并发送报告。","卸载结果");Environment.ExitCode=ok?0:1;return;}
        if(args.Length==2&&!system&&args[0].StartsWith("--msi-",StringComparison.Ordinal)){
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            if(!String.Equals(Application.ExecutablePath,Copy,StringComparison.OrdinalIgnoreCase)||Sid!=RouteOwner||!File.Exists(Journal)||!MsiRoute.RouteValid(args[0].Substring(6))||DateTime.UtcNow>=ReadExpiry())throw new InvalidOperationException("MSI 授权入口已失效，请恢复设置");
            if(!Path.GetExtension(args[1]).Equals(".msi",StringComparison.OrdinalIgnoreCase))throw new ArgumentException("只允许 MSI 文件");
            using(var home=new Home()){home.RouteMsi(args[1],ReadExpiry());}return;
        }
        bool silentResume=args.Length==1&&args[0]=="--resume-ui";
        bool openResume=args.Length==1&&args[0]=="--open-ui";
        bool resume=silentResume||openResume;
        if((args.Length!=0&&!resume)||system)throw new ArgumentException("启动参数无效");
        if(resume){if(!String.Equals(Path.GetFullPath(Application.ExecutablePath),Copy,StringComparison.OrdinalIgnoreCase)||!File.Exists(Journal)||Sid!=RouteOwner||!File.Exists(Expiry)||DateTime.UtcNow>=ReadExpiry())return;}
        var mutexAcl=new MutexSecurity();foreach(var sidType in new[]{WellKnownSidType.LocalSystemSid,WellKnownSidType.BuiltinAdministratorsSid})mutexAcl.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(sidType,null),MutexRights.FullControl,AccessControlType.Allow));
        bool created,held=false;using(var singleton=new Mutex(false,@"Local\InstallGuard-Manager-v077-"+Sid,out created,mutexAcl)){
            try{try{held=singleton.WaitOne(0);}catch(AbandonedMutexException){held=true;}if(!held){Log("MANAGER_ALREADY_RUNNING");if(openResume)ChineseDialog.Show("InstallGuard 已在后台运行，请双击任务栏右下角的盾牌图标。","InstallGuard");return;}
                Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);Log("START admin=True unified resident resume="+resume);using(var home=new Home(true,resume,silentResume)){if(silentResume)home.StartHidden();Application.Run(home);}
            }finally{if(held)singleton.ReleaseMutex();}
        }
    }catch(Exception ex){Log("ERROR="+ex);if(!system)ChineseDialog.Show("操作未完成，请联系管理员。"+ReportHint(),"操作未完成",MessageBoxButtons.OK,MessageBoxIcon.Warning);Environment.ExitCode=1;}}
    static Label L(string t,int x,int y,int w,int h){return new Label{Text=t,Left=x,Top=y,Width=w,Height=h};}
    static Button B(string t,int x,int y,int w,int h){return new Button{Text=t,Left=x,Top=y,Width=w,Height=h};}
    static void Init(Form f,string title,int w,int h){f.Text=title;f.Font=new Font("Microsoft YaHei UI",10);f.StartPosition=FormStartPosition.CenterScreen;f.ClientSize=new Size(w,h);f.FormBorderStyle=FormBorderStyle.FixedDialog;f.MaximizeBox=false;}
    static void Accent(Button b){b.BackColor=Color.FromArgb(31,99,192);b.ForeColor=Color.White;b.FlatStyle=FlatStyle.Flat;}
    // Presentation only: keep the original authorization and recovery handlers.
    static GraphicsPath HomeRound(RectangleF r,float radius){
        float d=Math.Min(radius*2,Math.Min(r.Width,r.Height));var path=new GraphicsPath();
        if(d<=0){path.AddRectangle(r);return path;}
        path.AddArc(r.X,r.Y,d,d,180,90);path.AddArc(r.Right-d,r.Y,d,d,270,90);
        path.AddArc(r.Right-d,r.Bottom-d,d,d,0,90);path.AddArc(r.X,r.Bottom-d,d,d,90,90);path.CloseFigure();return path;
    }
    sealed class HomeCard:Panel{
        public HomeCard(){DoubleBuffered=true;ResizeRedraw=true;BackColor=Color.FromArgb(235,239,242);}
        protected override void OnPaint(PaintEventArgs e){
            base.OnPaint(e);e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
            using(var path=HomeRound(new RectangleF(.5F,.5F,Width-1,Height-1),12*e.Graphics.DpiX/96F))
            using(var fill=new SolidBrush(Color.White))using(var edge=new Pen(Color.FromArgb(221,225,229))){e.Graphics.FillPath(fill,path);e.Graphics.DrawPath(edge,path);}
        }
    }
    sealed class HomeButton:Button{
        readonly bool primary;bool hover,down;
        public HomeButton(string text,bool primary){this.primary=primary;SetStyle(ControlStyles.UserPaint|ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw,true);Text=text;FlatStyle=FlatStyle.Flat;FlatAppearance.BorderSize=0;BackColor=Color.White;ForeColor=primary?Color.White:Color.FromArgb(51,65,85);Cursor=Cursors.Hand;UseVisualStyleBackColor=false;}
        protected override void OnMouseEnter(EventArgs e){base.OnMouseEnter(e);hover=true;Invalidate();}
        protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);hover=down=false;Invalidate();}
        protected override void OnMouseDown(MouseEventArgs e){base.OnMouseDown(e);if(e.Button==MouseButtons.Left){down=true;Invalidate();}}
        protected override void OnMouseUp(MouseEventArgs e){base.OnMouseUp(e);down=false;Invalidate();}
        protected override void OnMouseCaptureChanged(EventArgs e){base.OnMouseCaptureChanged(e);down=false;Invalidate();}
        protected override void OnPaint(PaintEventArgs e){
            e.Graphics.Clear(Color.White);e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
            Color fill=primary?(Enabled?(down?Color.FromArgb(38,38,38):hover?Color.FromArgb(46,46,46):Color.FromArgb(17,17,17)):Color.FromArgb(224,228,232)):(Enabled&&(hover||down)?Color.FromArgb(244,246,248):Color.White);
            Color ink=Enabled?(primary?Color.White:Color.FromArgb(51,65,85)):Color.FromArgb(139,149,163);
            using(var shape=HomeRound(new RectangleF(.5F,.5F,Width-1,Height-1),primary?Height/2F:8*e.Graphics.DpiX/96F))
            using(var brush=new SolidBrush(fill))using(var edge=new Pen(primary?fill:Color.FromArgb(221,225,229))){e.Graphics.FillPath(brush,shape);e.Graphics.DrawPath(edge,shape);}
            TextRenderer.DrawText(e.Graphics,Text,Font,ClientRectangle,ink,TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix);
            if(Focused&&ShowFocusCues){var r=ClientRectangle;r.Inflate(-8,-5);ControlPaint.DrawFocusRectangle(e.Graphics,r,ink,fill);}
        }
    }
    sealed class WindowGlyphButton:Button{
        readonly bool isClose;bool hover,down;
        public WindowGlyphButton(bool close,string name){
            isClose=close;AccessibleName=name;AccessibleRole=AccessibleRole.PushButton;TabStop=true;
            SetStyle(ControlStyles.UserPaint|ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.ResizeRedraw,true);
            FlatStyle=FlatStyle.Flat;FlatAppearance.BorderSize=0;BackColor=Color.White;UseVisualStyleBackColor=false;
        }
        protected override void OnMouseEnter(EventArgs e){base.OnMouseEnter(e);hover=true;Invalidate();}
        protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);hover=down=false;Invalidate();}
        protected override void OnMouseDown(MouseEventArgs e){base.OnMouseDown(e);if(e.Button==MouseButtons.Left){down=true;Invalidate();}}
        protected override void OnMouseUp(MouseEventArgs e){base.OnMouseUp(e);down=false;Invalidate();}
        protected override void OnMouseCaptureChanged(EventArgs e){base.OnMouseCaptureChanged(e);down=false;Invalidate();}
        protected override void OnGotFocus(EventArgs e){base.OnGotFocus(e);Invalidate();}
        protected override void OnLostFocus(EventArgs e){base.OnLostFocus(e);Invalidate();}
        protected override void OnPaint(PaintEventArgs e){
            e.Graphics.Clear(Color.White);e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
            float scale=e.Graphics.DpiX/96F;
            Color ink=Color.FromArgb(100,116,139);
            if(hover||down){
                Color fill=isClose?(down?Color.FromArgb(183,30,46):Color.FromArgb(220,38,56)):(down?Color.FromArgb(225,231,237):Color.FromArgb(241,245,249));
                using(var shape=HomeRound(new RectangleF(1,1,Width-2,Height-2),6*scale))using(var brush=new SolidBrush(fill))e.Graphics.FillPath(brush,shape);
                ink=isClose?Color.White:Color.FromArgb(38,51,68);
            }
            float x=Width/2F,y=Height/2F,d=4.8F*scale;
            using(var pen=new Pen(ink,Math.Max(1.15F,1.25F*scale))){pen.StartCap=LineCap.Round;pen.EndCap=LineCap.Round;
                if(isClose){e.Graphics.DrawLine(pen,x-d,y-d,x+d,y+d);e.Graphics.DrawLine(pen,x-d,y+d,x+d,y-d);}
                else e.Graphics.DrawLine(pen,x-d,y,x+d,y);
            }
            if(Focused&&ShowFocusCues){using(var p=HomeRound(new RectangleF(2,2,Width-4,Height-4),5*scale))using(var pen=new Pen(Color.FromArgb(115,148,190),Math.Max(1F,scale)))e.Graphics.DrawPath(pen,p);}
        }
    }
    sealed class Home:Form{
        TextBox password,repeat,seed;Label status;Button on,off,maintenanceOn;Panel setup;Label maintenanceStatus;bool maintenanceBusy,maintenancePolling,maintenanceActionPending;int maintenanceTick;int maintenanceRemaining;bool maintenanceKnown;EventLogWatcher exeWatch,storeWatch;DateTime lastStorePopup;DateTime end,started;bool running,busy,working,recoveryFailed;string userSid=Sid;System.Windows.Forms.Timer timer;string lastPath="";DateTime lastPopup;
        NotifyIcon tray;ContextMenuStrip trayMenu;ToolStripMenuItem trayAction;LinkLabel updateLink;bool updateBusy,autoResume,residentExeVerified,hideOnStartup,allowWindowShow;DateTime nextUpdateUtc=DateTime.UtcNow.AddHours(12);string notifiedUpdate="";Icon protectedIcon,maintenanceIcon,warningIcon;
        MsiRelay msiRelay;bool installerPickerOpen;
        HomeCard card;Label stateTitle,stateDescription;PictureBox stateShield,brandShield;
        Bitmap greenShield,orangeShield,redShield,smallShield;bool? activeLayout;bool? cleanupLayout;bool homeInitialized;
        ContextMenuStrip adminMenu;ToolStripMenuItem adminStop;int shieldClicks;long shieldFirstClick;
        bool extensionReviewBusy;
        const int AdminClickCount=7;const int AdminClickWindowMs=5000;
        static readonly Color HomeInk=Color.FromArgb(25,35,48),HomeMuted=Color.FromArgb(104,121,146),HomeGreen=Color.FromArgb(8,133,95),HomeOrange=Color.FromArgb(160,94,15),HomeRed=Color.FromArgb(183,53,53);
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool ReleaseCapture();
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr hwnd,int msg,IntPtr wParam,IntPtr lParam);
        protected override CreateParams CreateParams {get{var p=base.CreateParams;p.Style|=0x00080000|0x00020000;return p;}}
        void DragHome(object sender,MouseEventArgs e){if(e.Button==MouseButtons.Left){ReleaseCapture();SendMessage(Handle,0xA1,new IntPtr(2),IntPtr.Zero);}}
        static Label HomeLabel(string t,int x,int y,int w,int h,Color color,ContentAlignment align){var l=L(t,x,y,w,h);l.BackColor=Color.White;l.ForeColor=color;l.TextAlign=align;return l;}
        Button ChromeButton(bool close,string name,int x){return new WindowGlyphButton(close,name){Left=x,Top=10,Width=34,Height=32,Anchor=AnchorStyles.Top|AnchorStyles.Right};}
        static Bitmap ShieldBitmap(string name,Icon fallback,int size){using(var ico=LoadShield(name,fallback,new Size(size,size)))return ico.ToBitmap();}
        int HomePx(int n){return (int)Math.Round(n*(homeInitialized?CurrentAutoScaleDimensions.Width:96F)/96F);}
        void LayoutHome(bool active,bool cleanup){
            if(activeLayout==active&&cleanupLayout==cleanup)return;activeLayout=active;cleanupLayout=cleanup;
            SuspendLayout();card.SuspendLayout();try{
                int height=active?(cleanup?416:364):(cleanup?522:470);
                ClientSize=new Size(HomePx(640),HomePx(height));
                card.SetBounds(HomePx(12),HomePx(12),ClientSize.Width-2*HomePx(12),ClientSize.Height-2*HomePx(12));
                off.Top=HomePx(active?334:440);
            }finally{card.ResumeLayout();ResumeLayout();}
        }
        bool HomeReady(){return running&&residentExeVerified&&maintenanceKnown&&maintenanceRemaining==0&&File.Exists(ExeReady)&&MsiStatus!="未检查"&&!MsiStatus.StartsWith("未开启",StringComparison.Ordinal);}
        void SyncHomeStatus(){
            if(stateTitle==null)return;
            string raw=status.Text??"",detail=maintenanceStatus.Text??"",title=raw,description="";
            int split=raw.IndexOf('\n');if(split>=0){title=raw.Substring(0,split);description=raw.Substring(split+1);}
            Color color=HomeMuted;Bitmap image=redShield;
            if(working||maintenanceBusy){image=orangeShield;title="正在处理";description=working&&raw.StartsWith("正在",StringComparison.Ordinal)?raw:maintenanceBusy?"正在更新授权状态…":"正在处理保护设置。";if(String.IsNullOrWhiteSpace(description))description="请等待操作完成。";}
            else if(title=="保护已开启"&&HomeReady()){color=HomeGreen;image=greenShield;}
            else if(title=="临时授权中"&&running&&maintenanceKnown&&maintenanceRemaining>0){color=HomeOrange;image=orangeShield;description=detail+"\n浏览器可能仍需重新加载策略。";}
            else if(title=="保护未开启"||title=="可重新开启保护。"){title="保护未开启";description="设置管理员密码和动态码密钥后开启保护。";color=HomeRed;}
            else {color=HomeRed;description=raw=="临时授权中"&&!maintenanceKnown?"授权状态无法确认，请立即恢复保护。":raw;title=running||recoveryFailed||File.Exists(Journal)?"保护异常":"保护未开启";if(!String.IsNullOrWhiteSpace(detail)&&running)description+=(description.Length==0?"":"\n")+detail;}
            if(stateTitle.Text!=title)stateTitle.Text=title;if(stateTitle.ForeColor!=color)stateTitle.ForeColor=color;if(stateDescription.Text!=description)stateDescription.Text=description;if(stateDescription.ForeColor!=HomeMuted)stateDescription.ForeColor=HomeMuted;if(!Object.ReferenceEquals(stateShield.Image,image))stateShield.Image=image;
        }
        public Home(bool withTray=false,bool resume=false,bool silent=false){
            SuspendLayout();DoubleBuffered=true;autoResume=resume;hideOnStartup=silent;Init(this,"InstallGuard V"+ReleaseInfo.Version,640,470);AutoScaleMode=AutoScaleMode.Dpi;AutoScaleDimensions=new SizeF(96F,96F);FormBorderStyle=FormBorderStyle.None;BackColor=Color.FromArgb(235,239,242);MaximizeBox=false;MinimizeBox=true;ClientSize=new Size(640,470);
            card=new HomeCard{Left=12,Top=12,Width=616,Height=446,Anchor=AnchorStyles.Top|AnchorStyles.Left};Controls.Add(card);
            greenShield=ShieldBitmap("protected",SystemIcons.Shield,64);orangeShield=ShieldBitmap("maintenance",SystemIcons.Warning,64);redShield=ShieldBitmap("warning",SystemIcons.Warning,64);smallShield=ShieldBitmap("protected",SystemIcons.Shield,16);
            brandShield=new PictureBox{Left=16,Top=20,Width=16,Height=16,Image=smallShield,SizeMode=PictureBoxSizeMode.Zoom,BackColor=Color.White,AccessibleName="InstallGuard"};card.Controls.Add(brandShield);brandShield.MouseDown+=DragHome;
            var brand=HomeLabel("InstallGuard V"+ReleaseInfo.Version,40,10,480,36,Color.FromArgb(51,65,85),ContentAlignment.MiddleLeft);brand.Font=new Font("Segoe UI",10F);card.Controls.Add(brand);brand.MouseDown+=DragHome;card.MouseDown+=DragHome;
            var minimize=ChromeButton(false,"最小化",532);var close=ChromeButton(true,"关闭窗口",568);card.Controls.Add(minimize);card.Controls.Add(close);minimize.Click+=delegate{WindowState=FormWindowState.Minimized;};close.Click+=delegate{Close();};
            var heading=HomeLabel("安装保护",16,53,400,40,HomeInk,ContentAlignment.MiddleLeft);heading.Font=new Font(Font.FontFamily,17F,FontStyle.Bold);card.Controls.Add(heading);
            if(withTray){updateLink=new LinkLabel{Text="检查更新",Left=482,Top=61,Width=116,Height=25,TextAlign=ContentAlignment.MiddleRight,LinkColor=Color.FromArgb(29,93,190),ActiveLinkColor=Color.FromArgb(23,71,150),VisitedLinkColor=Color.FromArgb(29,93,190),BackColor=Color.White};card.Controls.Add(updateLink);updateLink.LinkClicked+=async delegate{await CheckUpdate(true);};}
            stateShield=new PictureBox{Left=276,Top=117,Width=64,Height=64,SizeMode=PictureBoxSizeMode.Zoom,BackColor=Color.White,AccessibleName="保护状态图标"};card.Controls.Add(stateShield);stateShield.MouseUp+=ShieldMouseUp;
            stateTitle=HomeLabel("保护未开启",16,192,584,31,HomeRed,ContentAlignment.MiddleCenter);stateTitle.Font=new Font(Font.FontFamily,14F,FontStyle.Bold);card.Controls.Add(stateTitle);
            stateDescription=HomeLabel("",16,230,584,44,HomeMuted,ContentAlignment.TopCenter);stateDescription.Font=new Font(Font.FontFamily,10F);card.Controls.Add(stateDescription);
            // Original status strings also serve existing error dialogs. Only their visual presentation changes.
            status=L("保护未开启",0,0,1,1);status.Visible=false;Controls.Add(status);
            maintenanceStatus=L("",0,0,1,1);maintenanceStatus.Visible=false;Controls.Add(maintenanceStatus);
            setup=new Panel{Left=16,Top=278,Width=584,Height=105,BackColor=Color.White};card.Controls.Add(setup);
            setup.Controls.Add(HomeLabel("管理员密码",0,3,200,26,HomeInk,ContentAlignment.MiddleLeft));password=new TextBox{Left=206,Top=3,Width=376,UseSystemPasswordChar=true,MaxLength=128};setup.Controls.Add(password);
            setup.Controls.Add(HomeLabel("确认密码",0,38,200,26,HomeInk,ContentAlignment.MiddleLeft));repeat=new TextBox{Left=206,Top=38,Width=376,UseSystemPasswordChar=true,MaxLength=128};setup.Controls.Add(repeat);
            setup.Controls.Add(HomeLabel("动态码密钥（32位）",0,73,200,26,HomeInk,ContentAlignment.MiddleLeft));seed=new TextBox{Left=206,Top=73,Width=376,UseSystemPasswordChar=true,MaxLength=32};setup.Controls.Add(seed);
            on=new HomeButton("开启保护",true);on.SetBounds(16,390,584,40);card.Controls.Add(on);
            maintenanceOn=new HomeButton("临时授权（默认5分钟）",true);maintenanceOn.SetBounds(16,282,584,36);card.Controls.Add(maintenanceOn);
            off=new HomeButton("停止保护并清理",false);off.SetBounds(16,440,584,44);card.Controls.Add(off);
            status.TextChanged+=delegate{SyncHomeStatus();};maintenanceStatus.TextChanged+=delegate{SyncHomeStatus();};
            maintenanceOn.Click+=async delegate{await HandleMaintenanceAction();};
            on.Click+=async delegate{await StartTrial();};off.Click+=async delegate{await Finish();};
            adminMenu=new ContextMenuStrip();
            adminStop=new ToolStripMenuItem("停止保护并清理",null,async delegate{await Finish();});adminMenu.Items.Add(adminStop);
            if(withTray){
                trayMenu=new ContextMenuStrip();trayMenu.Items.Add("打开管理窗口",null,delegate{ShowManager();});
                trayAction=new ToolStripMenuItem("临时授权",null,async delegate{ShowManager();await HandleMaintenanceAction();});trayMenu.Items.Add(trayAction);
                trayMenu.Items.Add("安装软件…",null,delegate{PickInstaller();});
                trayMenu.Items.Add("检查更新",null,async delegate{ShowManager();await CheckUpdate(true);});
                protectedIcon=LoadShield("protected",SystemIcons.Shield);maintenanceIcon=LoadShield("maintenance",SystemIcons.Warning);warningIcon=LoadShield("warning",SystemIcons.Warning);Icon=protectedIcon;tray=new NotifyIcon{Icon=warningIcon,Text="InstallGuard：保护未开启",ContextMenuStrip=trayMenu,Visible=true};tray.DoubleClick+=delegate{ShowManager();};
                Resize+=delegate{if(WindowState==FormWindowState.Minimized&&running&&!working&&!busy&&!maintenanceBusy)Hide();};
                if(!hideOnStartup)Shown+=async delegate{await StartupAsync();};
                FormClosed+=delegate{if(tray!=null){tray.Visible=false;tray.Dispose();tray=null;}if(trayMenu!=null)trayMenu.Dispose();foreach(var shield in new[]{protectedIcon,maintenanceIcon,warningIcon})if(shield!=null)shield.Dispose();};
            }
            FormClosing+=delegate(object s,FormClosingEventArgs e){
                if(e.CloseReason==CloseReason.WindowsShutDown){StopWatchers();if(timer!=null)timer.Stop();return;}
                if(working||busy||maintenanceBusy||extensionReviewBusy){e.Cancel=true;ChineseDialog.Show(this,"操作正在执行，请等待结果。","正在处理");return;}
                if(File.Exists(Journal)){
                    if(running&&!recoveryFailed&&tray!=null){e.Cancel=true;Hide();return;}
                    if(ChineseDialog.Show(this,"保护尚未完全移除。关闭窗口不会停止保护，安装授权窗口可能无法打开。确定关闭？","关闭窗口（不等于关闭保护）",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes){e.Cancel=true;return;}
                }
                StopWatchers();if(timer!=null)timer.Stop();
            };
            timer=new System.Windows.Forms.Timer{Interval=1000};timer.Tick+=async delegate{if(running&&(!File.Exists(Journal)||DateTime.UtcNow>=end)){running=false;StopWatchers();if(!ExternalManager()&&!File.Exists(Journal)){Close();return;}status.Text="保护已停止，请重新开启。";maintenanceStatus.Text="";Buttons();}if(running&&!working&&!maintenanceBusy&&!maintenancePolling&&!maintenanceActionPending&&!extensionReviewBusy&&++maintenanceTick>=3){maintenanceTick=0;await RefreshMaintenance();}if(tray!=null&&!working&&!busy&&!updateBusy&&DateTime.UtcNow>=nextUpdateUtc)await CheckUpdate(false);};timer.Start();if(Directory.Exists(Root))status.Text=File.Exists(Journal)?"上次保护尚未结束，请先停止保护并清理。":"可重新开启保护。";Buttons();ResumeLayout(true);homeInitialized=true;activeLayout=null;Buttons();
        }
        protected override void Dispose(bool disposing){
            if(disposing){if(adminMenu!=null){adminMenu.Dispose();adminMenu=null;}if(msiRelay!=null){msiRelay.Dispose();msiRelay=null;}if(stateShield!=null)stateShield.Image=null;if(brandShield!=null)brandShield.Image=null;foreach(var b in new[]{greenShield,orangeShield,redShield,smallShield})if(b!=null)b.Dispose();greenShield=orangeShield=redShield=smallShield=null;}
            base.Dispose(disposing);
        }
        static Icon LoadShield(string name,Icon fallback){return LoadShield(name,fallback,SystemInformation.SmallIconSize);}
        static Icon LoadShield(string name,Icon fallback,Size size){
            try{using(var stream=typeof(Trial).Assembly.GetManifestResourceStream("IG.shield."+name))if(stream!=null)using(var ico=new Icon(stream,size))return (Icon)ico.Clone();}catch{}
            return (Icon)fallback.Clone();
        }
        // Application.Run normally shows its main form. Suppress that first show
        // for the scheduled logon entry, but retain a live UI message loop/handle.
        protected override void SetVisibleCore(bool value){base.SetVisibleCore(value&&(!hideOnStartup||allowWindowShow));}
        internal void StartHidden(){
            var handle=Handle;
            BeginInvoke((Action)(async delegate{await StartupAsync();}));
        }
        async System.Threading.Tasks.Task StartupAsync(){
            if(autoResume)await ResumeSession();
            if(UpdateCheck.ValidRepository(ReleaseInfo.Repository))await CheckUpdate(false);
        }
        void ShowManager(){allowWindowShow=true;Show();WindowState=FormWindowState.Normal;Activate();}
        async System.Threading.Tasks.Task HandleMaintenanceAction(){
            if(maintenanceActionPending||extensionReviewBusy)return;
            maintenanceActionPending=true;
            try{
                // Do not flash the button disabled just for a status poll. A real
                // click waits for that poll to finish and uses the fresh result.
                while(maintenancePolling&&!IsDisposed)await System.Threading.Tasks.Task.Delay(50);
                if(IsDisposed||!maintenanceOn.Enabled||!running||working||maintenanceBusy||busy)return;
                if(maintenanceKnown&&maintenanceRemaining==0)await StartMaintenance();else await EndMaintenance();
            }finally{maintenanceActionPending=false;}
        }
        async System.Threading.Tasks.Task CheckUpdate(bool manual){
            if(updateBusy||working)return;nextUpdateUtc=DateTime.UtcNow.AddHours(12);updateBusy=true;if(updateLink!=null)updateLink.Text="检查中…";
            try{var result=await System.Threading.Tasks.Task.Run(()=>UpdateCheck.Check());if(IsDisposed)return;
                if(result.ReleasePage!=null){if(updateLink!=null)updateLink.Text="有新版本";
                    if(!manual&&tray!=null&&notifiedUpdate!=result.Message){notifiedUpdate=result.Message;tray.ShowBalloonTip(4000,"InstallGuard 更新",result.Message+"，请打开检查更新。",ToolTipIcon.Info);}
                    if(manual&&ChineseDialog.Show(this,result.Message+"。更新前请先停止保护并清理旧版。点击确定复制官方发布页链接，在普通浏览器中打开；不会自动下载或运行。","发现更新",MessageBoxButtons.OKCancel,MessageBoxIcon.Information)==DialogResult.OK)Clipboard.SetText(result.ReleasePage);
                }else{if(updateLink!=null)updateLink.Text="检查更新";if(manual)ChineseDialog.Show(this,result.Message,"检查更新");}
            }catch(Exception ex){Log("UPDATE_CHECK_ERROR="+ex.GetType().Name);if(!IsDisposed){if(updateLink!=null)updateLink.Text="检查更新";if(manual)ChineseDialog.Show(this,"无法检查更新，请稍后重试。","检查更新");}}finally{updateBusy=false;}
        }
        async System.Threading.Tasks.Task ResumeSession(){
            working=true;Buttons();status.Text="正在检查保护状态…";
            try{if(!File.Exists(Journal)||Sid!=RouteOwner||DateTime.UtcNow>=ReadExpiry())throw new IOException("原保护已结束");end=ReadExpiry();
                string ping=await System.Threading.Tasks.Task.Run(delegate{for(int i=0;i<8;i++){try{if(PipeClient.Send("PING",1500)=="OK|pong")return "OK|pong";}catch{}Thread.Sleep(1000);}return "ERR";});if(ping!="OK|pong")throw new IOException("授权服务未响应");
                bool exeOk=await System.Threading.Tasks.Task.Run(()=>Locked(VerifyResidentExe));
                bool msiOk=MsiRoute.Configured();MsiStatus=msiOk?"入口已配置":"未开启";
                started=DateTime.UtcNow;running=true;if(File.Exists(ExeReady))StartWatchers();
                residentExeVerified=exeOk;
                status.Text=exeOk&&msiOk?"保护已开启":"保护异常，请停止保护后重新开启。";Log("TRAY_RESUME=True EXE_LIVE="+exeOk+" MSI_ROUTE="+msiOk);
            }catch(Exception ex){running=false;recoveryFailed=true;StopWatchers();Log("TRAY_RESUME_ERROR="+ex.Message);status.Text="保护异常，请停止保护后重新开启。";}
            finally{working=false;Buttons();}if(running){StartMsiRelay();await RefreshMaintenance();}
        }
        void ShieldMouseUp(object sender,MouseEventArgs e){
            if(e.Button!=MouseButtons.Left||!stateShield.ClientRectangle.Contains(e.Location)||!CanManageProtection()){shieldClicks=0;return;}
            long now=Stopwatch.GetTimestamp();
            if(shieldClicks==0||(now-shieldFirstClick)*1000.0/Stopwatch.Frequency>AdminClickWindowMs){shieldClicks=0;shieldFirstClick=now;}
            if(++shieldClicks<AdminClickCount)return;
            shieldClicks=0;adminStop.Enabled=CanManageProtection();if(adminStop.Enabled)adminMenu.Show(stateShield,new Point(0,stateShield.Height));
        }
        bool CanManageProtection(){return Directory.Exists(Root)&&!working&&!maintenanceBusy&&!busy&&!extensionReviewBusy;}
        void Buttons(){
            bool pending=File.Exists(Journal),active=running||pending||working&&Directory.Exists(Root);
            setup.Visible=on.Visible=!active;on.Enabled=!working&&!active;password.Enabled=repeat.Enabled=seed.Enabled=on.Enabled;
            maintenanceOn.Visible=active;maintenanceOn.Enabled=!working&&running&&!maintenanceBusy&&!busy&&!extensionReviewBusy;
            maintenanceOn.Text=!maintenanceKnown||maintenanceRemaining>0?"立即恢复保护":"临时授权（默认5分钟）";
            bool showCleanup=Directory.Exists(Root)&&(!running||recoveryFailed)&&!working;
            off.Visible=showCleanup;off.Enabled=CanManageProtection();
            if(adminStop!=null)adminStop.Enabled=CanManageProtection();
            LayoutHome(active,showCleanup);
            bool ready=HomeReady();
            if(running&&!working){status.ForeColor=ready?Color.FromArgb(25,110,67):maintenanceRemaining>0?Color.FromArgb(145,88,12):Color.Firebrick;
                status.Text=ready?"保护已开启\n安装 EXE、MSI 软件或浏览器扩展，请先授权。":maintenanceRemaining>0?"临时授权中":"保护异常，请立即恢复保护或重新开启。";}else status.ForeColor=Color.FromArgb(35,45,55);
            SyncHomeStatus();
            if(tray!=null){bool authorized=running&&maintenanceKnown&&maintenanceRemaining>0;Icon nextIcon=ready?protectedIcon:authorized?maintenanceIcon:warningIcon;if(!Object.ReferenceEquals(tray.Icon,nextIcon))tray.Icon=nextIcon;string nextText=ready?"InstallGuard：保护已开启":authorized?"InstallGuard：临时授权中":active?"InstallGuard：保护异常":"InstallGuard：保护未开启";if(tray.Text!=nextText)tray.Text=nextText;trayAction.Enabled=maintenanceOn.Enabled;trayAction.Text=maintenanceOn.Text;}
        }
        static string MaintenanceReply(string reply){return reply!=null&&reply.StartsWith("ERR|",StringComparison.Ordinal)?reply.Substring(4):"维护状态无法确认，请检查报告。";}
        static int MaintenanceSeconds(string reply){int n;return reply!=null&&reply.StartsWith("OK|ACTIVE:",StringComparison.Ordinal)&&Int32.TryParse(reply.Substring(10),out n)&&n>0?n:0;}
        async System.Threading.Tasks.Task RefreshMaintenance(bool notifyRestore=true){
            bool wasAuthorized=maintenanceKnown&&maintenanceRemaining>0;bool reviewAfterRestore=false;
            maintenancePolling=true;try{string r=await System.Threading.Tasks.Task.Run(()=>!MsiRoute.Configured()?"ERR|软件安装保护异常，请联系管理员。":PipeClient.Send("MAINTSTATUS",2000));int n=MaintenanceSeconds(r);maintenanceKnown=r=="OK|LOCKED"||n>0;maintenanceRemaining=n;if(!maintenanceKnown&&!(r!=null&&r.StartsWith("OK|OTHER:",StringComparison.Ordinal)))Log("MAINT_STATUS_ERROR");
                reviewAfterRestore=wasAuthorized&&r=="OK|LOCKED";
                if(notifyRestore&&reviewAfterRestore&&tray!=null)tray.ShowBalloonTip(4000,"InstallGuard","临时授权已结束，安装限制已恢复。",ToolTipIcon.Info);
                maintenanceStatus.Text=n>0?"剩余时间  "+(n/60).ToString("00")+":"+(n%60).ToString("00"):r=="OK|LOCKED"?"":r!=null&&r.StartsWith("OK|OTHER:")?"其他用户正在临时授权。":MaintenanceReply(r);
            }catch(Exception ex){Log("MAINT_STATUS_ERROR="+ex.Message);maintenanceKnown=false;maintenanceRemaining=0;maintenanceStatus.Text="授权服务异常，请联系管理员。";}finally{maintenancePolling=false;Buttons();}
            if(reviewAfterRestore&&!IsDisposed)await ReviewNewExtensions();
        }
        async System.Threading.Tasks.Task StartMaintenance(bool forStore=false){
            if(!running||working||maintenanceBusy||extensionReviewBusy)return;
            await ReviewNewExtensions();if(IsDisposed||!HomeReady())return;
            string entered=null;int selectedMinutes=5;
            using(var f=new Form()){Init(f,forStore?"打开微软商城需要授权":"临时授权",620,310);f.Controls.Add(L(forStore?"打开微软商城需要管理员授权。授权期间也可安装软件及浏览器扩展，到期自动恢复限制。":"授权期间可以安装软件和扩展。到期自动恢复保护，新增扩展需确认后保留。",20,15,580,78));
                var shortLease=new RadioButton{Left=20,Top=95,Width=275,Height=30,Text="5分钟（默认，推荐）",Checked=true};var longLease=new RadioButton{Left=320,Top=95,Width=265,Height=30,Text="30分钟（批量维护）"};f.Controls.Add(shortLease);f.Controls.Add(longLease);
                f.Controls.Add(L("请输入独立固定密码或6位动态码：",20,139,580,25));var input=new TextBox{Left=20,Top=170,Width=580,UseSystemPasswordChar=true,MaxLength=128};f.Controls.Add(input);
                var cancel=B("取消",20,225,130,38);cancel.DialogResult=DialogResult.Cancel;f.Controls.Add(cancel);f.CancelButton=cancel;var ok=B("开启临时授权",365,225,235,38);Accent(ok);ok.DialogResult=DialogResult.OK;f.Controls.Add(ok);f.AcceptButton=ok;
                if(f.ShowDialog(this)!=DialogResult.OK||String.IsNullOrWhiteSpace(input.Text))return;selectedMinutes=longLease.Checked?30:5;entered=input.Text.Trim();input.Clear();}
            maintenanceBusy=true;Buttons();try{string r=await System.Threading.Tasks.Task.Run(()=>PipeClient.Send("MAINTSTART|"+selectedMinutes.ToString(CultureInfo.InvariantCulture)+"|"+Protocol.EncodeCode(entered),5000));Log("MAINT_START_UI_MINUTES="+selectedMinutes+" success="+(r!=null&&r.StartsWith("OK|ACTIVE:")));
                if(MaintenanceSeconds(r)>0){if(forStore){try{using(var proc=Process.Start(new ProcessStartInfo("ms-windows-store:"){UseShellExecute=true})){} }catch(Exception ex){Log("STORE_OPEN_ERROR="+ex.Message);ChineseDialog.Show(this,"授权成功，请重新打开微软商城。","授权成功");}}else ChineseDialog.Show(this,"临时授权已开启。请重新尝试安装；若浏览器仍拦截，请重新加载浏览器策略。","授权成功");}else ChineseDialog.Show(this,MaintenanceReply(r),"未开启维护");
            }catch(Exception ex){Log("MAINT_UI_ERROR="+ex.Message);ChineseDialog.Show(this,"维护状态未确认，请立即恢复保护。"+ReportHint(),"维护异常");}finally{maintenanceBusy=false;Buttons();}await RefreshMaintenance();
        }
        async System.Threading.Tasks.Task EndMaintenance(){
            if(!running||working||maintenanceBusy)return;maintenanceBusy=true;Buttons();try{string r=await System.Threading.Tasks.Task.Run(()=>PipeClient.Send("MAINTEND",5000));Log("MAINT_END_UI="+(r=="OK|LOCKED"));if(r!="OK|LOCKED"){Log("MAINT_END_ERROR");ChineseDialog.Show(this,MaintenanceReply(r),"恢复保护");}}
            catch(Exception ex){Log("MAINT_END_ERROR="+ex.Message);ChineseDialog.Show(this,"恢复未确认，请使用管理员恢复入口或独立恢复工具。"+ReportHint(),"恢复异常");}finally{maintenanceBusy=false;Buttons();}await RefreshMaintenance(false);
        }
        bool ConfirmInitialExtensions(List<ExtensionEntry> entries){
            using(var f=new Form()){
                Init(f,"开启保护",700,365);f.Controls.Add(L("已识别 "+entries.Count+" 个现有扩展。确认后保留清单内扩展并限制新增安装。如有遗漏，请取消，完全退出浏览器后重试。",20,12,660,55));
                var list=new ListBox{Left=20,Top=70,Width=660,Height=210,HorizontalScrollbar=true};foreach(var item in entries)list.Items.Add(item);f.Controls.Add(list);
                var cancel=B("取消",20,305,130,38);cancel.DialogResult=DialogResult.Cancel;f.Controls.Add(cancel);f.CancelButton=cancel;
                var ok=B("确认并开启保护",460,305,220,38);Accent(ok);ok.DialogResult=DialogResult.OK;f.Controls.Add(ok);f.AcceptButton=ok;
                return f.ShowDialog(this)==DialogResult.OK;
            }
        }
        async System.Threading.Tasks.Task ReviewNewExtensions(){
            if(extensionReviewBusy||busy||working||maintenanceBusy||!HomeReady()||IsDisposed)return;
            extensionReviewBusy=true;Buttons();
            try{
                var entries=await System.Threading.Tasks.Task.Run(()=>{var approved=new HashSet<string>(AllowedExtensions.Load(),StringComparer.Ordinal);return ExtensionInventory.Scan().Where(x=>!approved.Contains(x.Id)).ToList();});
                if(IsDisposed||!HomeReady()||entries.Count==0)return;
                ShowManager();
                string batch=null,code=null;
                using(var f=new Form()){
                    Init(f,"确认新增扩展",700,440);f.Controls.Add(L("安装限制已恢复。请由管理员选择审核通过、需要保留的扩展。未选择的扩展不会获得授权。",20,12,660,52));
                    var list=new CheckedListBox{Left=20,Top=66,Width=660,Height=225,CheckOnClick=true,HorizontalScrollbar=true};foreach(var entry in entries)list.Items.Add(entry,false);f.Controls.Add(list);
                    f.Controls.Add(L("管理员密码或6位动态码：",20,300,660,25));var input=new TextBox{Left=20,Top=328,Width=660,UseSystemPasswordChar=true,MaxLength=128};f.Controls.Add(input);
                    var cancel=B("暂不保留",20,386,130,38);cancel.DialogResult=DialogResult.Cancel;f.Controls.Add(cancel);f.CancelButton=cancel;
                    var ok=B("确认保留",460,386,220,38);Accent(ok);ok.Enabled=false;f.Controls.Add(ok);f.AcceptButton=ok;
                    list.ItemCheck+=delegate(object sender,ItemCheckEventArgs e){int count=list.CheckedItems.Count+(e.NewValue==CheckState.Checked?1:0)-(e.CurrentValue==CheckState.Checked?1:0);ok.Enabled=count>0&&!String.IsNullOrWhiteSpace(input.Text);};
                    input.TextChanged+=delegate{ok.Enabled=list.CheckedItems.Count>0&&!String.IsNullOrWhiteSpace(input.Text);};
                    ok.Click+=delegate{if(list.CheckedItems.Count==0||String.IsNullOrWhiteSpace(input.Text))return;batch=String.Join(";",list.CheckedItems.Cast<ExtensionEntry>().Select(x=>x.Id).ToArray());code=input.Text.Trim();input.Clear();f.DialogResult=DialogResult.OK;};
                    if(f.ShowDialog(this)!=DialogResult.OK)return;
                }
                if(!HomeReady())return;
                string reply=await System.Threading.Tasks.Task.Run(()=>PipeClient.Send("EXTBATCH|"+batch+"|"+Protocol.EncodeCode(code),15000));
                code=null;
                if(reply=="OK|APPROVED"||reply=="OK|APPROVED_RELOAD")ChineseDialog.Show(this,reply=="OK|APPROVED"?"已保留选中的扩展。":"已保存授权，请重新加载浏览器策略。","扩展授权");
                else ChineseDialog.Show(this,MaintenanceReply(reply),"扩展授权未完成");
            }catch(Exception ex){Log("EXTENSION_REVIEW_ERROR="+ex.GetType().Name);ChineseDialog.Show(this,"新增扩展未获得授权，安装限制仍然保留。请检查报告后重试。","扩展审核");}
            finally{extensionReviewBusy=false;Buttons();}
        }
        async System.Threading.Tasks.Task StartTrial(){
            string pw=password.Text;if(pw.Length<8||pw.Length>128||pw!=pw.Trim()||pw!=repeat.Text){ChineseDialog.Show(this,"密码至少8位，两次一致，首尾不能有空格。");return;}
            string key=seed.Text.Trim().ToUpperInvariant();if(!System.Text.RegularExpressions.Regex.IsMatch(key,@"\A[A-Z2-7]{32}\z")){ChineseDialog.Show(this,"请由管理员输入32位 Base32 TOTP 密钥。不要输入手机当前的6位码。");return;}
            List<ExtensionEntry> existing;
            working=true;status.Text="正在识别已有扩展…";Buttons();
            try{existing=await System.Threading.Tasks.Task.Run(()=>ExtensionInventory.Scan());}
            catch(Exception ex){Log("INITIAL_EXTENSION_SCAN_ERROR="+ex.GetType().Name);ChineseDialog.Show(this,"无法完整读取已有扩展，未开启保护。请检查浏览器配置后重试。"+ReportHint(),"开启保护");return;}
            finally{working=false;status.Text="保护未开启";Buttons();}
            if(IsDisposed||!ConfirmInitialExtensions(existing))return;
            string approvedIds=String.Join(";",existing.Select(x=>x.Id).ToArray());
            bool deleteStaged=false;
            if(Directory.Exists(Root)&&!File.Exists(Journal)&&HasStaged()){
                deleteStaged=ConfirmStagedCleanup();if(!deleteStaged){status.Text="已保留上次安装副本；确认可清理后再开启保护。";return;}
            }
            password.Clear();repeat.Clear();seed.Clear();working=true;status.Text="正在开启保护，请稍候…";Buttons();
            Exception failure=null;bool ownDeployment=false;try{end=await System.Threading.Tasks.Task.Run(()=>Enable(pw,key,deleteStaged,approvedIds));ownDeployment=true;started=DateTime.UtcNow;running=true;maintenanceKnown=true;maintenanceRemaining=0;maintenanceStatus.Text="";
                if(File.Exists(ExeReady)){
                    bool watchFailed=false;
                    try{StartWatchers();}
                    catch(Exception ex){Log("WATCH_START_ERROR="+ex);StopWatchers();watchFailed=true;}
                    if(watchFailed){
                        bool restored=await System.Threading.Tasks.Task.Run(()=>Locked(RestoreExe));
                        if(!restored)throw new IOException("EXE 监听失败且恢复未确认");
                        throw new IOException("安装拦截监听启动失败，正在恢复原有设置。");
                    }
                }
                var startupClock=Stopwatch.StartNew();end=await System.Threading.Tasks.Task.Run(()=>CommitResident(end));residentExeVerified=true;Log("TIMING_TRAY_TASK_MS="+startupClock.ElapsedMilliseconds);
                status.Text="保护已开启";Log("UI_READY=True EXE="+ExeStatus+" MSI="+MsiStatus);if(!File.Exists(ExeReady)||!MsiRoute.Configured())ChineseDialog.Show(this,"保护开启失败，请联系管理员。","开启保护失败",MessageBoxButtons.OK,MessageBoxIcon.Warning);}

            catch(Exception ex){running=false;StopWatchers();Log("ENABLE_ERROR="+ex);failure=ex;}
            if(failure!=null){bool failedRecovery=File.Exists(Journal);
                if(failedRecovery&&ownDeployment){try{failedRecovery=!await System.Threading.Tasks.Task.Run(()=>Restore());}catch(Exception recovery){Log("ENABLE_ROLLBACK_ERROR="+recovery);failedRecovery=true;}}
                recoveryFailed=failedRecovery;status.Text=failure is PolicyRefreshException?(failedRecovery?"Windows 组策略刷新未完成，恢复尚未确认。请先停止保护并清理。":"Windows 组策略刷新未完成。请运行 Check-Only.bat 并保留报告。"):(failedRecovery?"保护开启失败。请停止保护并清理后重试。":"保护开启失败，请联系管理员。");ChineseDialog.Show(this,status.Text+ReportHint(),"未开启保护");}
            working=false;Buttons();if(running)StartMsiRelay();
        }
        void StartMsiRelay(){try{if(tray==null||msiRelay!=null||!running||!ResidentCommitted()||!MsiRoute.Configured())return;msiRelay=new MsiRelay(userSid,QueueMsi,Log);}catch(Exception ex){Log("MSI_RELAY_START_ERROR="+ex);}}
        string QueueMsi(string path){
            if(IsDisposed||!IsHandleCreated)return MsiRelay.Busy;
            var result=new System.Threading.Tasks.TaskCompletionSource<string>();
            try{BeginInvoke((Action)delegate{
                if(result.Task.IsCompleted)return;
                if(!running||working||busy||maintenanceBusy||installerPickerOpen||recoveryFailed||!File.Exists(Journal)||DateTime.UtcNow>=end){result.TrySetResult(MsiRelay.Busy);return;}
                if(result.TrySetResult(MsiRelay.Accepted))ShowGate(path);
            });}catch{result.TrySetResult(MsiRelay.Busy);}
            if(!result.Task.Wait(1800))result.TrySetResult(MsiRelay.Busy);return result.Task.Result;
        }
        void PickInstaller(){if(!running||working||busy||maintenanceBusy||installerPickerOpen||recoveryFailed){ChineseDialog.Show("请先开启保护，并完成正在处理的操作。","安装软件");return;}
            ShowManager();string selected=null;installerPickerOpen=true;try{using(var picker=new OpenFileDialog{Title="选择要授权的安装包",Filter="安装包（EXE / MSI）|*.exe;*.msi",CheckFileExists=true,Multiselect=false,RestoreDirectory=true})if(picker.ShowDialog(this)==DialogResult.OK)selected=picker.FileName;}finally{installerPickerOpen=false;}if(selected!=null&&running&&!working&&!busy&&!maintenanceBusy&&!recoveryFailed)ShowGate(selected);
        }
        void StartWatchers(){
            exeWatch=new EventLogWatcher(new EventLogQuery(Channel,PathType.LogName,"*[System[(EventID=8004)]]"));
            foreach(var w in new[]{exeWatch})if(w!=null){w.EventRecordWritten+=OnEvent;w.Enabled=true;}
            try{if(StoreEntry.HasDeny(LoadPolicyXml(Policy))){storeWatch=new EventLogWatcher(new EventLogQuery("Microsoft-Windows-AppLocker/Packaged app-Execution",PathType.LogName,"*[System[(EventID=8022)]]"));storeWatch.EventRecordWritten+=OnStoreEvent;storeWatch.Enabled=true;}}
            catch(Exception ex){Log("STORE_WATCH_ERROR="+ex.Message);if(storeWatch!=null){storeWatch.Dispose();storeWatch=null;}}
        }
        void StopWatchers(){if(msiRelay!=null){msiRelay.Dispose();msiRelay=null;}foreach(var w in new[]{exeWatch,storeWatch})if(w!=null)try{w.Enabled=false;w.Dispose();}catch{}exeWatch=null;storeWatch=null;}
        void OnStoreEvent(object sender,EventRecordWrittenEventArgs e){try{if(e.EventException!=null){Log("STORE_WATCH_ERROR="+e.EventException);return;}if(e.EventRecord==null)return;using(var r=e.EventRecord){var x=ParsePolicyXml(r.ToXml());Guid rule;
            if(r.Id!=8022||!Guid.TryParse(EventNode(x,"RuleId"),out rule)||rule!=new Guid(StoreEntry.RuleId)||EventUser(x)!=userSid||!r.TimeCreated.HasValue)return;
            DateTime when=r.TimeCreated.Value.ToUniversalTime();Log("STORE_BLOCK_EVENT");if(!IsDisposed&&IsHandleCreated)BeginInvoke((Action)(async delegate{
                if(!running||working||busy||maintenanceBusy||maintenanceActionPending||extensionReviewBusy||when<started||DateTime.UtcNow-when>TimeSpan.FromSeconds(15)||DateTime.UtcNow-lastStorePopup<TimeSpan.FromSeconds(5))return;
                for(int i=0;i<40&&maintenancePolling&&!IsDisposed;i++)await System.Threading.Tasks.Task.Delay(100);
                if(IsDisposed||maintenancePolling||working||busy||maintenanceBusy||maintenanceActionPending||extensionReviewBusy||!HomeReady()||when<started||DateTime.UtcNow-when>TimeSpan.FromSeconds(15)||DateTime.UtcNow>=end||!File.Exists(Journal))return;
                lastStorePopup=DateTime.UtcNow;maintenanceActionPending=true;try{ShowManager();await StartMaintenance(true);}catch(Exception ex){Log("STORE_AUTH_WINDOW_ERROR="+ex.GetType().Name);}finally{maintenanceActionPending=false;}
            }));}}catch(Exception ex){Log("STORE_WATCH_EVENT_ERROR="+ex);}}
        void OnEvent(object sender,EventRecordWrittenEventArgs e){try{if(e.EventException!=null){Log("WATCH_ERROR="+e.EventException);if(!IsDisposed&&IsHandleCreated)BeginInvoke((Action)delegate{residentExeVerified=false;Buttons();});return;}if(e.EventRecord==null)return;using(var r=e.EventRecord){
            var x=ParsePolicyXml(r.ToXml());string path=EventFile(x),sid=EventUser(x);DateTime when=r.TimeCreated.HasValue?r.TimeCreated.Value.ToUniversalTime():DateTime.MinValue;
            Log("BLOCK_EVENT id="+r.Id+" sid="+sid+" path="+path);if(sid!=userSid||String.IsNullOrEmpty(path)){Log("EVENT_NOT_ROUTED account_or_path_mismatch");return;}if(File.Exists(ProbeRecord)&&String.Equals(path,File.ReadAllText(ProbeRecord).Trim(),StringComparison.OrdinalIgnoreCase))return;
            BeginInvoke((Action)delegate{if(!running||working||busy||maintenanceBusy||maintenanceActionPending||extensionReviewBusy||installerPickerOpen||when<started||DateTime.UtcNow>=end||!File.Exists(Journal))return;if(String.Equals(path,lastPath,StringComparison.OrdinalIgnoreCase)&&(DateTime.UtcNow-lastPopup).TotalSeconds<3)return;lastPath=path;lastPopup=DateTime.UtcNow;ShowGate(path);});
        }}catch(Exception ex){Log("WATCH_EVENT_ERROR="+ex);}}
        void OpenClient(string arg){try{if(!running||!File.Exists(Journal)||DateTime.UtcNow>=end)return;Process.Start(new ProcessStartInfo(Client,arg){UseShellExecute=true});}catch(Exception ex){Log("OPEN_CLIENT_ERROR="+ex);ChineseDialog.Show(this,"无法打开授权窗口，请重新打开 InstallGuard 后重试。","打开失败");}}
        internal void RouteMsi(string path,DateTime deadline){end=deadline;running=true;ShowGate(path);running=false;timer.Stop();}
        void ShowGate(string path){if(busy||!running)return;busy=true;try{
            path=CheckedFile(path);bool msi=Path.GetExtension(path).Equals(".msi",StringComparison.OrdinalIgnoreCase);if(msi?!MsiRoute.Configured():!File.Exists(ExeReady)){ChineseDialog.Show("此文件对应的管控模块未开启。请查看主界面状态。","未开启");return;}string expected=Hash(path);Log("AUTH_POPUP path="+path+" sha256="+expected);
            using(var f=new Form()){Init(f,"InstallGuard · 安装授权",640,325);f.TopMost=true;var title=L("此操作需要授权",20,14,600,42);title.Font=new Font(Font.FontFamily,20,FontStyle.Bold);f.Controls.Add(title);
                f.Controls.Add(L("仅授权可信安装包。使用独立密码或手机6位动态码，不是开机密码。",20,61,600,40));
                f.Controls.Add(new TextBox{Text=path,Left=20,Top=108,Width=600,Height=45,Multiline=true,ReadOnly=true});f.Controls.Add(L("请输入授权密码 / 动态码：",20,159,600,26));
                var code=new TextBox{Left=20,Top=188,Width=520,UseSystemPasswordChar=true,MaxLength=128};f.Controls.Add(code);var show=new CheckBox{Text="显示",Left=550,Top=188,Width=70};show.CheckedChanged+=delegate{code.UseSystemPasswordChar=!show.Checked;};f.Controls.Add(show);
                var msg=L("请输入管理员提供的授权码。",20,220,600,38);f.Controls.Add(msg);var cancel=B("取消安装",20,270,166,40);cancel.DialogResult=DialogResult.Cancel;f.Controls.Add(cancel);f.CancelButton=cancel;var ok=B("授权并继续",409,270,211,40);Accent(ok);f.Controls.Add(ok);f.AcceptButton=ok;
                bool maintenance=false;try{maintenance=MaintenanceSeconds(PipeClient.Send("MAINTSTATUS",1500))>0;}catch{}
                if(maintenance){title.Text="临时授权 · 确认安装";code.Enabled=false;show.Enabled=false;msg.Text="临时授权已开启，确认后继续安装。";ok.Text="确认并继续";}
                bool launching=false,launched=false;f.FormClosing+=delegate(object s,FormClosingEventArgs e){if(launching)e.Cancel=true;};
                ok.Click+=async delegate{if(launching||(!maintenance&&String.IsNullOrWhiteSpace(code.Text)))return;string value=code.Text.Trim();code.Clear();launching=true;ok.Enabled=cancel.Enabled=code.Enabled=false;msg.Text="正在校验并授权…";try{
                    string reply=await System.Threading.Tasks.Task.Run(()=>AuthorizeAndLaunch(path,expected,value,end,maintenance));if(reply.StartsWith("OK|",StringComparison.Ordinal)){launched=true;launching=false;f.DialogResult=DialogResult.OK;}else{Log("AUTH_NOT_LAUNCHED");if(maintenance){maintenance=false;title.Text="此操作需要授权";ok.Text="授权并继续";show.Enabled=true;}msg.ForeColor=Color.Firebrick;msg.Text=reply.StartsWith("ERR|",StringComparison.Ordinal)?reply.Substring(4):"授权未完成";}
                }catch(Exception ex){Log("AUTH_ERROR="+ex);msg.Text="授权或启动失败，请发送报告。";msg.ForeColor=Color.Firebrick;}finally{launching=false;if(!f.IsDisposed){ok.Enabled=cancel.Enabled=true;code.Enabled=!maintenance;}}};
                if(Visible)f.ShowDialog(this);else f.ShowDialog();if(!launched)Log("AUTH_CANCELED_OR_FAILED no_launch_confirmed");
            }
        }catch(Exception ex){Log("POPUP_REJECTED="+ex);status.Text="无法打开安装授权窗口，请联系管理员。";}finally{busy=false;}}
        async System.Threading.Tasks.Task Finish(){if(working||maintenanceBusy||busy)return;if(!AuthorizeManualRecovery(this))return;bool remove=ConfirmStagedCleanup();if(!remove)return;running=false;working=true;recoveryFailed=false;bool finished=false;StopWatchers();Buttons();maintenanceStatus.Text="";status.Text="正在停止保护并清理，请稍候…";try{
            if(!ExternalManager()){
                bool restored=await System.Threading.Tasks.Task.Run(()=>Restore());recoveryFailed=!restored;if(!restored){status.Text="保护恢复失败，请联系管理员。";ChineseDialog.Show(this,status.Text,"恢复失败");}else{StartResidentCleanup();finished=true;status.Text="正在移除程序文件…";}
            }else{
            finished=await System.Threading.Tasks.Task.Run(()=>FullUninstall(remove));
            recoveryFailed=!finished;status.Text=finished?"安装保护已移除。请重新打开浏览器。已安装的软件和扩展不会被删除。":"卸载未完成，请关闭安装窗口后重试，或联系管理员。";ChineseDialog.Show(this,status.Text+(finished?CleanupHint():ReportHint()),"卸载结果");}
        }catch(Exception ex){Log("UNINSTALL_ERROR="+ex);recoveryFailed=true;status.Text="卸载未完成，恢复记录已保留。可重试或关闭管理窗口（不解除保护）。";ChineseDialog.Show(this,status.Text+ReportHint(),"卸载未完成");}finally{working=false;maintenanceStatus.Text="";Buttons();}if(finished)Close();}
    }
}
}
