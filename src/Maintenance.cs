// v0.7.0: service-owned maintenance lease; 5 minutes by default, 30 optional.
// Called only while OperationGate is held. EXE/MSI execution rules stay in force.
using System;
using System.Diagnostics;
using System.IO;
using System.Globalization;
using System.Text;
using System.Security;

namespace InstallGuard {
    internal static class Maintenance {
        const string TaskName="InstallGuard-Unified-v068-MaintenanceEnd";
        static string Marker { get { return Path.Combine(Paths.DataDir,"maintenance.pending"); } }
        static string TaskXml { get { return Path.Combine(Paths.DataDir,"maintenance-task.xml"); } }
        static string liveToken; static uint liveSession; static DateTime deadline; static Stopwatch elapsed; static int liveMinutes;
        static bool restoring;
        static string Quote(string s){return "\""+s+"\"";}
        static int Task(string args){string ignored;return Task(args,out ignored);}
        static int Task(string args,out string output){
            using(var p=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"schtasks.exe"),args){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Environment.SystemDirectory,RedirectStandardOutput=true,RedirectStandardError=true})){
                var a=p.StandardOutput.ReadToEndAsync();var b=p.StandardError.ReadToEndAsync();
                if(!p.WaitForExit(15000)){try{p.Kill();}catch{}throw new TimeoutException("维护恢复任务操作超时");}
                if(!System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[]{a,b},5000))throw new TimeoutException("读取维护任务结果超时");
                output=a.Result;
                Log.Audit("MAINT_TASK exit="+p.ExitCode+" "+args);return p.ExitCode;
            }
        }
        static bool ExistsTask(){
            // A failed single-task query may mean access denied or a scheduler failure,
            // not absence. Require a successful inventory before proceeding.
            bool absent;string error;
            if(RecoveryChecks.TryRootTaskAbsent(TaskName,out absent,out error))return !absent;
            string inventory;
            if(Task("/Query /FO CSV /NH",out inventory)!=0||!RecoveryChecks.TaskInventoryValid(inventory))
                throw new IOException("无法确认维护恢复任务状态，保留恢复记录。");
            return RecoveryChecks.TaskListed(inventory,TaskName);
        }
        static bool OwnTask(string token,DateTime? expectedDeadline=null){
            string text;if(Task("/Query /TN "+Quote(TaskName)+" /XML",out text)!=0)return false;
            var doc=new System.Xml.XmlDocument();doc.XmlResolver=null;
            var settings=new System.Xml.XmlReaderSettings{DtdProcessing=System.Xml.DtdProcessing.Prohibit,XmlResolver=null,MaxCharactersInDocument=16L*1024*1024};
            using(var input=new StringReader(text.Replace("\0","").Trim('\uFEFF',' ','\r','\n','\t')))using(var reader=System.Xml.XmlReader.Create(input,settings))doc.Load(reader);
            var command=doc.SelectSingleNode("//*[local-name()='Actions']/*[local-name()='Exec']/*[local-name()='Command']");
            var args=doc.SelectSingleNode("//*[local-name()='Actions']/*[local-name()='Exec']/*[local-name()='Arguments']");
            bool owned=command!=null&&args!=null&&String.Equals(command.InnerText.Trim().Trim('"'),Path.Combine(Paths.InstallDir,"InstallGuard.exe"),StringComparison.OrdinalIgnoreCase)&&args.InnerText=="maintenance-recover "+token;
            if(!owned||!expectedDeadline.HasValue)return owned;
            var boundary=doc.SelectSingleNode("//*[local-name()='TimeTrigger']/*[local-name()='StartBoundary']");
            var triggerEnabled=doc.SelectSingleNode("//*[local-name()='TimeTrigger']/*[local-name()='Enabled']");
            var taskEnabled=doc.SelectSingleNode("//*[local-name()='Settings']/*[local-name()='Enabled']");
            DateTimeOffset actual;
            bool valid=boundary!=null&&DateTimeOffset.TryParse(boundary.InnerText,CultureInfo.InvariantCulture,DateTimeStyles.AssumeLocal,out actual)&&Math.Abs((actual.UtcDateTime-expectedDeadline.Value).TotalSeconds)<=1.0
                &&(triggerEnabled==null||System.Xml.XmlConvert.ToBoolean(triggerEnabled.InnerText))&&(taskEnabled==null||System.Xml.XmlConvert.ToBoolean(taskEnabled.InnerText));
            Log.Audit("MAINT_TASK_DEADLINE_VERIFIED="+valid+" expected="+expectedDeadline.Value.ToString("o"));return valid;
        }
        static void Arm(string token,DateTime end){
            if(ExistsTask())throw new IOException("已有维护恢复任务，请先恢复");
            string exe=Path.Combine(Paths.InstallDir,"InstallGuard.exe");
            string xml="<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers><TimeTrigger><StartBoundary>"+end.ToString("yyyy-MM-ddTHH:mm:ss'Z'",CultureInfo.InvariantCulture)+"</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers><Principals><Principal id=\"System\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable><Enabled>true</Enabled><ExecutionTimeLimit>PT5M</ExecutionTimeLimit><RestartOnFailure><Interval>PT1M</Interval><Count>5</Count></RestartOnFailure></Settings><Actions Context=\"System\"><Exec><Command>"+SecurityElement.Escape(exe)+"</Command><Arguments>maintenance-recover "+token+"</Arguments></Exec></Actions></Task>";
            LineFile.AtomicWrite(TaskXml,Encoding.Unicode.GetPreamble().ConcatBytes(Encoding.Unicode.GetBytes(xml)));
            if(Task("/Create /TN "+Quote(TaskName)+" /XML "+Quote(TaskXml)+" /RU SYSTEM")!=0||!OwnTask(token,end))throw new IOException("未建立或核实自动恢复任务，拒绝暂停保护");
        }
        // No pause survives service restart. The marker forces a fresh restore.
        internal static bool TryDuration(string value,out int minutes){minutes=0;if(value=="5")minutes=5;else if(value=="30")minutes=30;return minutes!=0;}
        internal static bool WithinWindow(DateTime now,DateTime until,TimeSpan runtime,int minutes){return (minutes==5||minutes==30)&&runtime>=TimeSpan.Zero&&runtime<TimeSpan.FromMinutes(minutes)&&now<until;}
        internal static int RemainingSeconds(DateTime now,DateTime until,TimeSpan runtime,int minutes){if(!WithinWindow(now,until,runtime,minutes))return 0;return (int)Math.Ceiling(Math.Min((until-now).TotalSeconds,TimeSpan.FromMinutes(minutes).TotalSeconds-runtime.TotalSeconds));}
        static bool Active(){return !restoring&&File.Exists(Marker)&&liveToken!=null&&elapsed!=null&&WithinWindow(DateTime.UtcNow,deadline,elapsed.Elapsed,liveMinutes);}
        public static bool Pending { get { return File.Exists(Marker); } }
        public static void Reconcile(){if(Pending&&!Active())End();}
        public static string Status(uint session){
            Reconcile();if(!Pending)return Protocol.Ok("LOCKED");
            // If the deadline is crossed between Reconcile and reading the timer,
            // restore before reporting LOCKED. A failed restore propagates as ERR.
            int sec=Active()?RemainingSeconds(DateTime.UtcNow,deadline,elapsed.Elapsed,liveMinutes):0;
            if(sec<=0){End();return Protocol.Ok("LOCKED");}
            return Protocol.Ok((session==liveSession?"ACTIVE:":"OTHER:")+sec.ToString(CultureInfo.InvariantCulture));
        }
        public static bool AllowsFile(uint session){Reconcile();return Active()&&session==liveSession&&session!=0;}
        public static string Start(uint session,string code,int minutes){
            if(minutes!=5&&minutes!=30)return Protocol.Err("维护时长只能为5分钟或30分钟");
            Reconcile();if(Active())return Protocol.Err("维护已开启，不能直接延长，请先恢复保护");
            State st=State.Load();if(!st.Enabled||!st.Browser||st.Srp||session==0)return Protocol.Err("维护模式仅支持已开启保护的有效桌面会话");
            // Maintenance is available only after the new deployment commits. A
            // setup interrupted before that point must retain its recovery deadline.
            string committed=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"InstallGuard-Unified-v062-Trial\resident.ready");
            if(!File.Exists(committed)||File.ReadAllText(committed).Trim()!="IG080-resident")return Protocol.Err("长期保护尚未完成初始化，暂不可开启维护");
            string expiry=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"InstallGuard-Unified-v062-Trial\expires.txt");
            DateTime end=DateTime.UtcNow.AddMinutes(minutes);
            if(!File.Exists(expiry)||DateTime.ParseExact(File.ReadAllText(expiry),"o",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind).ToUniversalTime()<=end.AddMinutes(2))return Protocol.Err("保护初始化剩余时间不足"+(minutes+2)+"分钟，请先停止并重新开启保护");
            if(ExistsTask()||File.Exists(TaskXml))return Protocol.Err("发现旧维护恢复任务，请先恢复保护");
            string message;if(!AuthManager.CheckMaintenanceAuthorization(code,out message))return Protocol.Err("维护授权失败。"+message);
            // Start the monotonic budget before arming or altering any policy.
            Stopwatch budget=Stopwatch.StartNew();
            string token=Guid.NewGuid().ToString("N");
            LineFile.AtomicWrite(Marker,Encoding.ASCII.GetBytes(token));
            try{
                Arm(token,end); // schedule before removing a single policy value
                if(!WithinWindow(DateTime.UtcNow,end,budget.Elapsed,minutes))throw new IOException("维护授权已到期，未开放策略");
                StoreEntry.Apply(true);
                PolicyEngine.ApplyMaintenance(true);
                if(!WithinWindow(DateTime.UtcNow,end,budget.Elapsed,minutes))throw new IOException("维护授权已到期，立即恢复策略");
                liveToken=token;liveSession=session;deadline=end;elapsed=budget;liveMinutes=minutes;
                Log.Audit("MAINT_START minutes="+minutes+" session="+session+" expires="+end.ToString("o"));return Status(session);
            }catch(Exception ex){Log.Error("MAINT_START_ERROR "+ex);try{End();}catch(Exception e){Log.Error("MAINT_RESTORE_ERROR "+e);}return Protocol.Err("临时授权未完成，请查看主界面状态或联系管理员。");}
        }
        public static void End(){
            restoring=true;liveToken=null;liveSession=0;elapsed=null;liveMinutes=0;
            try{
                if(Pending){State st=State.Load();Exception storeError=null,browserError=null;
                    try{if(st.Enabled)PolicyEngine.ApplyMaintenance(false);else PolicyEngine.RemoveAllChecked();}catch(Exception ex){browserError=ex;}
                    try{StoreEntry.Apply(false);}catch(Exception ex){storeError=ex;Log.Error("STORE_LEASE_RESTORE_ERROR "+ex.GetType().Name);}
                    if(storeError!=null||browserError!=null)throw new IOException("安装限制恢复未完成，保留恢复任务并重试。",storeError??browserError);
                    Log.Audit("MAINT_POLICY_RESTORED registry verified; browser enforcement not yet verified");}
                if(ExistsTask()){
                    if(!Pending||!OwnTask(File.ReadAllText(Marker)))throw new IOException("维护任务归属无法确认，不删除");
                    if(Task("/Delete /TN "+Quote(TaskName)+" /F")!=0||ExistsTask())throw new IOException("维护恢复任务清理失败");
                }
                if(File.Exists(TaskXml))File.Delete(TaskXml);
                if(Pending)File.Delete(Marker);
                Log.Audit("MAINT_RESTORED registry policy verified; browser refresh still required");
            }finally{restoring=false;}
        }
        // SYSTEM task is independent of the GUI and service timer. A stale task
        // cannot end a later lease. Restore is allowed even if service is stopped.
        public static int Recover(string token){if(!Pending||File.ReadAllText(Marker)!=token)return 0;End();return 0;}
        public static void CancelForUninstall(){
            if(Pending||File.Exists(TaskXml)||ExistsTask())End();
            bool absent;string error;
            if(RecoveryChecks.TryRootTaskAbsent(TaskName,out absent,out error)){
                Log.Audit("MAINT_TASK_ABSENT_API="+absent);
                if(!absent)throw new IOException("维护恢复任务仍存在，保留恢复资料");
                return;
            }
            Log.Audit("MAINT_TASK_API_UNAVAILABLE "+error);
            string inventory;if(Task("/Query /FO CSV /NH",out inventory)!=0||!RecoveryChecks.TaskInventoryValid(inventory)||RecoveryChecks.TaskListed(inventory,TaskName))throw new IOException("维护恢复任务未确认清除，保留恢复资料");
        }
    }
    internal static class MaintenanceBytes {
        internal static byte[] ConcatBytes(this byte[] a,byte[] b){var c=new byte[a.Length+b.Length];Buffer.BlockCopy(a,0,c,0,a.Length);Buffer.BlockCopy(b,0,c,a.Length,b.Length);return c;}
    }
}
