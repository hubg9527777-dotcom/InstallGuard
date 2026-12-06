using System.ServiceProcess;
namespace InstallGuard
{
    internal sealed class GuardService : ServiceBase
    {
        PipeServer _pipe; int bootChecked;System.DateTime nextBootAttempt; System.Threading.Timer maintenanceTimer; int checking;
        public GuardService() { ServiceName = Paths.ServiceName; CanStop = true; AutoLog = true; }
        protected override void OnStart(string[] args) { _pipe = new PipeServer(); _pipe.Start(); maintenanceTimer=new System.Threading.Timer(delegate(object unused){
            if(System.Threading.Interlocked.Exchange(ref checking,1)!=0)return;
            try{
                bool bootDue=bootChecked==0&&System.DateTime.UtcNow>=nextBootAttempt;
                if(Maintenance.Pending||bootDue)using(var gate=OperationGate.Enter()){
                    if(bootDue){nextBootAttempt=System.DateTime.UtcNow.AddSeconds(5);if(RestoreResidentEngine())bootChecked=1;}
                    if(Maintenance.Pending)Maintenance.Reconcile();
                }
            }
            catch(System.Exception ex){Log.Error("MAINT_TIMER_ERROR "+ex.Message);}
            finally{System.Threading.Interlocked.Exchange(ref checking,0);}
        },null,0,1000); }
        // A committed deployment survives restart. Start the OS service if needed,
        // without changing its startup type. The interactive manager independently
        // checks real EXE enforcement after login. This is not a pre-boot boundary.
        static bool RestoreResidentEngine(){
            try{
                string root=System.IO.Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.ProgramFiles),"InstallGuard-Unified-v062-Trial");
                if(!System.IO.File.Exists(System.IO.Path.Combine(root,"resident.ready"))||!System.IO.File.Exists(System.IO.Path.Combine(root,"pending"))||!System.IO.File.Exists(System.IO.Path.Combine(root,"exe.ready")))return true;
                if(System.IO.File.ReadAllText(System.IO.Path.Combine(root,"resident.ready")).Trim()!="IG080-resident")return false;
                State state=State.Load();if(!state.Enabled||state.Srp)return true;
                using(var svc=new ServiceController("AppIDSvc")){
                    if(svc.Status==ServiceControllerStatus.Stopped)svc.Start();
                    svc.WaitForStatus(ServiceControllerStatus.Running,System.TimeSpan.FromSeconds(20));
                }
                Log.Audit("RESIDENT_BOOT_APPID_RUNNING=True; interactive enforcement not yet verified");return true;
            }catch(System.Exception ex){Log.Error("RESIDENT_BOOT_APPID_ERROR "+ex.Message);return false;}
        }
        protected override void OnStop() { if(maintenanceTimer!=null)maintenanceTimer.Dispose(); if (_pipe != null) _pipe.Stop(); }
    }
}
