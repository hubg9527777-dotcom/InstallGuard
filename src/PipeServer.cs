// PipeServer.cs - named pipe the GUI client talks to. Runs inside the SYSTEM service.
using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace InstallGuard
{
    internal sealed class PipeServer
    {
        volatile bool _stop;
        Thread _thread;
        readonly Semaphore slots=new Semaphore(15,15);

        public void Start()
        {
            _thread = new Thread(Loop);
            _thread.IsBackground = true;
            _thread.Name = "InstallGuard-Pipe";
            _thread.Start();
        }

        public void Stop()
        {
            _stop = true;
            try
            {
                // wake the blocking WaitForConnection()
                using (var c = new NamedPipeClientStream(".", Wire.PipeName, PipeDirection.InOut))
                    c.Connect(500);
            }
            catch { }
        }

        static PipeSecurity BuildSecurity()
        {
            var ps = new PipeSecurity();
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            return ps;
        }

        void Loop()
        {
            while (!_stop)
            {
                NamedPipeServerStream server=null; bool taken=false;
                try
                {
                    if(!slots.WaitOne(1000))continue; taken=true;
                    server = new NamedPipeServerStream(Wire.PipeName, PipeDirection.InOut, 16,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, BuildSecurity());
                    server.WaitForConnection();
                    if (_stop) break;
                    NamedPipeServerStream connected=server;
                    if(!ThreadPool.QueueUserWorkItem(delegate { try{Handle(connected);}finally{slots.Release();} }))throw new IOException("无法分配授权请求处理线程");
                    server=null;taken=false;
                }
                catch (Exception ex)
                {
                    Log.Error("pipe loop: " + ex.Message);
                    Thread.Sleep(1000);
                }
                finally{if(server!=null)server.Dispose();if(taken)slots.Release();}
            }
        }

        static void Handle(NamedPipeServerStream pipe)
        {
            try
            {
                using (pipe)
                {
                    string line = Protocol.ReadBoundedLine(pipe,15000);
                    string resp;
                    Request req;
                    if (!Protocol.TryParse(line, out req)) resp = Protocol.Err("请求格式错误");
                    else resp = Dispatch(req, pipe);

                    Protocol.WriteBoundedLine(pipe,resp,5000);

                }
            }
            catch (Exception ex)
            {
                Log.Error("pipe handle: " + ex.Message);
            }
        }

        static string Dispatch(Request req, NamedPipeServerStream pipe)
        {
            try
            {
                if (req.Command == "PING") return Protocol.Ok("pong");
                using (var gate = OperationGate.Enter())
                {
                    Maintenance.Reconcile();
                    State st = State.Load();
                    if(req.Command=="MAINTSTATUS"||req.Command=="MAINTSTART"||req.Command=="MAINTEND"){
                        uint session;if(!Launcher.TryGetClientSession(pipe,out session)||session==0)return Protocol.Err("需要有效的桌面会话");
                        if(req.Command=="MAINTSTATUS"){if(!st.Enabled||!st.Browser||st.Srp)return Protocol.Err("安装保护未开启，请联系管理员");string state=Maintenance.Status(session);try{if(state=="OK|LOCKED"){StoreEntry.Verify(false);PolicyEngine.VerifyBrowserProtection(st);}else if(state.StartsWith("OK|ACTIVE:",StringComparison.Ordinal)||state.StartsWith("OK|OTHER:",StringComparison.Ordinal)){StoreEntry.Verify(true);}}catch(Exception ex){Log.Error("BROWSER_PROTECTION_STATUS_ERROR "+ex.Message);return Protocol.Err("安装保护异常，请联系管理员");}return state;}
                        if(req.Command=="MAINTEND"){
                            if(Maintenance.Pending)Maintenance.End();else StoreEntry.Apply(false);
                            StoreEntry.Verify(false);PolicyEngine.VerifyBrowserProtection(st);
                            return Protocol.Ok("LOCKED");
                        }
                        int minutes;if(!Maintenance.TryDuration(req.Arg,out minutes))return Protocol.Err("维护时长只能为5分钟或30分钟");
                        return Maintenance.Start(session,req.Code,minutes);
                    }
                    if (req.Command == "STATUS") return HandleStatus();
                    if (!st.Enabled) return Protocol.Err("管控未启用");
                    if ((req.Command == "RUN" || req.Command == "RUNHASH") && st.Srp) return HandleRun(req, pipe);
                    if ((req.Command == "FILEAUTH" || req.Command == "FILEMAINT") && st.Browser && !st.Srp) return HandleFileAuthorization(req, pipe);
                    if (req.Command == "LOCAL") return Protocol.Err("本地 CRX 下载授权已停用，请使用5分钟维护原生加载（未消耗授权码）");
                    if(req.Command=="EXTBATCH"&&st.Browser&&!st.Srp){
                        if(Maintenance.Pending)return Protocol.Err("请先恢复保护，再确认新增扩展");
                        uint session;if(!Launcher.TryGetClientSession(pipe,out session)||session==0)return Protocol.Err("需要有效的桌面会话");
                        return HandleExtensionBatch(req);
                    }
                    if (req.Command == "EXT" && st.Browser) { if(Maintenance.Pending)return Protocol.Err("维护期间请直接使用浏览器安装，或先恢复保护后单独授权"); uint session;if(!Launcher.TryGetClientSession(pipe,out session)||session==0)return Protocol.Err("需要有效的本地桌面会话"); return HandleExt(req); }
                    return Protocol.Err("该管控模块未启用");
                }
            }
            catch (Exception ex)
            {
                Log.Error("dispatch " + req.Command + ": " + ex);
                return Protocol.Err("服务内部错误，详见日志");
            }
        }

        static string HandleStatus()
        {
            State st = State.Load();
            return Protocol.Ok(string.Format("enabled={0} browser={1} srp={2} extensions={3}",
                st.Enabled ? 1 : 0, st.Browser ? 1 : 0, st.Srp ? 1 : 0, AllowedExtensions.Load().Count));
        }

        // This command NEVER executes anything. The elevated interactive trial manager
        // receives authorization for exactly one SHA256/path and launches its own verified copy.
        static string HandleFileAuthorization(Request req, NamedPipeServerStream pipe)
        {
            string hash, raw, msg, path;
            if (!UiLogic.SplitHash(req.Arg, out hash, out raw)) return Protocol.Err("文件校验参数无效");
            try { path = Path.GetFullPath(raw); } catch { return Protocol.Err("路径无效"); }
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (ext != ".exe" && ext != ".msi") return Protocol.Err("仅支持 EXE/MSI");
            uint session;
            if (!Launcher.TryGetClientSession(pipe, out session) || session == 0) return Protocol.Err("不是有效的桌面会话");
            if(req.Command=="FILEMAINT"){
                if(req.Code!="confirm"||!Maintenance.AllowsFile(session))return Protocol.Err("维护已结束或不属于当前会话，请输入授权码");
                Log.Audit("ALLOW maintenance file authorization sha256="+hash+" session="+session);
            }else if (!AuthManager.Check(req.Code, out msg)) { Log.Audit("DENY file authorization"); return Protocol.Err(msg); }
            Log.Audit("ALLOW file authorization sha256=" + hash + " session=" + session);
            return Protocol.Ok("已授权本次文件校验值");
        }
        static string HandleRun(Request req, NamedPipeServerStream pipe)
        {
            string path; string raw = req.Arg; string expected = null;
            if (req.Command == "RUNHASH" && !UiLogic.SplitHash(req.Arg, out expected, out raw)) return Protocol.Err("文件校验参数无效");
            try { path = Path.GetFullPath((raw ?? "").Trim().Trim('"')); }
            catch { return Protocol.Err("路径无效"); }

            if (!File.Exists(path)) return Protocol.Err("文件不存在：" + path);
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (ext != ".exe" && ext != ".msi") return Protocol.Err("只支持 .exe 和 .msi 安装包");

            uint session;
            if (!Launcher.TryGetClientSession(pipe, out session) || session == 0)
                return Protocol.Err("无法确定有效交互会话");
            // Single local file only. A protected copy binds the audit hash to the executed package.
            if (path.StartsWith(@"\\") || path.Length < 3 || path[1] != ':' || path.IndexOf(':',2) >= 0)
                return Protocol.Err("只支持本地磁盘上的单文件安装包");
            string msg;
            if (!AuthManager.Check(req.Code, out msg)) { Log.Audit("DENY run " + path + " : " + msg); return Protocol.Err(msg); }
            string stage = Path.Combine(Paths.DataDir, "staging", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(stage);
            string copy = Path.Combine(stage,Path.GetFileName(path));
            bool launched = false;
            try
            {
                // Prevent changes while copying. Staging inherits the restricted data-directory ACL.
                using (var src = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                using (var dst = new FileStream(copy,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                    src.CopyTo(dst);
                string hash = Sha256(copy);
                if (hash == "unavailable") return Protocol.Err("无法校验安装包");
                if (expected != null && !String.Equals(expected, hash, StringComparison.OrdinalIgnoreCase)) return Protocol.Err("安装包已改变，请重新选择并确认");
                string app = ext == ".msi" ? Path.Combine(Environment.SystemDirectory,"msiexec.exe") : copy;
                string cmd = ext == ".msi" ? "\"" + app + "\" /i \"" + copy + "\"" : "\"" + copy + "\"";
                string err;
                if (!Launcher.StartInSession(app,cmd,stage,session,out err))
                {
                    Log.Error("launch failed for " + path + " : " + err);
                    return Protocol.Err("启动失败：" + err);
                }
                launched = true;
                Log.Audit("ALLOW run " + path + " sha256=" + hash + " session=" + session);
                return Protocol.Ok("已授权启动安装包（不代表安装已完成）");
            }
            finally { if (!launched) { try { Directory.Delete(stage,true); } catch { } } }
        }

        static string HandleExtensionBatch(Request req){
            List<string> ids;if(!ExtensionBatch.TryParse(req.Arg,false,out ids))return Protocol.Err("扩展清单格式无效");
            if(ids.Any(PolicyEngine.IsExternallyBlocked))return Protocol.Err("清单包含原有策略禁止的扩展，请联系管理员");
            var before=AllowedExtensions.Load();var after=before.Concat(ids).Distinct(StringComparer.Ordinal).ToList();
            if(after.Count>4096)return Protocol.Err("授权扩展数量超限，请联系管理员。");
            string msg;if(!AuthManager.CheckMaintenanceAuthorization(req.Code,out msg))return Protocol.Err(msg);
            AllowedExtensions.Replace(after);
            var errors=PolicyEngine.ApplyAll();
            if(errors.Count!=0){
                AllowedExtensions.Replace(before);
                var recovery=PolicyEngine.ApplyAll();if(recovery.Count!=0)Log.Error("EXT_BATCH_RESTORE_FAILED");
                PolicyEngine.RequestBrowserRefresh("batch-grant-rollback");return Protocol.Err("扩展授权未完成，请联系管理员");
            }
            bool refresh=PolicyEngine.RequestBrowserRefresh("batch-grant");
            Log.Audit("EXT_BATCH_APPROVED count="+ids.Count+" refresh="+refresh);
            return Protocol.Ok(refresh?"APPROVED":"APPROVED_RELOAD");
        }

        static string HandleExt(Request req)
        {
            string id = ExtId.Normalize(req.Arg);
            if (id == null || (req.Command == "LOCAL" && !ExtId.IsChromium(id))) return Protocol.Err("扩展 ID 无效");
            if (PolicyEngine.IsExternallyBlocked(id)) return Protocol.Err("此扩展已被原有浏览器策略禁止，InstallGuard 不会覆盖该限制");

            string msg;
            if (!AuthManager.Check(req.Code, out msg))
            {
                Log.Audit("DENY allow-ext " + id + " : " + msg);
                return Protocol.Err(msg);
            }

            bool local = req.Command == "LOCAL";
            bool added = local ? LocalExtensions.Change(id, true) : AllowedExtensions.Add(id);
            var errors = PolicyEngine.ApplyAll();
            if (errors.Count != 0)
            {
                if (added) { if (local) LocalExtensions.Change(id, false); else AllowedExtensions.Remove(id); }
                var restored = PolicyEngine.ApplyAll();
                if (restored.Count != 0) Log.Error("Extension policy recovery failed: " + string.Join("; ",restored.ToArray()));
                return Protocol.Err("浏览器策略应用失败；检查日志，必要时禁用后恢复");
            }
            bool refresh=PolicyEngine.RequestBrowserRefresh(local?"local-grant":"store-grant");
            Log.Audit("ALLOW ext " + id + (added ? "" : " (already allowed)") + " registry_verified=True refresh_requested="+refresh);
            return Protocol.Ok("POLICY_WRITTEN:"+id+":"+(refresh?"REFRESH_REQUESTED":"RELOAD_REQUIRED"));
        }

        static string Sha256(string path)
        {
            try
            {
                using (var sha = SHA256.Create())
                using (var fs = File.OpenRead(path))
                    return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
            }
            catch { return "unavailable"; }
        }
    }
}
