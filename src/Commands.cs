// Commands.cs - admin CLI commands
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.Security.AccessControl;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.ServiceProcess;

namespace InstallGuard
{
    internal static class Commands
    {
        // ------------------------------------------------------------------ helpers

        public static bool IsAdmin()
        {
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        static bool Has(string[] args, string flag)
        {
            return args.Any(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));
        }

        static string ValueOf(string[] args, string flag)
        {
            for (int i = 0; i < args.Length - 1; i++)
                if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }

        static int RunProc(string file, string arguments, out string output)
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,file), arguments);
            psi.UseShellExecute = false;
            psi.WorkingDirectory = Environment.SystemDirectory;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = true;
            using (Process p = Process.Start(psi))
            {
                var o = p.StandardOutput.ReadToEndAsync();
                var e = p.StandardError.ReadToEndAsync();
                if (!p.WaitForExit(30000)) { p.Kill(); throw new System.TimeoutException(file); }
                if (!System.Threading.Tasks.Task.WaitAll(new System.Threading.Tasks.Task[] { o, e }, 5000)) throw new System.TimeoutException(file + " output");
                output = (o.Result + e.Result).Trim();
                return p.ExitCode;
            }
        }

        static void PrintErrors(List<string> errors)
        {
            foreach (string e in errors) Console.Error.WriteLine("  ! " + e);
        }

        static void PrintEnrollment(byte[] secret)
        {
            string b32 = Base32.Encode(secret);
            Console.WriteLine();
            Console.WriteLine("================ TOTP 授权码设置 ================");
            Console.WriteLine("在手机验证器 App（Google/Microsoft Authenticator、Authy 等）中选择“手动输入密钥”：");
            Console.WriteLine("  账户名: InstallGuard-" + Environment.MachineName);
            Console.WriteLine("  密  钥: " + b32);
            Console.WriteLine("  类  型: 基于时间 (TOTP)，6 位，30 秒，SHA1");
            Console.WriteLine("或使用 otpauth 地址（可自行生成二维码）：");
            Console.WriteLine("  otpauth://totp/InstallGuard-" + Uri.EscapeDataString(Environment.MachineName)
                + "?secret=" + b32 + "&issuer=InstallGuard&digits=6&period=30&algorithm=SHA1");
            Console.WriteLine("请妥善保管此密钥；之后可用 show-secret 再次查看（需管理员）。");
            Console.WriteLine("=================================================");
        }

        // ------------------------------------------------------------------ install / uninstall

        static bool ServiceExists()
        {
            ServiceController[] services = ServiceController.GetServices();
            try { return services.Any(s => s.ServiceName.Equals(Paths.ServiceName,StringComparison.OrdinalIgnoreCase)); }
            finally { foreach (ServiceController s in services) s.Dispose(); }
        }
        static void WaitService(ServiceControllerStatus status)
        { using (var svc = new ServiceController(Paths.ServiceName)) svc.WaitForStatus(status, TimeSpan.FromSeconds(25)); }
        static void RequireService()
        { using (var svc = new ServiceController(Paths.ServiceName)) if (svc.Status != ServiceControllerStatus.Running) throw new InvalidOperationException("InstallGuard service not running."); }
        static void StopService()
        {
            if (!ServiceExists()) return;
            using (var svc = new ServiceController(Paths.ServiceName))
            { if (svc.Status != ServiceControllerStatus.Stopped) { if(svc.Status != ServiceControllerStatus.StopPending) svc.Stop(); svc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(25)); } }
        }
        static string ReadProvisionLine(int max){
            var value=new StringBuilder();int ch;
            while((ch=Console.In.Read())!=-1){if(ch=='\n')return value.ToString().TrimEnd('\r');if(value.Length>=max)throw new InvalidDataException("管理员授权资料过长");value.Append((char)ch);}
            throw new EndOfStreamException("管理员授权资料不完整");
        }
        public static int Install(string[] args)
        {
            if (!Has(args,"--trial")) { Console.Error.WriteLine("仅限有快照的虚拟机：install --trial"); return 2; }
            if (ServiceExists() || OwnedPolicy.Exists || Directory.Exists(Paths.InstallDir) || Directory.Exists(Paths.DataDir) || File.Exists(Paths.DataDir))
                throw new InvalidOperationException("Existing InstallGuard installation or recovery journal. Recover/uninstall the previous version first; no in-place upgrade.");
            // Unified trial: administrator provisions credentials over stdin before policy/service activation.
            if (!Has(args,"--admin-credentials-stdin")) throw new InvalidOperationException("请使用统一管理界面部署管理员授权资料。");
            string suppliedPassword, suppliedSeed; List<string> approvedIds;
            try { suppliedPassword = new UTF8Encoding(false,true).GetString(Convert.FromBase64String(ReadProvisionLine(1024))); suppliedSeed = ReadProvisionLine(64); if(!ExtensionBatch.TryParse(ReadProvisionLine(12000),true,out approvedIds))throw new InvalidDataException("初始扩展清单无效"); }
            catch { throw new InvalidOperationException("管理员授权资料格式错误。"); }
            if (suppliedPassword.Length < 8 || suppliedPassword.Length > 128 || suppliedPassword.Trim() != suppliedPassword || suppliedSeed == null || !Regex.IsMatch(suppliedSeed,@"\A[A-Z2-7]{32}\z"))
                throw new InvalidOperationException("管理员授权资料格式错误。");
            byte[] suppliedSecret = Base32.Decode(suppliedSeed);
            if (suppliedSecret.Length != 20) throw new InvalidOperationException("TOTP 密钥长度错误。");
            string self = Assembly.GetExecutingAssembly().Location;
            string client = Path.Combine(Path.GetDirectoryName(self),"InstallGuardClient.exe");
            if (!File.Exists(client)) throw new FileNotFoundException("InstallGuardClient.exe",client);
            var st = new State { Enabled = false, Srp = !Has(args,"--no-srp"), Browser = !Has(args,"--no-browser"),
                ProfileRoot = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) };
            if (string.IsNullOrEmpty(st.ProfileRoot) || !Directory.Exists(st.ProfileRoot)) throw new InvalidOperationException("Missing interactive user profile.");
            // Decide once at enrollment. Never claim another administrator's Store policy.
            st.BlockStore=false; // New unified deployments use the precise AppLocker Store rule; retain legacy restoration support.
            PolicyEngine.Preflight(st);
            DataStore.EnsureDefaults(true,st);
            if(st.Browser)AllowedExtensions.Replace(approvedIds);
            Log.Audit("INITIAL_EXTENSION_APPROVAL_COUNT="+approvedIds.Count);
            LineFile.Write(Paths.BlockedFile, DataStore.DefaultBlocked.Select(p=>PathTemplate.Expand(p,st.ProfileRoot)), "v0.2 trial: fixed user paths only");
            st.Save();
            LineFile.AtomicWrite(Paths.VersionFile, Encoding.ASCII.GetBytes(st.Srp?"v0.2 trial":"v0.7.1 unified"));
            try { AuthManager.SaveSecret(suppliedSecret); AuthManager.SetPassword(suppliedPassword); }
            finally { Array.Clear(suppliedSecret, 0, suppliedSecret.Length); suppliedPassword = null; suppliedSeed = null; }
            Console.WriteLine("管理员授权资料已初始化（不显示密钥）。");
            bool created = false, ownedInstallDirectory = false;
            string output;
            try
            {
                CreateProtectedInstallDirectory();ownedInstallDirectory=true;
                string exe = Path.Combine(Paths.InstallDir,"InstallGuard.exe");
                CopyNewProtectedFile(self,exe);
                CopyNewProtectedFile(client,Path.Combine(Paths.InstallDir,"InstallGuardClient.exe"));
                string binPath = "\"\\\"" + exe + "\\\" --service\"";
                if (RunProc("sc.exe","create " + Paths.ServiceName + " binPath= " + binPath + " start= auto DisplayName= InstallGuard",out output) != 0) throw new InvalidOperationException(output);
                created = true;
                if (RunProc("sc.exe","start " + Paths.ServiceName,out output) != 0) throw new InvalidOperationException(output);
                WaitService(ServiceControllerStatus.Running);
                if (PipeClient.Send("PING",5000) != "OK|pong") throw new InvalidOperationException("Service pipe not ready.");
                st.Enabled = true; st.Save();
                List<string> errors = PolicyEngine.ApplyAll(); PrintErrors(errors);
                if (errors.Count != 0) throw new InvalidOperationException("Policy apply failed.");
                if(st.Browser && !PolicyEngine.RequestBrowserRefresh("initial-enable"))
                    Console.WriteLine("浏览器刷新请求未确认，请重新加载浏览器策略或重新打开浏览器，并测试实际拦截。");
                if(st.Browser && !st.Srp) PolicyEngine.VerifyBrowserProtection(st);
                Console.WriteLine(st.Srp ? "试验策略已写入，服务已响应。实际拦截仍须测试。仅覆盖指定用户路径；不代表全部软件安装受到限制。请重启 Windows 后再验证；旧进程可能仍保留旧策略。" : "浏览器授权服务已启动。浏览器实际拦截仍需测试；未启用 SRP。");
                return 0;
            }
            catch
            {
                st.Enabled = false; st.Save();
                List<string> errors = PolicyEngine.RemoveAll(); PrintErrors(errors);
                if (created) { try { StopService(); RunProc("sc.exe","delete " + Paths.ServiceName,out output); } catch(Exception ex) { Console.Error.WriteLine(ex.Message); } }
                if (ownedInstallDirectory && errors.Count == 0 && !ServiceExists()) { try { Directory.Delete(Paths.InstallDir,true); } catch { } }
                throw;
            }
        }

        static void CreateProtectedInstallDirectory()
        {
            if(Directory.Exists(Paths.InstallDir)||File.Exists(Paths.InstallDir))throw new IOException("程序目录已存在，拒绝覆盖");
            var admin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
            var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
            var users=new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid,null);
            var acl=new DirectorySecurity();acl.SetOwner(admin);acl.SetAccessRuleProtection(true,false);
            var inherit=InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit;
            foreach(var sid in new[]{admin,system})acl.AddAccessRule(new FileSystemAccessRule(sid,FileSystemRights.FullControl,inherit,PropagationFlags.None,AccessControlType.Allow));
            acl.AddAccessRule(new FileSystemAccessRule(users,FileSystemRights.ReadAndExecute,inherit,PropagationFlags.None,AccessControlType.Allow));
            Directory.CreateDirectory(Paths.InstallDir,acl);
            var info=new DirectoryInfo(Paths.InstallDir);
            if((info.Attributes&FileAttributes.ReparsePoint)!=0||info.GetFileSystemInfos().Length!=0)throw new IOException("程序目录异常");
            var actual=info.GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner);
            if(!actual.AreAccessRulesProtected||!admin.Equals(actual.GetOwner(typeof(SecurityIdentifier))))throw new IOException("程序目录权限异常");
            foreach(FileSystemAccessRule rule in actual.GetAccessRules(true,true,typeof(SecurityIdentifier))) {
                if(rule.AccessControlType!=AccessControlType.Allow)continue;
                if(rule.IdentityReference.Equals(admin)||rule.IdentityReference.Equals(system))continue;
                if(!rule.IdentityReference.Equals(users)||(rule.FileSystemRights&~(FileSystemRights.ReadAndExecute|FileSystemRights.Synchronize))!=0)throw new IOException("程序目录含非预期写入权限");
            }
        }
        static void CopyNewProtectedFile(string src, string dst)
        {
            if((File.GetAttributes(src)&FileAttributes.ReparsePoint)!=0)throw new IOException("程序文件路径异常");
            using(var input=File.Open(src,FileMode.Open,FileAccess.Read,FileShare.Read))
            using(var output=new FileStream(dst,FileMode.CreateNew,FileAccess.Write,FileShare.None)){input.CopyTo(output);output.Flush(true);}
            var acl=File.GetAccessControl(dst);acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null));File.SetAccessControl(dst,acl);
        }

        public static int Uninstall(string[] args)
        {
            if (!File.Exists(Paths.VersionFile)) { Console.Error.WriteLine("缺少本工具的策略归属记录，不能安全恢复未知策略。"); return 1; }
            string version=File.ReadAllText(Paths.VersionFile).Trim();
            if(version!="v0.2 trial"&&version!="v0.7.1 unified")throw new IOException("授权数据归属无法确认");
            if(!File.Exists(Paths.StateFile)&&version!="v0.7.1 unified")throw new IOException("旧版状态记录缺失，拒绝猜测原管控模式");
            State st = State.Load(); if(version=="v0.7.1 unified"){st.Srp=false;st.Browser=true;} st.Enabled = false; st.Save();
            List<string> errors = PolicyEngine.RemoveAll(); PrintErrors(errors);
            if (errors.Count != 0 || OwnedPolicy.Exists) { Console.Error.WriteLine("恢复未完成，保留恢复记录和程序文件。"); return 1; }
            Maintenance.CancelForUninstall();
            // Registry ownership restoration was already verified above. A failed
            // notification is not a reason to keep the service or credentials installed.
            // The interactive user must close/reopen browsers and verify live policy.
            if(st.Browser&&!PolicyEngine.RequestBrowserRefresh("uninstall"))Console.WriteLine("BROWSER_REFRESH_NOT_CONFIRMED: 原有注册表策略已恢复；请完全关闭并重新打开浏览器，检查实际策略。");
            // Do not delete a service whose executable was replaced by another product.
            using(var b=Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine,Microsoft.Win32.RegistryView.Registry64))
            using(var k=b.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\InstallGuard"))if(k!=null){
                string image=Convert.ToString(k.GetValue("ImagePath"));
                string expected="\""+Path.Combine(Paths.InstallDir,"InstallGuard.exe")+"\" --service";
                if(!String.Equals(image,expected,StringComparison.OrdinalIgnoreCase))throw new IOException("授权服务归属无法确认，不删除");
            }
            StopService();
            string output;
            if (ServiceExists() && RunProc("sc.exe","delete " + Paths.ServiceName,out output) != 0) { Console.Error.WriteLine(output); return 1; }
            for(int i=0;i<20&&!RecoveryChecks.ServiceAbsent();i++)Thread.Sleep(500);
            if(!RecoveryChecks.ServiceAbsent())throw new IOException("服务尚未完全删除，关闭授权窗口后重试");
            if (Has(args,"--purge")) {
                RecoveryChecks.PlainTree(Paths.DataDir);
                // Unified mode never uses service staging; preserve unexpected files.
                if(!st.Srp){
                    if(Directory.GetDirectories(Paths.DataDir).Length!=0)throw new IOException("授权数据目录含未知文件夹，保留资料供人工检查");
                    string[] known={"version-v02-trial","secret.bin","password.hash","state.ini","blocked_paths.txt","exceptions.txt","allowed_extensions.txt","local_extensions.txt","audit.log","audit.log.1","totp-last-counter.txt","auth-attempts.txt"};
                    foreach(string f in Directory.GetFiles(Paths.DataDir)){
                        string name=Path.GetFileName(f);bool own=known.Contains(name,StringComparer.OrdinalIgnoreCase);
                        if(!own)foreach(string k in known)if(Regex.IsMatch(name,"^"+Regex.Escape(k)+@"\.[0-9a-f]{32}\.tmp$",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant)){own=true;break;}
                        if(!own)throw new IOException("授权数据目录含未知文件，保留资料："+name);
                    }
                    foreach(string f in Directory.GetFiles(Paths.DataDir))if(!String.Equals(f,Paths.VersionFile,StringComparison.OrdinalIgnoreCase)&&!String.Equals(f,Paths.StateFile,StringComparison.OrdinalIgnoreCase))File.Delete(f);
                    byte[] marker=File.ReadAllBytes(Paths.VersionFile),state=File.ReadAllBytes(Paths.StateFile);
                    try{File.Delete(Paths.StateFile);File.Delete(Paths.VersionFile);Directory.Delete(Paths.DataDir,false);}catch{if(Directory.Exists(Paths.DataDir)){LineFile.AtomicWrite(Paths.StateFile,state);LineFile.AtomicWrite(Paths.VersionFile,marker);}throw;}
                }else Directory.Delete(Paths.DataDir,true);
            }
            Console.WriteLine("本工具管理的策略已移除。请重新打开浏览器并核实安装是否正常。程序退出后可运行 Uninstall.bat 清理文件。");
            return 0;
        }

        // ------------------------------------------------------------------ auth

        public static int Init(string[] args)
        {
            DataStore.EnsureDefaults();
            bool force = Has(args, "--force");
            string given = ValueOf(args, "--secret");
            if (AuthManager.HasSecret && !force)
            {
                Console.WriteLine("已存在 TOTP 密钥。要重新生成请加 --force；查看密钥请用 show-secret。");
                return 0;
            }
            byte[] secret = given != null ? Base32.Decode(given) : Crypto.RandomBytes(20);
            if (secret.Length < 10) { Console.Error.WriteLine("密钥太短（至少 10 字节）。"); return 1; }
            AuthManager.SaveSecret(secret);
            PrintEnrollment(secret);
            return 0;
        }

        public static int ShowSecret()
        {
            byte[] s = AuthManager.LoadSecret();
            if (s == null) { Console.WriteLine("尚未生成 TOTP 密钥，请先运行 init。"); return 1; }
            PrintEnrollment(s);
            return 0;
        }

        static string ReadPassword(string prompt)
        {
            Console.Write(prompt);
            var sb = new StringBuilder();
            while (true)
            {
                ConsoleKeyInfo k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter) break;
                if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
                if (k.KeyChar != '\0') sb.Append(k.KeyChar);
            }
            Console.WriteLine();
            return sb.ToString();
        }

        public static int SetPassword()
        {
            DataStore.EnsureDefaults();
            string p1 = ReadPassword("新的固定密码: ").Trim();
            if (p1.Length < 6) { Console.Error.WriteLine("密码至少 6 位（建议更长）。"); return 1; }
            string p2 = ReadPassword("再输入一次: ").Trim();
            if (p1 != p2) { Console.Error.WriteLine("两次输入不一致。"); return 1; }
            AuthManager.SetPassword(p1);
            Console.WriteLine("已设置固定密码。");
            return 0;
        }

        // Only the elevated trial manager uses stdin; never pass passwords as command-line arguments.
        public static int SetPasswordStdin()
        {
            if (!File.Exists(Paths.VersionFile) || !Directory.Exists(Paths.DataDir)) return 1;
            string p1, p2;
            try { p1 = Encoding.UTF8.GetString(Convert.FromBase64String(Console.ReadLine())); p2 = Encoding.UTF8.GetString(Convert.FromBase64String(Console.ReadLine())); }
            catch { return 1; }
            if (p1 == null || p1.Length < 8 || p1.Length > 128 || p1 != p2 || p1.Trim() != p1) return 1;
            AuthManager.SetPassword(p1); return 0;
        }

        public static int ClearPassword()
        {
            if (!AuthManager.HasSecret && State.Load().Enabled) { Console.Error.WriteLine("至少需要保留一种授权方式。"); return 1; }
            if (File.Exists(Paths.PasswordFile)) File.Delete(Paths.PasswordFile);
            Console.WriteLine("已清除固定密码。");
            return 0;
        }

        public static int Verify(string[] args)
        {
            if (args.Length < 2) { Console.Error.WriteLine("用法: verify <6位码|密码>"); return 1; }
            string msg;
            bool ok = AuthManager.Check(args[1], out msg);
            Console.WriteLine(ok ? "有效" : "无效: " + msg);
            return ok ? 0 : 1;
        }

        // ------------------------------------------------------------------ apply / status

        public static int Apply()
        {
            if (!File.Exists(Paths.VersionFile)) return 1;
            RequireService();
            List<string> errors = PolicyEngine.ApplyAll(); PrintErrors(errors);
            return errors.Count == 0 ? 0 : 1;
        }
        public static int SetEnabled(bool enabled)
        {
            if (!File.Exists(Paths.VersionFile)) return 1;
            State st = State.Load();
            if (enabled) { RequireService(); PolicyEngine.Preflight(st); }
            st.Enabled = enabled; st.Save();
            List<string> errors = PolicyEngine.ApplyAll(); PrintErrors(errors);
            if (enabled && errors.Count != 0) { st.Enabled = false; st.Save(); PrintErrors(PolicyEngine.RemoveAll()); }
            Console.WriteLine(errors.Count == 0 ? "本工具管理的策略操作已完成，请重启 Windows 和浏览器后验证。" : "策略操作失败，请检查恢复记录。");
            return errors.Count == 0 ? 0 : 1;
        }

        public static int Status()
        {
            if (ServiceExists()) { using (var svc = new ServiceController(Paths.ServiceName)) Console.WriteLine("Service: " + svc.Status); }
            else Console.WriteLine("Service: not installed");
            if (Directory.Exists(Paths.DataDir))
            {
                State st = State.Load();
                Console.WriteLine("总开关={0}  浏览器管控={1}  路径拦截(SRP)={2}  屏蔽商店={3}",
                    st.Enabled, st.Browser, st.Srp, st.BlockStore);
                Console.WriteLine("TOTP 密钥: {0}   固定密码: {1}",
                    AuthManager.HasSecret ? "已设置" : "未设置", AuthManager.HasPassword ? "已设置" : "未设置");
                Console.WriteLine("已允许的扩展: " + AllowedExtensions.Load().Count);
                Console.WriteLine("SRP 规则: " + PolicyEngine.SrpSummary());
            }
            else Console.WriteLine("配置目录不存在（尚未安装）。");
            return 0;
        }

        // ------------------------------------------------------------------ extensions

        public static int ListExt()
        {
            List<string> ids = AllowedExtensions.Load();
            if (ids.Count == 0) Console.WriteLine("（允许列表为空：所有浏览器扩展都被禁止）");
            foreach (string id in ids) Console.WriteLine(id);
            return 0;
        }

        public static int AllowExt(string[] args)
        {
            if (args.Length < 2) { Console.Error.WriteLine("用法: allow-ext <扩展ID|商店链接>"); return 1; }
            string id = ExtId.Normalize(args[1]);
            if (id == null) { Console.Error.WriteLine("无法识别的扩展 ID。"); return 1; }
            if (PolicyEngine.IsExternallyBlocked(id)) { Console.Error.WriteLine("该扩展已被原有浏览器策略禁止。"); return 1; }
            DataStore.EnsureDefaults();
            Console.WriteLine(AllowedExtensions.Add(id) ? "已允许: " + id : "已在允许列表中: " + id);
            if (!State.Load().Enabled) return 0;
            return Apply();
        }

        public static int RevokeExt(string[] args)
        {
            if (args.Length < 2) { Console.Error.WriteLine("用法: revoke-ext <扩展ID>"); return 1; }
            string id = ExtId.Normalize(args[1]);
            if (id == null) { Console.Error.WriteLine("无法识别的扩展 ID。"); return 1; }
            bool removed = AllowedExtensions.Remove(id);
            removed = LocalExtensions.Change(id,false) || removed;
            Console.WriteLine(removed ? "已撤销: " + id : "不在允许列表中: " + id);
            if (!State.Load().Enabled) return 0;
            return Apply();
        }

        static IEnumerable<string> UserProfiles()
        {
            string users = Path.Combine((Environment.GetEnvironmentVariable("SystemDrive") ?? "C:") + "\\", "Users");
            if (!Directory.Exists(users)) yield break;
            string[] skip = new string[] { "Public", "Default", "Default User", "All Users" };
            foreach (string d in Directory.GetDirectories(users))
            {
                string name = Path.GetFileName(d);
                if (skip.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
                yield return d;
            }
        }

        public static int ImportExt()
        {
            DataStore.EnsureDefaults();
            string[] browsers = new string[] {
                @"AppData\Local\Google\Chrome\User Data",
                @"AppData\Local\Microsoft\Edge\User Data",
                @"AppData\Local\BraveSoftware\Brave-Browser\User Data"
            };
            var idRegex = new Regex("^[a-p]{32}$");
            var found = new SortedDictionary<string, string>();
            foreach (string profile in UserProfiles())
                foreach (string b in browsers)
                {
                    string userData = Path.Combine(profile, b);
                    if (!Directory.Exists(userData)) continue;
                    foreach (string prof in Directory.GetDirectories(userData))
                    {
                        string extDir = Path.Combine(prof, "Extensions");
                        if (!Directory.Exists(extDir)) continue;
                        foreach (string e in Directory.GetDirectories(extDir))
                        {
                            string id = Path.GetFileName(e);
                            if (idRegex.IsMatch(id) && !found.ContainsKey(id)) found[id] = GuessName(e);
                        }
                    }
                }

            int added = 0;
            foreach (KeyValuePair<string, string> kv in found)
            {
                bool isNew = AllowedExtensions.Add(kv.Key);
                if (isNew) added++;
                Console.WriteLine((isNew ? "[新增] " : "[已有] ") + kv.Key + "  " + kv.Value);
            }
            Console.WriteLine("共发现 " + found.Count + " 个扩展，新增 " + added + " 个。Firefox 扩展暂不支持自动导入，请用 allow-ext 手动添加。");
            if (!State.Load().Enabled) return 0;
            return Apply();
        }

        static string GuessName(string extIdDir)
        {
            try
            {
                string latest = Directory.GetDirectories(extIdDir).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).LastOrDefault();
                if (latest == null) return "";
                string manifest = Path.Combine(latest, "manifest.json");
                if (!File.Exists(manifest)) return "";
                Match m = Regex.Match(File.ReadAllText(manifest, Encoding.UTF8), "\"name\"\\s*:\\s*\"([^\"]*)\"");
                return m.Success ? m.Groups[1].Value : "";
            }
            catch { return ""; }
        }

        // ------------------------------------------------------------------ scan

        static readonly string[] ScanExts = new string[] { ".exe", ".msi", ".bat", ".cmd" };

        public static int Scan()
        {
            List<string> blocked = LineFile.Read(Paths.BlockedFile);
            List<string> exceptions = LineFile.Read(Paths.ExceptionsFile);
            if (blocked.Count == 0) blocked = DataStore.DefaultBlocked.ToList();
            if (exceptions.Count == 0) exceptions = DataStore.DefaultExceptions.ToList();

            Console.WriteLine("扫描：当前会被路径拦截规则挡住的“已存在的程序”（Program Files/Windows 下的不受影响）");
            Console.WriteLine("此版本不使用例外白名单；如有重要程序位于目标路径，先不要启用 SRP。\n");

            var suggestions = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            int total = 0;
            foreach (string profile in UserProfiles())
            {
                var excExpanded = exceptions.Select(e => PathTemplate.Expand(e, profile).TrimEnd('\\')).ToList();
                foreach (string tpl in blocked)
                {
                    string root = PathTemplate.Expand(tpl, profile).TrimEnd('\\');
                    if (!Directory.Exists(root)) continue;
                    var byTop = new SortedDictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    CountExecutables(root, root, 0, byTop);
                    foreach (KeyValuePair<string, int> kv in byTop)
                    {
                        bool excepted = excExpanded.Any(x => kv.Key.StartsWith(x, StringComparison.OrdinalIgnoreCase));
                        if (excepted) continue;
                        total++;
                        Console.WriteLine("  [将被拦截] " + kv.Key + "   (" + kv.Value + " 个可执行文件)");
                        suggestions.Add(PathTemplate.ToTemplate(kv.Key, profile));
                    }
                }
            }
            Console.WriteLine();
            if (total == 0) Console.WriteLine("没有发现会受影响的现有程序。");
            else
            {
                Console.WriteLine("需要人工复核的目录（本版不会自动放行）：");
                foreach (string s in suggestions) Console.WriteLine("  " + s);
            }
            return 0;
        }

        static void CountExecutables(string root, string dir, int depth, SortedDictionary<string, int> byTop)
        {
            if (depth > 4) return;
            try
            {
                foreach (string f in Directory.GetFiles(dir))
                {
                    string ext = Path.GetExtension(f).ToLowerInvariant();
                    if (!ScanExts.Contains(ext)) continue;
                    string top = dir.Equals(root, StringComparison.OrdinalIgnoreCase) ? f : TopLevel(root, dir);
                    int n;
                    byTop.TryGetValue(top, out n);
                    byTop[top] = n + 1;
                }
                foreach (string d in Directory.GetDirectories(dir))
                {
                    FileAttributes a = File.GetAttributes(d);
                    if ((a & FileAttributes.ReparsePoint) != 0) continue; // junctions/symlinks
                    CountExecutables(root, d, depth + 1, byTop);
                }
            }
            catch (UnauthorizedAccessException) { }
            catch (IOException) { }
        }

        static string TopLevel(string root, string dir)
        {
            string rel = dir.Substring(root.Length).TrimStart('\\');
            int i = rel.IndexOf('\\');
            string first = i < 0 ? rel : rel.Substring(0, i);
            return root + "\\" + first;
        }
    }
}
