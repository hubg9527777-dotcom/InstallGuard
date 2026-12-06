// v0.2 administrator anti-accidental-install trial. No default-deny SRP.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
namespace InstallGuard
{
    internal static class Reg
    {
        public static RegistryKey Hklm() { return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64); }
    }
    internal static class PolicyEngine
    {
        const string SrpRoot = @"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
        static readonly string[] Roots = {
            @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge",
            @"SOFTWARE\Policies\BraveSoftware\Brave", @"SOFTWARE\Policies\Chromium" };
        const string Firefox = @"SOFTWARE\Policies\Mozilla\Firefox";
        const string Marker = "InstallGuard-managed v0.2";
        // Store UI access only. Do not block Appx generally or change update services.
        internal const string StoreRoot = @"SOFTWARE\Policies\Microsoft\WindowsStore";
        internal const string StoreValue = "RemoveWindowsStore";
        internal static bool SupportsStoreEntry(string edition,int build,int ubr){
            // Deliberately exclude Pro/Home and unknown editions; do not infer support from registry write success.
            if(build<19041 || (build<=19043 && ubr<1202))return false;
            return new[]{"Enterprise","EnterpriseN","EnterpriseS","EnterpriseSN","Education","EducationN"}.Contains(edition,StringComparer.OrdinalIgnoreCase);
        }
        internal static bool CanClaimStoreEntry(){
            using(var h=Reg.Hklm())using(var version=h.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")){
                int build,ubr;
                if(version==null||!Int32.TryParse(Convert.ToString(version.GetValue("CurrentBuildNumber")),out build)||!Int32.TryParse(Convert.ToString(version.GetValue("UBR")),out ubr)||!SupportsStoreEntry(Convert.ToString(version.GetValue("EditionID")),build,ubr))return false;
                using(var k=h.OpenSubKey(StoreRoot))if(k!=null&&k.GetValueNames().Contains(StoreValue,StringComparer.OrdinalIgnoreCase))return false;
            }
            using(var u=RegistryKey.OpenBaseKey(RegistryHive.CurrentUser,RegistryView.Registry64))using(var k=u.OpenSubKey(StoreRoot))if(k!=null&&k.GetValueNames().Contains(StoreValue,StringComparer.OrdinalIgnoreCase))return false;
            return true;
        }
        internal static bool IncludeStoreEntry(bool configured,bool maintenance){return configured&&!maintenance;}

        public static readonly string[] SrpTypes = { "EXE", "COM", "MSI", "MSP", "MST", "SCR" };
        static readonly string[] ConflictingExtensionPolicies = { "ExtensionInstallBlocklist", "ExtensionInstallAllowlist", "ExtensionInstallForcelist", "ExtensionInstallBlacklist", "ExtensionInstallWhitelist", "ExtensionInstallSources", "ExtensionAllowedTypes", "ExtensionSettings" };
        // Only the simple machine-level Chromium blocklist format is supported for coexistence.
        // The existing key is never owned or modified. Unsupported policies still fail preflight.
        public static bool IsSimpleBlockEntry(string name, RegistryValueKind kind, string value)
        {
            int index;
            return kind == RegistryValueKind.String && int.TryParse(name, out index) && index > 0 &&
                index.ToString(System.Globalization.CultureInfo.InvariantCulture) == name && value != null && value.Length == 32 && ExtId.IsChromium(value);
        }
        static List<string> ReadSimpleBlocklist(RegistryKey root, string path)
        {
            var ids = new List<string>();
            using (RegistryKey k = root.OpenSubKey(path + @"\ExtensionInstallBlocklist"))
            {
                if (k == null) return ids;
                if (k.SubKeyCount != 0) throw new InvalidOperationException("Unsupported existing blocklist: " + path);
                foreach (string n in k.GetValueNames())
                {
                    string id = k.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (!IsSimpleBlockEntry(n, k.GetValueKind(n), id))
                        throw new InvalidOperationException("Unsupported existing blocklist entry: " + path + " / " + n);
                    ids.Add(id);
                }
            }
            return ids;
        }
        public static bool IsExternallyBlocked(string id)
        {
            if (!ExtId.IsChromium(id)) return false;
            using (RegistryKey h = Reg.Hklm())
                return Roots.Any(p => ReadSimpleBlocklist(h,p).Contains(id,StringComparer.Ordinal));
        }
        static void CheckExtensionConflicts(RegistryKey root, string path, bool machine)
        {
            using (RegistryKey k = root.OpenSubKey(path))
            {
                if (k == null) return;
                foreach (string n in ConflictingExtensionPolicies.Concat(new string[] { "ExtensionDeveloperModeSettings", "BlockExternalExtensions", "Extensions", "InstallAddonsPermission" }))
                {
                    if (machine && Roots.Contains(path, StringComparer.OrdinalIgnoreCase) && n == "ExtensionInstallBlocklist" &&
                        !k.GetValueNames().Contains(n, StringComparer.OrdinalIgnoreCase))
                    { ReadSimpleBlocklist(root,path); continue; }
                    if (k.GetSubKeyNames().Contains(n, StringComparer.OrdinalIgnoreCase) ||
                        (k.GetValueNames().Contains(n, StringComparer.OrdinalIgnoreCase) && !(machine && OwnedPolicy.Owns(path, n))))
                        throw new InvalidOperationException("Existing browser extension policy: " + path + " / " + n);
                }
            }
        }
        public static bool IsSafeSrpBaseline(string[] names, int subkeys, bool authZero)
        { return subkeys == 0 && (names.Length == 0 || (names.Length == 1 && names[0].Equals("AuthenticodeEnabled", StringComparison.OrdinalIgnoreCase) && authZero)); }
        public static void Preflight(State st)
        {
            using (RegistryKey h = Reg.Hklm())
            using (RegistryKey u = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64))
            {
                if (st.Srp)
                {
                    using (RegistryKey k = h.OpenSubKey(SrpRoot))
                        if (k != null && !OwnedPolicy.Exists && !IsSafeSrpBaseline(k.GetValueNames(), k.SubKeyCount,
                            object.Equals(k.GetValue("AuthenticodeEnabled"), 0))) throw new InvalidOperationException("Existing SRP policy; refusing to overwrite.");
                    using (RegistryKey k = u.OpenSubKey(SrpRoot))
                        if (k != null && !IsSafeSrpBaseline(k.GetValueNames(), k.SubKeyCount, object.Equals(k.GetValue("AuthenticodeEnabled"), 0))) throw new InvalidOperationException("Existing user SRP policy.");
                    using (RegistryKey k = h.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\SrpV2"))
                        if (k != null && (k.SubKeyCount != 0 || k.ValueCount != 0)) throw new InvalidOperationException("Existing AppLocker policy.");
                }
                if (st.Browser)
                {
                    using (RegistryKey k = h.OpenSubKey(@"SOFTWARE\Classes\installguard"))
                        if(k != null && !OwnedPolicy.Owns(@"SOFTWARE\Classes\installguard","URL Protocol")) throw new InvalidOperationException("Existing InstallGuard URI handler.");
                    using (RegistryKey k = u.OpenSubKey(@"SOFTWARE\Classes\installguard"))
                        if(k != null) throw new InvalidOperationException("Existing user InstallGuard URI handler.");
                    foreach (string p in Roots.Concat(new string[] { Firefox })) { CheckExtensionConflicts(h, p, true); CheckExtensionConflicts(u, p, false); }
                    foreach (string pf in new string[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) })
                        foreach (string name in new string[] { "Mozilla Firefox", "Mozilla Firefox ESR" })
                            if (!string.IsNullOrEmpty(pf) && File.Exists(Path.Combine(pf, name, "distribution", "policies.json")))
                                throw new InvalidOperationException("Existing Firefox policies.json; refusing to replace its policy source.");
                }
                // The ownership journal refuses pre-existing or externally changed machine values.
                // Do not touch any independently configured user Store policy.
                if(st.BlockStore)using(var k=h.OpenSubKey(StoreRoot))
                    if(k!=null&&k.GetValueNames().Contains(StoreValue,StringComparer.OrdinalIgnoreCase)&&!OwnedPolicy.Owns(StoreRoot,StoreValue))throw new InvalidOperationException("存在其他微软商城策略，不覆盖。");
            }
        }
        static PolicyValue D(string p, string n, int v) { return OwnedPolicy.Make(p,n,v,RegistryValueKind.DWord); }
        static PolicyValue S(string p, string n, string v) { return OwnedPolicy.Make(p,n,v,RegistryValueKind.String); }
        static PolicyValue M(string p, string n, string[] v) { return OwnedPolicy.Make(p,n,v,RegistryValueKind.MultiString); }
        public static Guid RuleGuid(string level, string path)
        { using (MD5 md5 = MD5.Create()) return new Guid(md5.ComputeHash(Encoding.UTF8.GetBytes(level + "|" + path.ToLowerInvariant()))); }
        public static bool InProfile(string profile, string path)
        {
            if (string.IsNullOrEmpty(profile) || string.IsNullOrEmpty(path)) return false;
            return path.StartsWith(profile.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);
        }
        public static string BuildSettings(IList<string> ids, bool chromium)
        { return BuildSettings(ids, chromium, new List<string>()); }
        public static string BuildSettings(IList<string> ids, bool chromium, IList<string> externalBlocked)
        { return BuildSettings(ids, chromium, externalBlocked, false); }
        public static string BuildSettings(IList<string> ids, bool chromium, IList<string> externalBlocked, bool localSource)
        {
            var deny = new HashSet<string>(externalBlocked.Where(id => chromium && ExtId.IsChromium(id)), StringComparer.Ordinal);
            var b = new StringBuilder("{\"*\":{\"installation_mode\":\"blocked\",\"blocked_install_message\":\"InstallGuard：请打开安装保护，点击临时授权。\"");
            if (chromium && localSource) b.Append(",\"install_sources\":[\"http://127.0.0.1/*\"]");
            b.Append('}');
            foreach (string id in deny.OrderBy(x => x, StringComparer.Ordinal))
                b.Append(",\"").Append(id).Append("\":{\"installation_mode\":\"blocked\"}");
            foreach (string id in ids.Distinct(StringComparer.Ordinal))
            {
                if (deny.Contains(id) || ExtId.Normalize(id) != id || (chromium ? !ExtId.IsChromium(id) : !ExtId.IsFirefox(id))) continue;
                b.Append(",\"").Append(id).Append("\":{\"installation_mode\":\"allowed\"}");
            }
            return b.Append('}').ToString();
        }
        // Kept for original pure tests; actual Firefox policy uses REG_MULTI_SZ ExtensionSettings.
        public static string BuildFirefoxPolicy(IList<string> ids)
        {
            var b = new StringBuilder("{\"policies\":{\"ExtensionSettings\":{\"*\":{\"installation_mode\":\"blocked\",\"blocked_install_message\":\"InstallGuard\"}");
            foreach (string id in ids) if (ExtId.Normalize(id) == id) b.Append(",\"").Append(id).Append("\": { \"installation_mode\": \"allowed\" }");
            return b.Append("}}}").ToString();
        }
        static List<PolicyValue> Plan(State st, bool maintenance = false)
        {
            var plan = new List<PolicyValue>();
            if (st.Browser && !maintenance)
            {
                List<string> ids = AllowedExtensions.Load();
                foreach (string p in Roots)
                {
                    bool chrome = p.EndsWith(@"Google\Chrome",StringComparison.OrdinalIgnoreCase);
                    var local = chrome ? LocalExtensions.Load() : new List<string>();
                    using (RegistryKey h = Reg.Hklm())
                        plan.Add(S(p,"ExtensionSettings",BuildSettings(ids.Concat(local).ToList(),true,ReadSimpleBlocklist(h,p),local.Count != 0)));
                    // Do not change the developer-mode switch: existing unpacked extensions need it.
                    // Default-deny ExtensionSettings still blocks new unpacked loads in Chromium.
                    if (p.EndsWith("Edge")) plan.Add(D(p,"BlockExternalExtensions",1));
                }
                plan.Add(M(Firefox,"ExtensionSettings",new string[] { BuildSettings(ids,false) }));
            }
            if(IncludeStoreEntry(st.BlockStore,maintenance))plan.Add(D(StoreRoot,StoreValue,1));
            if (st.Srp)
            {
                // Narrow fixed paths only; no rule for Windows, Program Files, or all AppData.
                string profile = st.ProfileRoot;
                if (string.IsNullOrEmpty(profile) || !Directory.Exists(profile)) throw new InvalidOperationException("Missing installation profile.");
                var paths = LineFile.Read(Paths.BlockedFile).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (paths.Count == 0) throw new InvalidOperationException("No blocked locations configured.");
                foreach (string path in paths)
                {
                    string full = Path.GetFullPath(path);
                    if (!InProfile(profile,full) || !DataStore.DefaultBlocked.Select(t => PathTemplate.Expand(t,profile)).Contains(full,StringComparer.OrdinalIgnoreCase) || full.IndexOfAny(new char[] {'*','?','%'}) >= 0) throw new InvalidOperationException("Unsafe path rule: " + path);
                    string p = SrpRoot + @"\0\Paths\" + RuleGuid("0",full).ToString("B").ToUpperInvariant();
                    plan.Add(OwnedPolicy.Make(p,"ItemData",full,RegistryValueKind.ExpandString));
                    plan.Add(OwnedPolicy.Make(p,"LastModified",File.GetCreationTimeUtc(Paths.BlockedFile).ToFileTimeUtc(),RegistryValueKind.QWord));
                    plan.Add(D(p,"SaferFlags",0));
                    plan.Add(S(p,"Description",Marker));
                }
                using (RegistryKey h = Reg.Hklm()) using (RegistryKey k = h.OpenSubKey(SrpRoot))
                    if (k == null || !k.GetValueNames().Contains("AuthenticodeEnabled",StringComparer.OrdinalIgnoreCase) || OwnedPolicy.Owns(SrpRoot,"AuthenticodeEnabled")) plan.Add(D(SrpRoot,"AuthenticodeEnabled",0));
                plan.Add(M(SrpRoot,"ExecutableTypes",SrpTypes));
                plan.Add(D(SrpRoot,"DefaultLevel",0x40000));
                plan.Add(D(SrpRoot,"PolicyScope",0));
                plan.Add(D(SrpRoot,"TransparentEnabled",1));
            }
            string ui = Path.Combine(Paths.InstallDir,"InstallGuardClient.exe");
            if (st.Srp) plan.Add(S(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run","InstallGuardWatch","\"" + ui + "\" --watch"));
            if (st.Browser)
            {
                string uri = @"SOFTWARE\Classes\installguard";
                plan.Add(S(uri,"","URL:InstallGuard authorization"));
                plan.Add(S(uri,"URL Protocol",""));
                plan.Add(S(uri+@"\shell\open\command","","\""+ui+"\" --store-uri \"%1\""));
                string p = @"SOFTWARE\Classes\Directory\shell\InstallGuardLocal";
                plan.Add(S(p,"","InstallGuard 授权自研扩展"));
                plan.Add(S(p+@"\command","","\""+ui+"\" --local \"%1\""));
            }
            if (st.Srp) foreach (string prog in new string[] { "exefile", "Msi.Package" })
            {
                string p = @"SOFTWARE\Classes\" + prog + @"\shell\InstallGuardAuth";
                string client = Path.Combine(Paths.InstallDir,"InstallGuardClient.exe");
                plan.Add(S(p,"","InstallGuard 授权安装"));
                plan.Add(S(p,"Icon",client));
                plan.Add(S(p+@"\command","","\""+client+"\" \"%1\""));
            }
            return plan;
        }
        // The lease removes only our browser restrictions; URI and folder routes stay.
        // External policies are never overwritten or removed.
        public static void ApplyMaintenance(bool open)
        {
            State st=State.Load();
            if(!st.Enabled||!st.Browser||st.Srp)throw new InvalidOperationException("维护模式状态无效");
            Preflight(st);
            var normal=Plan(st);var desired=open?Plan(st,true):normal;
            OwnedPolicy.Apply(desired);
            OwnedPolicy.VerifyExact(desired);
            if(open)OwnedPolicy.VerifyAbsent(normal.Where(v=>!desired.Any(d=>d.Id==v.Id)));
            // A failed refresh request must not report a successful maintenance transition.
            // On restore, the marker remains and the service/task retries; registry policy
            // has already been restored. A successful request is not browser acknowledgement.
            if(!RequestBrowserRefresh(open?"maintenance-open":"maintenance-end"))throw new IOException("浏览器策略刷新请求失败，维护状态未确认，请检查报告");
            OwnedPolicy.VerifyExact(desired);
            if(open)OwnedPolicy.VerifyAbsent(normal.Where(v=>!desired.Any(d=>d.Id==v.Id)));
        }
        // Chromium's Windows loader listens for Group Policy notifications. A request
        // is NOT an acknowledgement by any particular running browser/profile.
        [System.Runtime.InteropServices.DllImport("userenv.dll", SetLastError=true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        static extern bool RefreshPolicy([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool machine);
        [System.Runtime.InteropServices.DllImport("userenv.dll", SetLastError=true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        static extern bool RefreshPolicyEx([System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool machine, uint flags);
        // Three bounded attempts, only retry when Windows rejects the request.
        // Success is a Windows request acceptance, NEVER a browser acknowledgement.
        internal static bool TryRefreshRequests(Func<int,bool> request, Action pause)
        {
            for (int attempt=0; attempt<3; attempt++) {
                if (request(attempt)) return true;
                if (attempt<2) pause();
            }
            return false;
        }
        public static bool RequestBrowserRefresh(string reason)
        {
            return TryRefreshRequests(delegate(int attempt) {
                bool force=attempt!=1;
                try {
                    bool ok=force?RefreshPolicyEx(true,1u):RefreshPolicy(true); // RP_FORCE
                    int error=ok?0:System.Runtime.InteropServices.Marshal.GetLastWin32Error();
                    Log.Audit("BROWSER_REFRESH_REQUEST reason="+reason+" attempt="+(attempt+1)+" force="+force+" accepted="+ok+" win32="+error+"; browser consumption NOT verified");
                    return ok;
                } catch(Exception ex) {
                    Log.Error("BROWSER_REFRESH_REQUEST_FAILED attempt="+(attempt+1)+" "+ex.GetType().Name);
                    return false;
                }
            },delegate{System.Threading.Thread.Sleep(250);});
        }
        internal static void VerifyBrowserProtection(State st){
            if(!st.Enabled||!st.Browser||st.Srp)throw new InvalidOperationException("安装保护未开启");
            OwnedPolicy.VerifyExact(Plan(st));
        }
        public static void RemoveAllChecked(){OwnedPolicy.Remove();if(OwnedPolicy.Exists)throw new InvalidOperationException("策略恢复记录仍存在");}
        public static List<string> ApplyAll()
        {
            var errors = new List<string>();
            try { State st = State.Load(); if (!st.Enabled) OwnedPolicy.Remove(); else { Preflight(st); var desired=Plan(st); OwnedPolicy.Apply(desired); OwnedPolicy.VerifyExact(desired); } }
            catch(Exception ex) { errors.Add(ex.Message); Log.Error(ex.Message); }
            return errors;
        }
        public static List<string> RemoveAll()
        { var errors = new List<string>(); try { OwnedPolicy.Remove(); } catch(Exception ex) { errors.Add(ex.Message); Log.Error(ex.Message); } return errors; }
        public static string SrpSummary() { return "PolicyScope=0 trial; default unrestricted; selected user paths only. Restart Windows after enabling or disabling; existing launchers may retain previous policy. Actual enforcement requires probe."; }
    }
}
