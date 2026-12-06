// SelfTest.cs - pure-logic tests that do not need Windows/admin. Run: InstallGuard.exe selftest
using System;
using System.Collections.Generic;
using System.Text;

namespace InstallGuard
{
    internal static class SelfTest
    {
        static int _fail, _pass;

        static void Check(string name, bool cond)
        {
            if (cond) { _pass++; Console.WriteLine("  ok   " + name); }
            else { _fail++; Console.WriteLine("  FAIL " + name); }
        }

        public static int Run()
        {
            Console.WriteLine("InstallGuard selftest");
            var fixture=new System.Xml.Linq.XDocument(new System.Xml.Linq.XElement("AppLockerPolicy",new System.Xml.Linq.XAttribute("Version","1"),new System.Xml.Linq.XElement("RuleCollection",new System.Xml.Linq.XAttribute("Type","Appx"),new System.Xml.Linq.XAttribute("EnforcementMode","Enabled"),StoreEntry.DenyRule()),new System.Xml.Linq.XElement("RuleCollection",new System.Xml.Linq.XAttribute("Type","Exe"),new System.Xml.Linq.XAttribute("EnforcementMode","Enabled"),new System.Xml.Linq.XElement("FilePathRule",new System.Xml.Linq.XAttribute("Name","fixture")))));
            var opened=StoreEntry.WithoutDeny(fixture);
            Check("Store exact package deny",StoreEntry.HasDeny(fixture)&&!StoreEntry.HasDeny(opened));
            Check("Store lease variant valid",StoreEntry.IsOpenVariant(opened,fixture));
            Check("Store locked and open differ",!StoreEntry.Same(fixture,opened));
            var changed=new System.Xml.Linq.XDocument(opened);changed.Root.Element("RuleCollection").SetAttributeValue("EnforcementMode","AuditOnly");
            Check("Store lease rejects changed collection",!StoreEntry.IsOpenVariant(changed,fixture));
            var attrA=new System.Xml.Linq.XDocument(new System.Xml.Linq.XElement("AppLockerPolicy",new System.Xml.Linq.XElement("Example",new System.Xml.Linq.XAttribute("A","x;B=y"))));
            var attrB=new System.Xml.Linq.XDocument(new System.Xml.Linq.XElement("AppLockerPolicy",new System.Xml.Linq.XElement("Example",new System.Xml.Linq.XAttribute("A","x"),new System.Xml.Linq.XAttribute("B","y"))));
            Check("Policy comparison rejects ambiguous attribute concatenation",!StoreEntry.Same(attrA,attrB));
            var changedVersion=new System.Xml.Linq.XDocument(fixture);changedVersion.Root.SetAttributeValue("Version","2");
            Check("Policy comparison rejects different root version",!StoreEntry.Same(fixture,changedVersion));
            var reordered=new System.Xml.Linq.XDocument(fixture);var firstCollection=reordered.Root.FirstNode;firstCollection.Remove();reordered.Root.Add(firstCollection);
            Check("Policy comparison ignores collection order",StoreEntry.Same(fixture,reordered));
            var whitespace=new System.Xml.Linq.XDocument(fixture);whitespace.Root.Add(new System.Xml.Linq.XElement("RuleCollection",new System.Xml.Linq.XAttribute("Type","Msi"),new System.Xml.Linq.XAttribute("EnforcementMode","NotConfigured")));
            Check("Policy comparison ignores empty unconfigured collection",StoreEntry.Same(fixture,whitespace));
            Check("Store Enterprise supported",PolicyEngine.SupportsStoreEntry("Enterprise",22631,1000));
            Check("Store Education supported",PolicyEngine.SupportsStoreEntry("EducationN",26100,1000));
            Check("Store Pro unsupported",!PolicyEngine.SupportsStoreEntry("Professional",27924,1000));
            Check("Store Home unsupported",!PolicyEngine.SupportsStoreEntry("Core",26100,1000));
            Check("Store unknown edition unsupported",!PolicyEngine.SupportsStoreEntry("Unknown",26100,1000));
            Check("Store old build unsupported",!PolicyEngine.SupportsStoreEntry("Enterprise",19041,1201));
            Check("Store entry restricted only outside lease",PolicyEngine.IncludeStoreEntry(true,false)&&!PolicyEngine.IncludeStoreEntry(true,true)&&!PolicyEngine.IncludeStoreEntry(false,false)&&!PolicyEngine.IncludeStoreEntry(false,true));
            int refreshCalls=0,refreshPauses=0;
            Check("Refresh accepted stops immediately",PolicyEngine.TryRefreshRequests(i=>{refreshCalls++;return true;},()=>{refreshPauses++;})&&refreshCalls==1&&refreshPauses==0);
            refreshCalls=refreshPauses=0;
            Check("Refresh fallback after failure",PolicyEngine.TryRefreshRequests(i=>{refreshCalls++;return i==1;},()=>{refreshPauses++;})&&refreshCalls==2&&refreshPauses==1);
            refreshCalls=refreshPauses=0;
            Check("Refresh retries bounded",!PolicyEngine.TryRefreshRequests(i=>{refreshCalls++;return false;},()=>{refreshPauses++;})&&refreshCalls==3&&refreshPauses==2);
            int lockFailures;long lockTicks;Version updateVersion;
            bool refusedDtd=false;try{using(var maliciousJournal=new System.IO.MemoryStream(Encoding.UTF8.GetBytes("<!DOCTYPE PolicyJournal [<!ENTITY x 'test'>]><PolicyJournal>&x;</PolicyJournal>")))OwnedPolicy.ReadJournal(maliciousJournal);}catch(InvalidOperationException){refusedDtd=true;}catch(System.Xml.XmlException){refusedDtd=true;}Check("Policy journal rejects DTD",refusedDtd);
            Check("Persistent lockout valid",AuthManager.ParseAttempts("4|0",out lockFailures,out lockTicks)&&lockFailures==4&&lockTicks==0);
            Check("Persistent lockout deadline",AuthManager.ParseAttempts("0|12345",out lockFailures,out lockTicks)&&lockTicks==12345);
            Check("Persistent lockout rejects invalid",!AuthManager.ParseAttempts("5|0",out lockFailures,out lockTicks)&&!AuthManager.ParseAttempts("1|123",out lockFailures,out lockTicks)&&!AuthManager.ParseAttempts("0|-1",out lockFailures,out lockTicks));
            Check("Update repository constrained",UpdateCheck.ValidRepository("owner/project")&&!UpdateCheck.ValidRepository("owner/..")&&!UpdateCheck.ValidRepository("https://evil.test/x")&&!UpdateCheck.ValidRepository("owner/project?x=y"));
            Check("Update official repository",ReleaseInfo.Repository=="hubg9527777-dotcom/InstallGuard"&&UpdateCheck.ValidRepository(ReleaseInfo.Repository));
            Check("Password verification rejects oversized record",!PasswordStore.Verify("example",new string('x',513)));
            Check("Update current version",ReleaseInfo.Version=="1.0.0"&&UpdateCheck.TryVersion(ReleaseInfo.Version,out updateVersion)&&UpdateCheck.TryVersion("V1.0.0",out updateVersion)&&updateVersion==new Version(1,0,0));
            Check("Update numeric version",UpdateCheck.TryVersion("v0.10.0",out updateVersion)&&updateVersion.CompareTo(new Version(0,9,0))>0);
            Check("Update rejects prerelease syntax",!UpdateCheck.TryVersion("v0.8.0-beta",out updateVersion)&&!UpdateCheck.TryVersion("v0.08.0",out updateVersion));
            var update=UpdateCheck.Evaluate(Encoding.UTF8.GetBytes("{\"tag_name\":\"v0.8.0\",\"draft\":false,\"prerelease\":false,\"html_url\":\"https://evil.invalid\"}"),"owner/project","0.7.7");
            Check("Update constructs trusted release page",update.ReleasePage=="https://github.com/owner/project/releases/latest");
            Check("Update never offers downgrade",UpdateCheck.Evaluate(Encoding.UTF8.GetBytes("{\"tag_name\":\"v0.6.0\",\"draft\":false,\"prerelease\":false}"),"owner/project","0.7.7").ReleasePage==null);
            bool badUpdate=false;try{UpdateCheck.Evaluate(Encoding.UTF8.GetBytes("{\"tag_name\":\"v0.8.0\",\"draft\":true,\"prerelease\":false}"),"owner/project","0.7.7");}catch(System.IO.InvalidDataException){badUpdate=true;}Check("Update rejects draft",badUpdate);
            Check("Recovery task inventory exact name",RecoveryChecks.TaskListed("\"\\InstallGuard-Rollback\",\"Ready\"\r\n","InstallGuard-Rollback"));
            Check("Recovery task inventory rejects prefix",!RecoveryChecks.TaskListed("\"\\InstallGuard-Rollback-other\",\"Ready\"","InstallGuard-Rollback"));
            Check("Recovery task inventory rejects nested task",!RecoveryChecks.TaskListed("\"\\Other\\InstallGuard-Rollback\",\"Ready\"","InstallGuard-Rollback"));
            Check("Recovery task inventory accepts CSV",RecoveryChecks.TaskInventoryValid("\"\\Test\",\"Ready\"\r\n"));
            Check("Recovery task inventory rejects error output",!RecoveryChecks.TaskInventoryValid("ERROR: Access is denied."));
            Check("Recovery task inventory rejects empty output",!RecoveryChecks.TaskInventoryValid(""));
            Request securityReq;
            Check("Protocol refuses oversized code",!Protocol.TryParse("EXT|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|"+Protocol.EncodeCode(new string('x',513)),out securityReq));
            Check("Protocol rejects invalid UTF8",!Protocol.TryParse("EXT|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|/w==",out securityReq));
            Check("Strict Chromium ID end",!ExtId.IsChromium(new string('a',32)+"\n"));
            Check("Reject store userinfo",ExtId.Normalize("https://x@chromewebstore.google.com/detail/"+new string('a',32))==null);
            Check("Reject store nondefault port",ExtId.Normalize("https://chromewebstore.google.com:123/detail/"+new string('a',32))==null);
            using(var line=new System.IO.MemoryStream(Encoding.UTF8.GetBytes("PING\r\n")))Check("Bounded pipe line",Protocol.ReadBoundedLine(line,1000)=="PING");
            bool oversizedRejected=false;try{using(var line=new System.IO.MemoryStream(new byte[65537]))Protocol.ReadBoundedLine(line,5000);}catch(System.IO.InvalidDataException){oversizedRejected=true;}
            Check("Bounded pipe rejects oversized line",oversizedRejected);
            using(var output=new System.IO.MemoryStream()){Protocol.WriteBoundedLine(output,"PING",1000);Check("Bounded pipe write framing",Encoding.UTF8.GetString(output.ToArray())=="PING\n");}
            bool badWrite=false;try{using(var output=new System.IO.MemoryStream())Protocol.WriteBoundedLine(output,"PING\nSTATUS",1000);}catch(System.IO.InvalidDataException){badWrite=true;}Check("Bounded pipe rejects embedded newline",badWrite);
            Check("Store URL rejects unrelated path",ExtId.Normalize("https://chromewebstore.google.com/search/"+new string('a',32))==null);
            Check("Store URL accepts legacy detail",ExtId.Normalize("https://chrome.google.com/webstore/detail/name/"+new string('a',32))==new string('a',32));
            Check("Store URL accepts Edge detail",ExtId.Normalize("https://microsoftedge.microsoft.com/addons/detail/name/"+new string('a',32))==new string('a',32));
            Check("Password hash rejects invalid verifier length",!PasswordStore.Verify("test", "v1|100000|AAAAAAAAAAAAAAAAAAAAAA==|"));


            // Browser inventory and admin batch authorization fixtures.
            string storeId=new string('a',32),devId=new string('b',32),componentId=new string('c',32),missingId=new string('d',32);
            string inventoryJson="{\"extensions\":{\"settings\":{\""+storeId+"\":{\"location\":1,\"path\":\"pkg\",\"manifest\":{\"name\":\"Store extension\"}},\""+devId+"\":{\"location\":4,\"path\":\"dev\"},\""+componentId+"\":{\"location\":5,\"path\":\"component\"},\""+missingId+"\":{\"location\":4}}}}";
            var inventory=ExtensionInventory.ParseChromium(inventoryJson,"Chrome");
            Check("Inventory preserves registered store and unpacked IDs",inventory.Count==2&&inventory.Exists(x=>x.Id==storeId&&!x.Unpacked)&&inventory.Exists(x=>x.Id==devId&&x.Unpacked));
            Check("Inventory ignores component and incomplete entries",!inventory.Exists(x=>x.Id==componentId||x.Id==missingId));
            Check("Inventory empty settings",ExtensionInventory.ParseChromium("{}","Edge").Count==0);
            var firefox=ExtensionInventory.ParseFirefox("{\"addons\":[{\"id\":\"example@example.org\",\"type\":\"extension\",\"defaultLocale\":{\"name\":\"Example\"}},{\"id\":\"system@example.org\",\"type\":\"extension\",\"isSystem\":true}]}" );
            Check("Firefox inventory excludes system addon",firefox.Count==1&&firefox[0].Id=="example@example.org");
            List<string> batchIds;Request batchRequest;
            Check("Initial empty batch allowed",ExtensionBatch.TryParse("",true,out batchIds)&&batchIds.Count==0);
            Check("Approval empty batch rejected",!ExtensionBatch.TryParse("",false,out batchIds));
            Check("Approval validates multiple IDs",ExtensionBatch.TryParse(storeId+";"+devId,false,out batchIds)&&batchIds.Count==2);
            Check("Approval rejects wildcard and duplicate",!ExtensionBatch.TryParse(storeId+";*",false,out batchIds)&&!ExtensionBatch.TryParse(storeId+";"+storeId,false,out batchIds));
            Check("Approval protocol requires credential",Protocol.TryParse("EXTBATCH|"+storeId+"|"+Protocol.EncodeCode("password"),out batchRequest)&&!Protocol.TryParse("EXTBATCH|"+storeId+"|",out batchRequest));
            string inventoryPolicy=PolicyEngine.BuildSettings(new List<string>{storeId,devId},true);
            Check("Policy keeps default deny and explicitly allowed installed IDs",inventoryPolicy.Contains("\"*\":{\"installation_mode\":\"blocked\"")&&inventoryPolicy.Contains("\""+storeId+"\":{\"installation_mode\":\"allowed\"}")&&inventoryPolicy.Contains("\""+devId+"\":{\"installation_mode\":\"allowed\"}"));

            // RFC 6238 Appendix B test vectors (SHA1, secret "12345678901234567890", 8 digits)
            byte[] key = Encoding.ASCII.GetBytes("12345678901234567890");
            long[] times = { 59L, 1111111109L, 1111111111L, 1234567890L, 2000000000L, 20000000000L };
            string[] expect = { "94287082", "07081804", "14050471", "89005924", "69279037", "65353130" };
            for (int i = 0; i < times.Length; i++)
            {
                DateTime t = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(times[i]);
                Check("RFC6238 vector T=" + times[i], Totp.Generate(key, Totp.Counter(t), 8) == expect[i]);
            }

            // Base32
            Check("Base32 encode", Base32.Encode(key) == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
            Check("Base32 decode", Convert.ToBase64String(Base32.Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")) == Convert.ToBase64String(key));
            byte[] rnd = Crypto.RandomBytes(20);
            Check("Base32 roundtrip", Convert.ToBase64String(Base32.Decode(Base32.Encode(rnd))) == Convert.ToBase64String(rnd));

            // Verify window (+/- 1 step accepted, +/- 2 rejected)
            DateTime now = new DateTime(2026, 12, 3, 12, 0, 10, DateTimeKind.Utc);
            long c = Totp.Counter(now);
            Check("Verify current step", Totp.Verify(key, Totp.Generate(key, c, 6), now, 1) == c);
            Check("Verify previous step", Totp.Verify(key, Totp.Generate(key, c - 1, 6), now, 1) == c - 1);
            Check("Verify next step", Totp.Verify(key, Totp.Generate(key, c + 1, 6), now, 1) == c + 1);
            Check("Reject 2 steps away", Totp.Verify(key, Totp.Generate(key, c + 2, 6), now, 1) == -1);
            Check("Reject garbage", Totp.Verify(key, "000000x", now, 1) == -1);

            // Password hashing
            string h = PasswordStore.Hash("p@ss|word 中文");
            Check("Password verify ok", PasswordStore.Verify("p@ss|word 中文", h));
            bool migrate;
            Check("New password format v2", h.StartsWith("v2|600000|",StringComparison.Ordinal));
            Check("Legacy known vector and migration",PasswordStore.Verify("p@ss|word 中文","v1|100000|AAECAwQFBgcICQoLDA0ODw==|CyAznt90Ee4gXdj3137HgVxUCsI=",out migrate)&&migrate);
            Check("Incorrect legacy password does not migrate",!PasswordStore.Verify("wrong","v1|100000|AAECAwQFBgcICQoLDA0ODw==|CyAznt90Ee4gXdj3137HgVxUCsI=",out migrate)&&!migrate);
            Check("SHA256 known vector",PasswordStore.Verify("p@ss|word 中文","v2|600000|AAECAwQFBgcICQoLDA0ODw==|IY+/N4Oc6raKaSaB2YM1MIMx7vnUJ/0foI/YuUp6Wfs=",out migrate)&&!migrate);
            Check("Reject v2 below minimum",!PasswordStore.Verify("p@ss|word 中文","v2|100000|AAECAwQFBgcICQoLDA0ODw==|IY+/N4Oc6raKaSaB2YM1MIMx7vnUJ/0foI/YuUp6Wfs=",out migrate)&&!migrate);
            Check("Password verify wrong", !PasswordStore.Verify("p@ss|word", h));
            Check("Recovery fixed password rejects six-digit code", !PasswordStore.Verify("123456", h));

            // Protocol
            Request r;
            Check("Protocol parse RUN", Protocol.TryParse("RUN|C:\\a b\\setup.exe|" + Protocol.EncodeCode("pw|with|pipes"), out r)
                && r.Command == "RUN" && r.Arg == "C:\\a b\\setup.exe" && r.Code == "pw|with|pipes");
            Check("Protocol parse STATUS", Protocol.TryParse("status", out r) && r.Command == "STATUS");
            Check("Maintenance status parse",Protocol.TryParse("MAINTSTATUS",out r)&&r.Command=="MAINTSTATUS");
            Check("Maintenance end parse",Protocol.TryParse("MAINTEND",out r)&&r.Command=="MAINTEND");
            Check("Maintenance start requires code",!Protocol.TryParse("MAINTSTART|30|",out r));
            Check("Maintenance start parse",Protocol.TryParse("MAINTSTART|30|"+Protocol.EncodeCode("123456"),out r)&&r.Arg=="30"&&r.Code=="123456");
            Check("Maintenance file confirmation parse",Protocol.TryParse("FILEMAINT|file|"+Protocol.EncodeCode("confirm"),out r)&&r.Command=="FILEMAINT");
            Check("Maintenance clock window",Maintenance.WithinWindow(now,now.AddMinutes(30),TimeSpan.FromMinutes(1),30));
            Check("Maintenance absolute expiry",!Maintenance.WithinWindow(now.AddMinutes(30),now.AddMinutes(30),TimeSpan.FromMinutes(1),30));
            Check("Maintenance monotonic expiry",!Maintenance.WithinWindow(now,now.AddMinutes(30),TimeSpan.FromMinutes(30),30));
            int leaseMinutes;
            Check("Maintenance five duration",Maintenance.TryDuration("5",out leaseMinutes)&&leaseMinutes==5);
            Check("Maintenance thirty duration",Maintenance.TryDuration("30",out leaseMinutes)&&leaseMinutes==30);
            Check("Maintenance invalid durations",!Maintenance.TryDuration("0",out leaseMinutes)&&!Maintenance.TryDuration("-5",out leaseMinutes)&&!Maintenance.TryDuration("10",out leaseMinutes)&&!Maintenance.TryDuration("31",out leaseMinutes)&&!Maintenance.TryDuration("05",out leaseMinutes));
            Check("Maintenance five protocol",Protocol.TryParse("MAINTSTART|5|"+Protocol.EncodeCode("test-password"),out r)&&r.Arg=="5");
            Check("Maintenance five before expiry",Maintenance.WithinWindow(now,now.AddMinutes(5),TimeSpan.FromSeconds(299),5));
            Check("Maintenance five exact absolute expiry",!Maintenance.WithinWindow(now.AddMinutes(5),now.AddMinutes(5),TimeSpan.FromSeconds(299),5));
            Check("Maintenance five monotonic expiry despite clock rollback",!Maintenance.WithinWindow(now.AddHours(-1),now.AddMinutes(5),TimeSpan.FromMinutes(5),5));
            Check("Maintenance five countdown last second",Maintenance.RemainingSeconds(now,now.AddMinutes(5),TimeSpan.FromMilliseconds(299999),5)==1);
            Check("Maintenance five countdown zero",Maintenance.RemainingSeconds(now,now.AddMinutes(5),TimeSpan.FromMinutes(5),5)==0);
            Check("Maintenance thirty countdown cap",Maintenance.RemainingSeconds(now.AddHours(-1),now.AddMinutes(30),TimeSpan.FromMinutes(1),30)==1740);
            Check("Maintenance invalid window rejected",!Maintenance.WithinWindow(now,now.AddMinutes(60),TimeSpan.Zero,60));


            Check("Protocol reject missing code", !Protocol.TryParse("RUN|C:\\x.exe", out r));
            Check("Protocol reject bad base64", !Protocol.TryParse("RUN|C:\\x.exe|%%%", out r));

            // Extension id normalisation
            Check("ExtId raw chrome id", ExtId.Normalize("ddkjiahejlhfcafbddmgiahcphecmpfh") == "ddkjiahejlhfcafbddmgiahcphecmpfh");
            Check("ExtId store URL", ExtId.Normalize("https://chromewebstore.google.com/detail/ublock-origin-lite/ddkjiahejlhfcafbddmgiahcphecmpfh?hl=zh-CN")
                == "ddkjiahejlhfcafbddmgiahcphecmpfh");
            Check("ExtId firefox id", ExtId.Normalize("uBlock0@raymondhill.net") == "uBlock0@raymondhill.net");
            Check("ExtId firefox uuid", ExtId.Normalize("{446900e4-71c2-419f-a6a7-df9c091e268b}") == "{446900e4-71c2-419f-a6a7-df9c091e268b}");
            Check("ExtId reject injection", ExtId.Normalize("abc\"; drop") == null);
            Check("ExtId reject url without id", ExtId.Normalize("https://example.com/foo") == null);

            // Path templates
            Check("Expand LOCALAPPDATA", PathTemplate.Expand(@"%LOCALAPPDATA%\Microsoft", @"C:\Users\kid") == @"C:\Users\kid\AppData\Local\Microsoft");
            Check("Expand APPDATA", PathTemplate.Expand(@"%appdata%", @"C:\Users\kid\") == @"C:\Users\kid\AppData\Roaming");
            Check("ToTemplate local", PathTemplate.ToTemplate(@"C:\Users\kid\AppData\Local\Foo", @"C:\Users\kid") == @"%LOCALAPPDATA%\Foo");
            Check("ToTemplate roaming", PathTemplate.ToTemplate(@"C:\Users\kid\AppData\Roaming\Zoom", @"C:\Users\kid") == @"%APPDATA%\Zoom");
            Check("ToTemplate profile", PathTemplate.ToTemplate(@"C:\Users\kid\Downloads\x", @"C:\Users\kid") == @"%USERPROFILE%\Downloads\x");

            // SRP rule guids: deterministic and level-specific
            Check("RuleGuid deterministic", PolicyEngine.RuleGuid("0", @"%APPDATA%") == PolicyEngine.RuleGuid("0", @"%appdata%"));
            Check("RuleGuid level-specific", PolicyEngine.RuleGuid("0", @"%APPDATA%") != PolicyEngine.RuleGuid("262144", @"%APPDATA%"));

            // Firefox policy JSON
            string ff = PolicyEngine.BuildFirefoxPolicy(new List<string> { "a@b.c", "{446900e4-71c2-419f-a6a7-df9c091e268b}" });
            Check("Firefox policy blocks *", ff.Contains("\"*\"") && ff.Contains("\"blocked\""));
            Check("Firefox policy allows ids", ff.Contains("\"a@b.c\": { \"installation_mode\": \"allowed\" }") && ff.Contains("\"{446900e4-71c2-419f-a6a7-df9c091e268b}\""));
            Check("Firefox policy marker", ff.Contains("InstallGuard"));
            string ff0 = PolicyEngine.BuildFirefoxPolicy(new List<string>());
            Check("Firefox policy empty list has no trailing comma", !ff0.Contains("},\r\n    }") && !ff0.Contains("},\n    }"));

            // v0.2 pure logic tests: no Windows registry calls.
            Check("Safe SRP empty baseline", PolicyEngine.IsSafeSrpBaseline(new string[0],0,false));
            Check("Safe SRP AuthZeroOnly", PolicyEngine.IsSafeSrpBaseline(new string[] { "authenticodeenabled" },0,true));
            Check("Reject existing SRP defaults", !PolicyEngine.IsSafeSrpBaseline(new string[] { "DefaultLevel" },0,false));
            Check("Reject foreign SRP rules", !PolicyEngine.IsSafeSrpBaseline(new string[0],1,false));
            Check("Reject Authenticode 1", !PolicyEngine.IsSafeSrpBaseline(new string[] { "AuthenticodeEnabled" },0,false));
            Check("Profile child", PolicyEngine.InProfile(@"C:\Users\123",@"C:\Users\123\Downloads"));
            Check("Profile boundary", !PolicyEngine.InProfile(@"C:\Users\123",@"C:\Users\1234\Downloads"));
            Check("Profile root not blocked", !PolicyEngine.InProfile(@"C:\Users\123",@"C:\Users\123"));
            Check("Chrome settings excludes Firefox ID", !PolicyEngine.BuildSettings(new List<string>{"x@y.z"},true).Contains("x@y.z"));
            Check("Chrome settings accepts specific ID", PolicyEngine.BuildSettings(new List<string>{"ddkjiahejlhfcafbddmgiahcphecmpfh"},true).Contains("ddkjiahejlhfcafbddmgiahcphecmpfh"));
            const string denyId = "cfnpidifppmenkapgihekkeednfoenal";
            const string allowId = "ddkjiahejlhfcafbddmgiahcphecmpfh";
            Check("Simple numbered machine blocklist", PolicyEngine.IsSimpleBlockEntry("1", Microsoft.Win32.RegistryValueKind.String, denyId));
            Check("Reject wildcard existing blocklist", !PolicyEngine.IsSimpleBlockEntry("1", Microsoft.Win32.RegistryValueKind.String, "*"));
            Check("Reject wrong blocklist type", !PolicyEngine.IsSimpleBlockEntry("1", Microsoft.Win32.RegistryValueKind.ExpandString, denyId));
            Check("Reject nonnumeric blocklist name", !PolicyEngine.IsSimpleBlockEntry("other", Microsoft.Win32.RegistryValueKind.String, denyId));
            string merged = PolicyEngine.BuildSettings(new List<string>{denyId,allowId},true,new List<string>{denyId,denyId});
            Check("Existing denial overrides InstallGuard grant", merged.Contains("\""+denyId+"\":{\"installation_mode\":\"blocked\"}") && !merged.Contains("\""+denyId+"\":{\"installation_mode\":\"allowed\"}"));
            Check("Other authorized extension remains allowed", merged.Contains("\""+allowId+"\":{\"installation_mode\":\"allowed\"}"));
            Check("No duplicate existing denial", merged.IndexOf(denyId,StringComparison.Ordinal) == merged.LastIndexOf(denyId,StringComparison.Ordinal));
            Check("Firefox settings accepts ID", PolicyEngine.BuildSettings(new List<string>{"x@y.z"},false).Contains("x@y.z"));
            Check("Settings reject injected ID", !PolicyEngine.BuildSettings(new List<string>{"x\"evil"},false).Contains("evil"));
            Check("Firefox settings excludes Chromium ID", !PolicyEngine.BuildSettings(new List<string>{"ddkjiahejlhfcafbddmgiahcphecmpfh"},false).Contains("ddkjiahejlhfcafbddmgiahcphecmpfh"));
            Check("Reject malformed extension ID", ExtId.Normalize("abc") == null);
            Check("Reject spoofed store host", ExtId.Normalize("https://example.com/ddkjiahejlhfcafbddmgiahcphecmpfh") == null);
            Check("Reject unknown protocol command", !Protocol.TryParse("ANYTHING",out r));
            Check("Reject extra delimiter", !Protocol.TryParse("RUN|a|b|YQ==",out r));
            Check("Reject empty code", !Protocol.TryParse("RUN|a|",out r));
            var pv = OwnedPolicy.Make("test","x",0,Microsoft.Win32.RegistryValueKind.DWord);
            var pv2 = OwnedPolicy.Make("test","x",1,Microsoft.Win32.RegistryValueKind.DWord);
            Check("Absent registry value can be claimed", OwnedPolicy.Matches(null,null));
            Check("Existing foreign value cannot be claimed", !OwnedPolicy.Matches(pv,null));
            Check("Owned value matches", OwnedPolicy.Matches(pv,pv));
            Check("Externally changed value preserved", !OwnedPolicy.Matches(pv2,pv));
            pv.Previous = pv2.Data; pv.PreviousKind = pv2.Kind;
            Check("Interrupted transaction previous value recognized", OwnedPolicy.Matches(pv2,pv));
            Check("Registry kind is significant", !OwnedPolicy.Matches(OwnedPolicy.Make("test","x","0",Microsoft.Win32.RegistryValueKind.String),pv));
            Check("Disabled default", !new State().Enabled);
            string testFileHash = new string('a',64), parsedHash, parsedPath;
            Check("RUNHASH parse", Protocol.TryParse("RUNHASH|"+testFileHash+@":C:\a.exe|YQ==",out r) && r.Command=="RUNHASH");
            Check("FILEAUTH parse", Protocol.TryParse("FILEAUTH|"+testFileHash+@":C:\a.exe|YQ==",out r) && r.Command=="FILEAUTH");
            Check("Hash split", UiLogic.SplitHash(testFileHash+@":C:\a.exe",out parsedHash,out parsedPath) && parsedHash==testFileHash && parsedPath==@"C:\a.exe");
            Check("Hash invalid", !UiLogic.SplitHash("abc:foo",out parsedHash,out parsedPath));
            Check("Local command", Protocol.TryParse("LOCAL|"+allowId+"|YQ==",out r) && r.Command=="LOCAL");
            string shop="https://chromewebstore.google.com/detail/"+allowId;
            Check("Store URI valid", UiLogic.StoreUri("installguard:store/"+Uri.EscapeDataString(shop))==shop);
            Check("Store URI reject foreign", UiLogic.StoreUri("installguard:store/https%3A%2F%2Fevil.example%2F"+allowId)==null);
            Check("Event path profile", UiLogic.EventPath(@"C:\Users\123\Downloads\a.exe",@"C:\Users\123")!=null);
            Check("Event path foreign profile", UiLogic.EventPath(@"C:\Users\1234\Downloads\a.exe",@"C:\Users\123")==null);
            Check("Event path traversal", UiLogic.EventPath(@"C:\Users\123\Downloads\..\a.exe",@"C:\Users\123")==null);
            Check("Event path directory", UiLogic.EventPath(@"C:\Users\123\Downloads",@"C:\Users\123")==null);
            Check("CRX ID known SHA256", UiLogic.ExtensionId(new byte[0])=="odlameecjipmbmbejkplpemijjgpljce");
            string localSettings=PolicyEngine.BuildSettings(new List<string>{allowId},true,new List<string>{denyId},true);
            Check("Local sources preserve default deny",localSettings.Contains("install_sources") && localSettings.Contains("http://127.0.0.1/*") && localSettings.Contains("installation_mode\":\"blocked"));
            Check("No sources by default",!PolicyEngine.BuildSettings(new List<string>{allowId},true).Contains("install_sources"));
            Check("Firefox no local sources",!PolicyEngine.BuildSettings(new List<string>(),false,new List<string>(),true).Contains("install_sources"));
            Check("CRX protobuf length field", BitConverter.ToString(CrxFormat.Field(1,new byte[]{0x12,0x34}))=="0A-02-12-34");
            Check("CRX protobuf signed header tag", BitConverter.ToString(CrxFormat.Field(10000,new byte[]{1}))=="82-F1-04-01-01");
            Check("CRX3 envelope", BitConverter.ToString(CrxFormat.Package(new byte[]{1,2},new byte[]{3}))=="43-72-32-34-03-00-00-00-02-00-00-00-01-02-03");
            Check("CRX signature context", BitConverter.ToString(CrxFormat.SignatureInput(new byte[]{1},new byte[]{2}))=="43-52-58-33-20-53-69-67-6E-65-64-44-61-74-61-00-01-00-00-00-01-02");
            var fixtureKey = new System.Security.Cryptography.RSAParameters { Modulus = Convert.FromBase64String("sd8POa2aM+o8kVD0jBoqQGqJlFIt4m1ZERdO0QpbAXcqnQvXgkxWAJBdFHj/SXzfNLcZijIJHJpHoWDMb1VD2EyMoMkFgGS7RYocN0vqxnqv6T/FDo+uC3BC+XhabJE6p4jWLIOuBBMNZ4WbP166cQT3CWYv7Eq2jT+xeb5ABK6kH5+owXdodjiNmKeBGrs+GKs/5gfCf0eVdWTjCNuKyzanenzDI9K5I0UoQ/RQHAXFNgJg9MDvqzQtXPbDc+cgYrokSBkix2tgjEZWOATXLNLEeVRsrfvI3iZ7lrXSExf14o6LgRi09KdW26io37nL+O7ZuO4Uhka4D6dy599vPw=="), Exponent = Convert.FromBase64String("AQAB") };
            Check("CRX public key DER fixture", Convert.ToBase64String(CrxFormat.PublicKey(fixtureKey))=="MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsd8POa2aM+o8kVD0jBoqQGqJlFIt4m1ZERdO0QpbAXcqnQvXgkxWAJBdFHj/SXzfNLcZijIJHJpHoWDMb1VD2EyMoMkFgGS7RYocN0vqxnqv6T/FDo+uC3BC+XhabJE6p4jWLIOuBBMNZ4WbP166cQT3CWYv7Eq2jT+xeb5ABK6kH5+owXdodjiNmKeBGrs+GKs/5gfCf0eVdWTjCNuKyzanenzDI9K5I0UoQ/RQHAXFNgJg9MDvqzQtXPbDc+cgYrokSBkix2tgjEZWOATXLNLEeVRsrfvI3iZ7lrXSExf14o6LgRi09KdW26io37nL+O7ZuO4Uhka4D6dy599vPwIDAQAB");
            Check("CRX fixture extension ID", UiLogic.ExtensionId(CrxFormat.PublicKey(fixtureKey))=="hcjggbkkfmegappbjoaecbokhelnmlel");
            Console.WriteLine();
            Console.WriteLine("passed={0} failed={1}", _pass, _fail);
            return _fail == 0 ? 0 : 1;
        }
    }
}
