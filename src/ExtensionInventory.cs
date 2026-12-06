// Read-only inventory. Browser profile data is untrusted; never execute or follow
// extension paths stored in preferences. An administrator explicitly approves IDs.
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;
using Microsoft.Win32;
namespace InstallGuard {
    internal sealed class ExtensionEntry {
        internal string Id, Name, Browser;
        internal bool Unpacked;
        public override string ToString(){return Name+"  ["+Browser+(Unpacked?" / 自研":"")+"]  "+Id;}
    }
    internal static class ExtensionInventory {
        const int MaxFile=16*1024*1024;
        const int MaxProfiles=256;
        const int MaxFiles=512;
        static object Get(IDictionary<string,object> d,string key){object x;return d!=null&&d.TryGetValue(key,out x)?x:null;}
        static IDictionary<string,object> Map(object o){return o as IDictionary<string,object>;}
        static string Clean(string s,string fallback){
            if(String.IsNullOrWhiteSpace(s))return fallback;
            var b=new StringBuilder();foreach(char c in s){if(!Char.IsControl(c)&&System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c)!=System.Globalization.UnicodeCategory.Format)b.Append(c);if(b.Length>=96)break;}
            return String.IsNullOrWhiteSpace(b.ToString())?fallback:b.ToString();
        }
        static IDictionary<string,object> Parse(string json){
            if(json==null||json.Length>MaxFile)throw new InvalidDataException("扩展登记资料过大");
            var d=Map(new JavaScriptSerializer{MaxJsonLength=MaxFile,RecursionLimit=64}.DeserializeObject(json));
            if(d==null)throw new InvalidDataException("扩展登记资料格式异常");return d;
        }
        internal static List<ExtensionEntry> ParseChromium(string json,string browser){
            var result=new List<ExtensionEntry>();var root=Parse(json);object ext=Get(root,"extensions");if(ext!=null&&Map(ext)==null)throw new InvalidDataException("扩展登记格式异常");object settings=Get(Map(ext),"settings");
            if(settings==null)return result;var entries=Map(settings);if(entries==null)throw new InvalidDataException("扩展登记格式异常");
            foreach(var pair in entries){
                if(!ExtId.IsChromium(pair.Key))continue;var d=Map(pair.Value);object loc=Get(d,"location");string file=Get(d,"path") as string;
                // Ignore incomplete records and component extensions (browser-managed).
                if(!(loc is int)||String.IsNullOrWhiteSpace(file))continue;int location=(int)loc;
                if(location<1||location>10||location==5||location==10)continue;
                bool unpacked=location==4||location==8;
                string name=Get(Map(Get(d,"manifest")),"name") as string;
                if(unpacked&&String.IsNullOrWhiteSpace(name)){string[] pieces=file.TrimEnd('\\','/').Split('\\','/');name=pieces[pieces.Length-1];}
                result.Add(new ExtensionEntry{Id=pair.Key,Name=Clean(name,unpacked?"自研扩展":"浏览器扩展"),Browser=browser,Unpacked=unpacked});
            }
            return result;
        }
        internal static List<ExtensionEntry> ParseFirefox(string json){
            var result=new List<ExtensionEntry>();object raw=Get(Parse(json),"addons");if(raw==null)throw new InvalidDataException("Firefox 扩展登记格式异常");
            var addons=raw as IList;if(addons==null)throw new InvalidDataException("Firefox 扩展登记格式异常");
            foreach(object item in addons){var d=Map(item);string id=Get(d,"id") as string;string type=Get(d,"type") as string;
                if(!ExtId.IsFirefox(id)||(type!="extension"&&type!="theme")||Object.Equals(Get(d,"isSystem"),true)||Object.Equals(Get(d,"isBuiltin"),true)||Object.Equals(Get(d,"pendingUninstall"),true))continue;
                result.Add(new ExtensionEntry{Id=id,Name=Clean(Get(Map(Get(d,"defaultLocale")),"name") as string,"Firefox 扩展"),Browser="Firefox",Unpacked=Object.Equals(Get(d,"temporarilyInstalled"),true)});
            }return result;
        }
        static bool ExistsPlain(string path,bool directory){
            FileAttributes a;try{a=File.GetAttributes(path);}catch(FileNotFoundException){return false;}catch(DirectoryNotFoundException){return false;}
            if(((a&FileAttributes.Directory)!=0)!=directory)throw new IOException("扩展登记路径类型异常");
            for(string p=path;!String.IsNullOrEmpty(p);p=Path.GetDirectoryName(p))if((File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new IOException("扩展登记目录包含链接，请管理员检查浏览器配置");
            return true;
        }
        static string Read(string file,ref long totalBytes){
            using(var f=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
                if(f.Length>MaxFile)throw new InvalidDataException("扩展登记文件过大");using(var ms=new MemoryStream()){byte[] b=new byte[8192];int n;while((n=f.Read(b,0,b.Length))>0){if(ms.Length+n>MaxFile||totalBytes+n>128L*1024*1024)throw new InvalidDataException("扩展登记资料过大");totalBytes+=n;ms.Write(b,0,n);}return new UTF8Encoding(false,true).GetString(ms.ToArray()).TrimStart('\uFEFF');}
            }
        }
        static IEnumerable<string> Profiles(){
            var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string current=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if(String.IsNullOrWhiteSpace(current)||current.Length<3||current[1]!=':'||current[2]!='\\')throw new IOException("无法识别当前用户配置目录");
            current=Path.GetFullPath(current);if(new DriveInfo(Path.GetPathRoot(current)).DriveType!=DriveType.Fixed||!ExistsPlain(current,true))throw new IOException("当前用户配置目录不受支持");
            seen.Add(current);yield return current;
            using(var hive=RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,RegistryView.Registry64))using(var key=hive.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList")){
                if(key==null)throw new IOException("无法读取 Windows 用户列表");
                foreach(string sid in key.GetSubKeyNames()){
                    if(!sid.StartsWith("S-1-5-21-",StringComparison.Ordinal)&&!sid.StartsWith("S-1-12-1-",StringComparison.Ordinal))continue;
                    using(var profile=key.OpenSubKey(sid)){
                        if(profile==null)throw new IOException("用户配置读取失败");string p=profile.GetValue("ProfileImagePath") as string;if(String.IsNullOrWhiteSpace(p))continue;
                        if(p.Length<3||p[1]!=':'||p[2]!='\\')throw new IOException("不支持非本地用户配置目录");p=Path.GetFullPath(p);
                        if(new DriveInfo(Path.GetPathRoot(p)).DriveType!=DriveType.Fixed)throw new IOException("不支持非本地固定磁盘用户配置");
                        if(!seen.Add(p))continue;if(seen.Count>MaxProfiles)throw new IOException("用户配置过多");
                        if(ExistsPlain(p,true))yield return p;
                    }
                }
            }
        }
        internal static List<ExtensionEntry> Scan(){
            string[] roots={@"AppData\Local\Google\Chrome\User Data",@"AppData\Local\Microsoft\Edge\User Data",@"AppData\Local\BraveSoftware\Brave-Browser\User Data",@"AppData\Local\Chromium\User Data"};string[] names={"Chrome","Edge","Brave","Chromium"};
            var result=new List<ExtensionEntry>();int scanned=0,dirs=0;long totalBytes=0;
            foreach(string user in Profiles()){
                for(int i=0;i<roots.Length;i++){
                    string root=Path.Combine(user,roots[i]);if(!ExistsPlain(root,true))continue;
                    foreach(string profile in Directory.EnumerateDirectories(root)){
                        if(++dirs>2048)throw new IOException("浏览器配置目录过多");
                        foreach(string name in new[]{"Preferences","Secure Preferences"}){
                            string f=Path.Combine(profile,name);if(!ExistsPlain(f,false))continue;if(++scanned>MaxFiles)throw new IOException("浏览器配置文件过多");result.AddRange(ParseChromium(Read(f,ref totalBytes),names[i]));if(result.Count>8192)throw new IOException("扩展登记条目过多");
                        }
                    }
                }
                string ff=Path.Combine(user,@"AppData\Roaming\Mozilla\Firefox\Profiles");if(ExistsPlain(ff,true))foreach(string profile in Directory.EnumerateDirectories(ff)){
                    if(++dirs>2048)throw new IOException("浏览器配置目录过多");string f=Path.Combine(profile,"extensions.json");if(!ExistsPlain(f,false))continue;if(++scanned>MaxFiles)throw new IOException("浏览器配置文件过多");result.AddRange(ParseFirefox(Read(f,ref totalBytes)));if(result.Count>8192)throw new IOException("扩展登记条目过多");
                }
            }
            var combined=result.GroupBy(e=>e.Id,StringComparer.Ordinal).Select(g=>new ExtensionEntry{Id=g.Key,Name=g.First().Name,Browser=String.Join("/",g.Select(e=>e.Browser).Distinct().ToArray()),Unpacked=g.Any(e=>e.Unpacked)}).OrderBy(e=>e.Name,StringComparer.CurrentCulture).ThenBy(e=>e.Id,StringComparer.Ordinal).ToList();
            List<string> validated;if(!ExtensionBatch.TryParse(String.Join(";",combined.Select(e=>e.Id).ToArray()),true,out validated))throw new IOException("扩展数量超出安全处理上限，请联系管理员");return combined;
        }
    }
}
