using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text.RegularExpressions;


namespace InstallGuard {
    // Build-time publisher setting; no credentials, user writable URL or executable download.
    internal static class ReleaseInfo {
        internal const string Version = "1.0.0";
        internal const string Repository = "hubg9527777-dotcom/InstallGuard";
    }
    [DataContract] internal sealed class ReleaseMetadata {
        [DataMember(Name="tag_name",IsRequired=true)] public string Tag;
        [DataMember(Name="draft",IsRequired=true)] public bool Draft;
        [DataMember(Name="prerelease",IsRequired=true)] public bool PreRelease;
    }
    internal sealed class UpdateResult {
        public string Message, ReleasePage;
    }
    internal static class UpdateCheck {
        const int MaxBytes=256*1024;
        internal static bool ValidRepository(string value) {
            if(String.IsNullOrEmpty(value)||value.Length>140||!Regex.IsMatch(value,@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}\z"))return false;
            string repo=value.Substring(value.IndexOf('/')+1);return repo!="."&&repo!="..";
        }
        internal static bool TryVersion(string text,out Version value) {
            value=null;if(String.IsNullOrEmpty(text)||text.Length>25||!Regex.IsMatch(text,@"\A[vV]?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\z"))return false;
            return Version.TryParse(text.TrimStart('v','V'),out value);
        }
        internal static UpdateResult Evaluate(byte[] data,string repo,string current) {
            if(!ValidRepository(repo)||data==null||data.Length==0||data.Length>MaxBytes)throw new InvalidDataException("更新资料格式异常");
            ReleaseMetadata meta;
            using(var ms=new MemoryStream(data,false))meta=(ReleaseMetadata)new DataContractJsonSerializer(typeof(ReleaseMetadata),new DataContractJsonSerializerSettings{MaxItemsInObjectGraph=1024}).ReadObject(ms);
            Version found,installed;if(meta==null||meta.Draft||meta.PreRelease||!TryVersion(meta.Tag,out found)||!TryVersion(current,out installed))throw new InvalidDataException("发布版本格式不符合正式版本规范");
            if(found.CompareTo(installed)<=0)return new UpdateResult{Message="当前没有可用更新"};
            return new UpdateResult{Message="发现新版本 V"+found.ToString(3),ReleasePage="https://github.com/"+repo+"/releases/latest"};
        }
        internal static UpdateResult Check() {
            string repo=ReleaseInfo.Repository;
            if(!ValidRepository(repo))return new UpdateResult{Message="尚未配置 GitHub 发布仓库"};
            // TLS certificate validation remains the platform default. No redirects or credentials.
            ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
            var request=(HttpWebRequest)WebRequest.Create("https://api.github.com/repos/"+repo+"/releases/latest");
            request.Method="GET";request.UserAgent="InstallGuard/"+ReleaseInfo.Version;request.Accept="application/vnd.github+json";
            request.AllowAutoRedirect=false;request.UseDefaultCredentials=false;request.Credentials=null;request.Timeout=10000;request.ReadWriteTimeout=5000;
            var clock=Stopwatch.StartNew();
            HttpWebResponse raw;try{raw=(HttpWebResponse)request.GetResponse();}catch(WebException ex){using(var error=ex.Response as HttpWebResponse){if(error!=null&&error.StatusCode==HttpStatusCode.NotFound)return new UpdateResult{Message="当前仓库尚未提供可访问的正式发布版本"};}throw;}
            using(var response=raw){
                if(response.StatusCode!=HttpStatusCode.OK||response.ContentLength>MaxBytes)throw new InvalidDataException("更新响应无效");
                using(var stream=response.GetResponseStream())using(var result=new MemoryStream()){
                    byte[] b=new byte[4096];int n;
                    while((n=stream.Read(b,0,b.Length))>0){if(clock.ElapsedMilliseconds>15000||result.Length+n>MaxBytes)throw new IOException("更新查询超时或响应过大");result.Write(b,0,n);}
                    if(clock.ElapsedMilliseconds>15000)throw new IOException("更新查询超时");
                    return Evaluate(result.ToArray(),repo,ReleaseInfo.Version);
                }
            }
        }
    }
}
