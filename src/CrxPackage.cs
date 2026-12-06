// CRX3 RSA PKCS#1 SHA256. Source folder is never modified. Keys are stored per user, per canonical folder.
using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Diagnostics;
namespace InstallGuard
{
    internal sealed class CrxPackage
    {
        public string Id, Hash; public byte[] Bytes;
        static RSACryptoServiceProvider LoadKey(string folder)
        {
            var cp=new CspParameters(24); cp.Flags=CspProviderFlags.NoFlags; // random CSP container, deleted on dispose
            var rsa=new RSACryptoServiceProvider(2048,cp); rsa.PersistKeyInCsp=false;
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"InstallGuardKeys"); Directory.CreateDirectory(root);
            string name=BitConverter.ToString(CrxFormat.HashBytes(Encoding.UTF8.GetBytes(folder.ToUpperInvariant()))).Replace("-",""); string file=Path.Combine(root,name+".key");
            try {
                if(File.Exists(file)){byte[] plain=ProtectedData.Unprotect(File.ReadAllBytes(file),null,DataProtectionScope.CurrentUser);try{rsa.FromXmlString(Encoding.UTF8.GetString(plain));}finally{Array.Clear(plain,0,plain.Length);}}
                else { byte[] plain=Encoding.UTF8.GetBytes(rsa.ToXmlString(true));byte[] b;try{b=ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser);}finally{Array.Clear(plain,0,plain.Length);}using(var fs=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None))fs.Write(b,0,b.Length); }
                return rsa;
            } catch {rsa.Dispose();throw;}
        }
        static void ArchiveDir(ZipArchive z,string root,string dir,ref long total,ref int count,int depth)
        {
            if(depth>64)throw new IOException("扩展目录层级过深");
            if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)throw new IOException("扩展文件夹包含链接，不能安全打包");
            foreach(string f in Directory.GetFiles(dir)) {
                if((File.GetAttributes(f)&FileAttributes.ReparsePoint)!=0)throw new IOException("扩展包含链接，不能安全打包");
                string n=Path.GetFileName(f); string ext=Path.GetExtension(n).ToLowerInvariant();
                if(ext==".pem"||ext==".key"||ext==".pfx"||ext==".p12"||(n.Equals(".env",StringComparison.OrdinalIgnoreCase)||n.StartsWith(".env.",StringComparison.OrdinalIgnoreCase))||ext==".crx")throw new IOException("请移出密钥、凭据或旧 CRX 文件："+n);
                using(var input=new FileStream(f,FileMode.Open,FileAccess.Read,FileShare.Read)){
                    total+=input.Length; if(total>100*1024*1024 || ++count>5000)throw new IOException("扩展超过试验版大小限制（100 MB / 5000 文件）");
                    using(var output=z.CreateEntry(f.Substring(root.Length+1).Replace('\\','/'),CompressionLevel.Optimal).Open())input.CopyTo(output);
                }
            }
            foreach(string d in Directory.GetDirectories(dir)) { string n=Path.GetFileName(d); if(n==".git"||n=="node_modules"||n=="_metadata")continue; ArchiveDir(z,root,d,ref total,ref count,depth+1); }
        }
        public static CrxPackage Create(string folder)
        {
            string root=Path.GetFullPath(folder).TrimEnd('\\'); if(root.Length<4||root.StartsWith(@"\\")||!File.Exists(Path.Combine(root,"manifest.json")))throw new IOException("请选择包含 manifest.json 的本地扩展文件夹");
            byte[] zip; using(var mem=new MemoryStream()) { using(var z=new ZipArchive(mem,ZipArchiveMode.Create,true)){long total=0;int count=0;ArchiveDir(z,root,root,ref total,ref count,0);}zip=mem.ToArray(); }
            using(var rsa=LoadKey(root)){
                byte[] pub=CrxFormat.PublicKey(rsa.ExportParameters(false)), digest=CrxFormat.HashBytes(pub), rawId=new byte[16];Buffer.BlockCopy(digest,0,rawId,0,16);
                byte[] signed=CrxFormat.Field(1,rawId), message=CrxFormat.SignatureInput(signed,zip);
                byte[] sig=rsa.SignHash(CrxFormat.HashBytes(message),CryptoConfig.MapNameToOID("SHA256")); if(!rsa.VerifyHash(CrxFormat.HashBytes(message),CryptoConfig.MapNameToOID("SHA256"),sig))throw new CryptographicException("CRX 签名校验失败");
                byte[] header=CrxFormat.Join(CrxFormat.Field(2,CrxFormat.Join(CrxFormat.Field(1,pub),CrxFormat.Field(2,sig))),CrxFormat.Field(10000,signed));
                byte[] crx=CrxFormat.Package(header,zip);
                return new CrxPackage{Id=UiLogic.ExtensionId(pub),Bytes=crx,Hash=BitConverter.ToString(CrxFormat.HashBytes(crx)).Replace("-","").ToLowerInvariant()};
            }
        }
    }
    // Only loopback, unpredictable path, serves one immutable package in memory; no writes or directory listing.
    internal sealed class LocalCrxServer : IDisposable
    {
        readonly TcpListener listener; readonly byte[] bytes; readonly string route; readonly Thread thread; volatile bool stopped;
        public string Url { get; private set; }
        public LocalCrxServer(byte[] b) { bytes=b; route="/"+Guid.NewGuid().ToString("N")+"/";listener=new TcpListener(IPAddress.Loopback,0);listener.Start();Url="http://127.0.0.1:"+((IPEndPoint)listener.LocalEndpoint).Port+route;thread=new Thread(Loop){IsBackground=true};thread.Start(); }
        static string ReadHttpLine(StreamReader reader,int max,Stopwatch elapsed){var b=new StringBuilder();while(true){if(elapsed.ElapsedMilliseconds>5000)throw new IOException("HTTP header timeout");int ch=reader.Read();if(ch<0)throw new EndOfStreamException();if(ch==10)return b.ToString().TrimEnd('\r');if(b.Length>=max)throw new IOException("HTTP header too long");b.Append((char)ch);}}
        void Loop() {
            DateTime until=DateTime.UtcNow.AddMinutes(10);
            while(!stopped&&DateTime.UtcNow<until){try {if(!listener.Pending()){Thread.Sleep(100);continue;} using(var c=listener.AcceptTcpClient()){
                c.ReceiveTimeout=2500;c.SendTimeout=5000;var s=c.GetStream();var r=new StreamReader(s,Encoding.ASCII);var elapsed=Stopwatch.StartNew();string first=ReadHttpLine(r,2048,elapsed);
                string[] parts=first.Split(' ');string host=null;bool complete=false;
                for(int i=0;i<64;i++){string h=ReadHttpLine(r,4096,elapsed);if(h.Length==0){complete=true;break;}if(h.StartsWith("Host:",StringComparison.OrdinalIgnoreCase)){if(host!=null)throw new IOException("Duplicate Host");host=h.Substring(5).Trim();}}
                if(!complete||host!=((IPEndPoint)listener.LocalEndpoint).Address+":"+((IPEndPoint)listener.LocalEndpoint).Port||parts.Length!=3||parts[2]!="HTTP/1.1")continue;
                byte[] body;string type,status="200 OK";
                if(parts.Length>=3&&parts[0]=="GET"&&parts[1]==route+"extension.crx"){body=bytes;type="application/x-chrome-extension";}
                else if(parts.Length>=3&&parts[0]=="GET"&&parts[1]==route){body=Encoding.UTF8.GetBytes("<!doctype html><meta charset=utf-8><title>InstallGuard</title><h1>扩展授权策略已写入</h1><p>请点击下方链接，然后在 Chrome 中确认安装。若仍被管理员拦截，请使用授权窗口的政策页按钮重新加载政策，再回到此页重试，无需重复授权。</p><p><a href='extension.crx'>安装已授权扩展</a></p><p>保持授权窗口打开。链接 10 分钟后失效。</p>");type="text/html; charset=utf-8";}
                else {body=new byte[0];type="text/plain";status="404 Not Found";}
                byte[] head=Encoding.ASCII.GetBytes("HTTP/1.1 "+status+"\r\nContent-Type: "+type+"\r\nContent-Length: "+body.Length+"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");s.Write(head,0,head.Length);s.Write(body,0,body.Length);
            }}catch(Exception){if(stopped)break;} } listener.Stop();
        }
        public void Dispose(){stopped=true;listener.Stop();}
    }
}
