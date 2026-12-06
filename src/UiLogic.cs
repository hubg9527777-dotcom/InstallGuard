using System;
using System.IO;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;
namespace InstallGuard
{
    internal static class UiLogic
    {
        public static bool SplitHash(string arg, out string hash, out string path)
        {
            hash = null; path = null;
            if (arg == null || arg.Length <= 65 || arg[64] != ':' || !Regex.IsMatch(arg.Substring(0,64), @"\A[0-9a-fA-F]{64}\z")) return false;
            hash = arg.Substring(0,64); path = arg.Substring(65); return true;
        }
        public static string FileHash(string path)
        { using (var s = File.OpenRead(path)) using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(s)).Replace("-","").ToLowerInvariant(); }
        public static string StoreUri(string arg)
        {
            const string prefix = "installguard:store/";
            if (arg == null || arg.Length > 4096 || !arg.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)) return null;
            try { string url = Uri.UnescapeDataString(arg.Substring(prefix.Length)); return ValidStore(url) ? url : null; }
            catch { return null; }
        }
        public static bool ValidStore(string url)
        {
            Uri u; return url != null && Uri.TryCreate(url,UriKind.Absolute,out u) && u.Scheme == "https" &&
                u.IsDefaultPort && u.UserInfo.Length == 0 && (u.Host == "chromewebstore.google.com" || u.Host == "chrome.google.com" || u.Host == "microsoftedge.microsoft.com") && ExtId.IsChromium(ExtId.Normalize(url));
        }
        public static string EventPath(string raw,string profile)
        {
            if (String.IsNullOrEmpty(raw) || String.IsNullOrEmpty(profile)) return null;
            string s = raw.Trim().Trim('"');
            if (s.Length < 4 || !Regex.IsMatch(s,@"\A[A-Za-z]:\\") || s.IndexOfAny(new char[]{'|','\r','\n','*','?','"','<','>'}) >= 0 || s.IndexOf(':',2)>=0) return null;
            // Ignore directory rule strings and every path except the intended profile locations.
            string[] parts = s.Split('\\'); foreach(string part in parts) if(part == "." || part == "..") return null;
            if (!s.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) && !s.EndsWith(".msi",StringComparison.OrdinalIgnoreCase)) return null;
            foreach (string suffix in new string[]{@"\Downloads\",@"\Desktop\",@"\Documents\",@"\AppData\Local\Temp\"})
                if (s.StartsWith(profile.TrimEnd('\\')+suffix,StringComparison.OrdinalIgnoreCase)) return s;
            return null;
        }
        public static string ExtensionId(byte[] spki)
        {
            using(var sha=SHA256.Create()) { byte[] d=sha.ComputeHash(spki); var b=new StringBuilder(32); for(int i=0;i<16;i++){b.Append((char)('a'+(d[i]>>4))); b.Append((char)('a'+(d[i]&15)));} return b.ToString(); }
        }
    }
}
