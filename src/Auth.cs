// Auth.cs - server-side code verification: TOTP and/or fixed password, replay + brute-force protection.
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace InstallGuard
{
    internal static class AuthManager
    {
        static readonly object L = new object();
        static readonly byte[] Entropy = Encoding.UTF8.GetBytes("InstallGuard.v1.secret");

        const int MaxFailures = 5;
        static readonly TimeSpan LockTime = TimeSpan.FromMinutes(5);

        static int _failures;
        static DateTime _lockUntilUtc = DateTime.MinValue;
        static string AttemptsFile { get { return Path.Combine(Paths.DataDir,"auth-attempts.txt"); } }
        internal static bool ParseAttempts(string text,out int failures,out long ticks){
            failures=0;ticks=0;if(text==null||text.Length>64)return false;
            var fields=text.Split('|');return fields.Length==2&&Int32.TryParse(fields[0],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out failures)&&Int64.TryParse(fields[1],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out ticks)&&failures>=0&&failures<MaxFailures&&ticks>=0&&ticks<=DateTime.MaxValue.Ticks&&(ticks==0||failures==0);
        }
        static void LoadAttempts(){
            _failures=0;_lockUntilUtc=DateTime.MinValue;if(!File.Exists(AttemptsFile))return;
            if((File.GetAttributes(AttemptsFile)&FileAttributes.ReparsePoint)!=0||new FileInfo(AttemptsFile).Length>64)throw new IOException("授权失败记录异常");
            long ticks;if(!ParseAttempts(File.ReadAllText(AttemptsFile),out _failures,out ticks))throw new IOException("授权失败记录异常");
            _lockUntilUtc=new DateTime(ticks,DateTimeKind.Utc);
        }
        static void SaveAttempts(){LineFile.AtomicWrite(AttemptsFile,Encoding.ASCII.GetBytes(_failures.ToString(System.Globalization.CultureInfo.InvariantCulture)+"|"+_lockUntilUtc.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture)));}
        static long _lastCounter = -1; // replay protection: a TOTP time-step can be used once
        static string CounterFile { get { return Path.Combine(Paths.DataDir, "totp-last-counter.txt"); } }

        public static bool HasSecret { get { return File.Exists(Paths.SecretFile); } }
        public static bool HasPassword { get { return File.Exists(Paths.PasswordFile); } }

        // DPAPI machine scope; the file itself is ACL-protected (SYSTEM + Administrators only).
        public static void SaveSecret(byte[] secret)
        {
            LineFile.AtomicWrite(Paths.SecretFile,
                ProtectedData.Protect(secret, Entropy, DataProtectionScope.LocalMachine));
            if (File.Exists(CounterFile)) File.Delete(CounterFile);
        }

        public static byte[] LoadSecret()
        {
            if (!HasSecret) return null;
            if((File.GetAttributes(Paths.SecretFile)&FileAttributes.ReparsePoint)!=0||new FileInfo(Paths.SecretFile).Length>4096)throw new IOException("授权密钥文件异常");
            return ProtectedData.Unprotect(File.ReadAllBytes(Paths.SecretFile), Entropy, DataProtectionScope.LocalMachine);
        }

        public static void SetPassword(string password)
        {
            LineFile.AtomicWrite(Paths.PasswordFile, Encoding.ASCII.GetBytes(PasswordStore.Hash(password)));
        }

        public static bool Check(string input, out string message){return CheckInternal(input,false,out message);}
        // v0.7.3: administrator explicitly permits ordinary TOTP for maintenance.
        public static bool CheckMaintenanceAuthorization(string input, out string message){return CheckInternal(input,false,out message);}
        static bool CheckInternal(string input,bool fixedOnly,out string message)
        {
            lock (L)
            {
                LoadAttempts();
                DateTime now = DateTime.UtcNow;
                if (now < _lockUntilUtc)
                {
                    message = "尝试次数过多，请 " + (int)Math.Ceiling((_lockUntilUtc - now).TotalSeconds) + " 秒后再试";
                    return false;
                }

                input = (input ?? "").Trim();
                if(input.Length>512){message="授权码格式无效";return false;}
                if ((fixedOnly&&!HasPassword)||(!HasSecret && !HasPassword))
                {
                    message = "管理员尚未设置授权码";
                    return false;
                }

                bool ok = false;
                bool replay = false;

                if (!fixedOnly && HasSecret && input.Length == 6 && IsAllDigits(input))
                {
                    byte[] secret = LoadSecret();
                    long c; try { c=Totp.Verify(secret, input, now, 1); } finally { if(secret!=null)Array.Clear(secret,0,secret.Length); }
                    if (c >= 0)
                    {
                        long storedCounter = -1;
                        if (File.Exists(CounterFile) && ((File.GetAttributes(CounterFile)&FileAttributes.ReparsePoint)!=0||new FileInfo(CounterFile).Length>32||!long.TryParse(File.ReadAllText(CounterFile), out storedCounter)||storedCounter<0))
                        { message = "动态授权记录异常，请管理员检查"; return false; }
                        if (c <= Math.Max(_lastCounter, storedCounter)) replay = true;
                        else {
                            LineFile.AtomicWrite(CounterFile, Encoding.ASCII.GetBytes(c.ToString(System.Globalization.CultureInfo.InvariantCulture)));
                            _lastCounter = c; ok = true;
                        }
                    }
                }

                if (!ok && !replay && HasPassword && (!fixedOnly || input.Length>=8))
                {
                    if((File.GetAttributes(Paths.PasswordFile)&FileAttributes.ReparsePoint)!=0||new FileInfo(Paths.PasswordFile).Length>512){message="密码验证资料异常，请联系管理员";return false;}
                    string stored = File.ReadAllText(Paths.PasswordFile);
                    bool upgrade;
                    if (PasswordStore.Verify(input, stored, out upgrade)) {
                        if(upgrade) LineFile.AtomicWrite(Paths.PasswordFile,Encoding.ASCII.GetBytes(PasswordStore.Hash(input)));
                        ok = true;
                    }
                }

                if (ok)
                {
                    _failures = 0;
                    _lockUntilUtc = DateTime.MinValue;
                    SaveAttempts();
                    message = "OK";
                    return true;
                }

                if (replay)
                {
                    message = "该验证码已被使用，请等待下一个验证码（每 30 秒更新）";
                    return false;
                }

                _failures++;
                _lockUntilUtc=DateTime.MinValue;
                if (_failures >= MaxFailures)
                {
                    _failures = 0;
                    _lockUntilUtc = now + LockTime;
                    message = "验证码错误次数过多，已锁定 " + (int)LockTime.TotalMinutes + " 分钟";
                    Log.Audit("LOCKOUT after repeated failures");
                }
                else
                {
                    message = "验证码错误（还可尝试 " + (MaxFailures - _failures) + " 次）";
                }
                SaveAttempts();
                return false;
            }
        }

        static bool IsAllDigits(string s)
        {
            foreach (char c in s) if (c < '0' || c > '9') return false;
            return true;
        }
    }
}
