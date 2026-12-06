// Totp.cs - Base32, RFC 6238 TOTP, PBKDF2 password hashing. No external dependencies.
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace InstallGuard
{
    internal static class Crypto
    {
        public static bool ConstantEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        public static bool ConstantEquals(string a, string b)
        {
            return ConstantEquals(Encoding.UTF8.GetBytes(a ?? ""), Encoding.UTF8.GetBytes(b ?? ""));
        }

        public static byte[] RandomBytes(int n)
        {
            var b = new byte[n];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(b);
            return b;
        }
    }

    internal static class Base32
    {
        const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        public static string Encode(byte[] data)
        {
            var sb = new StringBuilder();
            int buffer = 0, bits = 0;
            foreach (byte b in data)
            {
                buffer = (buffer << 8) | b;
                bits += 8;
                while (bits >= 5)
                {
                    sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                    bits -= 5;
                }
                buffer &= (1 << bits) - 1;
            }
            if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
            return sb.ToString();
        }

        public static byte[] Decode(string s)
        {
            s = s.Replace(" ", "").Replace("-", "").TrimEnd('=').ToUpperInvariant();
            var bytes = new List<byte>();
            int buffer = 0, bits = 0;
            foreach (char c in s)
            {
                int v = Alphabet.IndexOf(c);
                if (v < 0) throw new FormatException("Invalid Base32 character: " + c);
                buffer = (buffer << 5) | v;
                bits += 5;
                if (bits >= 8)
                {
                    bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                    bits -= 8;
                    buffer &= (1 << bits) - 1;
                }
            }
            return bytes.ToArray();
        }
    }

    internal static class Totp
    {
        public const int StepSeconds = 30;

        public static long Counter(DateTime utc)
        {
            double secs = (utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            return (long)Math.Floor(secs / StepSeconds);
        }

        public static string Generate(byte[] key, long counter, int digits)
        {
            byte[] msg = BitConverter.GetBytes(counter);
            if (BitConverter.IsLittleEndian) Array.Reverse(msg);
            using (var h = new HMACSHA1(key))
            {
                byte[] hash = h.ComputeHash(msg);
                int off = hash[hash.Length - 1] & 0x0F;
                int bin = ((hash[off] & 0x7F) << 24) | ((hash[off + 1] & 0xFF) << 16)
                        | ((hash[off + 2] & 0xFF) << 8) | (hash[off + 3] & 0xFF);
                int mod = 1;
                for (int i = 0; i < digits; i++) mod *= 10;
                return (bin % mod).ToString().PadLeft(digits, '0');
            }
        }

        /// <summary>Returns the matching time-step counter, or -1 if the code is not valid within +/- window steps.</summary>
        public static long Verify(byte[] key, string code, DateTime utcNow, int window)
        {
            long c = Counter(utcNow);
            long found = -1;
            for (long i = -window; i <= window; i++)
            {
                // evaluate every candidate (no early exit) to keep timing uniform
                if (Crypto.ConstantEquals(Generate(key, c + i, 6), code) && found < 0) found = c + i;
            }
            return found;
        }
    }

    internal static class PasswordStore
    {
        const int Iterations = 600000;
        public static string Hash(string password)
        {
            byte[] salt = Crypto.RandomBytes(16);
            byte[] h = null;
            try {
                using (var d = new Rfc2898DeriveBytes(password, salt, Iterations, HashAlgorithmName.SHA256)) h = d.GetBytes(32);
                return "v2|" + Iterations + "|" + Convert.ToBase64String(salt) + "|" + Convert.ToBase64String(h);
            } finally { if(h!=null)Array.Clear(h,0,h.Length); }
        }

        public static bool Verify(string password, string stored)
        { bool upgrade; return Verify(password,stored,out upgrade); }
        public static bool Verify(string password, string stored, out bool upgrade)
        {
            upgrade=false; byte[] actual=null,expect=null;
            try {
                if(stored==null||stored.Length>512||password==null||password.Length>512)return false;
                string[] p=stored.Trim().Split('|');
                if(p.Length!=4||(p[0]!="v1"&&p[0]!="v2"))return false;
                bool legacy=p[0]=="v1"; int iter;
                if(!Int32.TryParse(p[1],System.Globalization.NumberStyles.None,System.Globalization.CultureInfo.InvariantCulture,out iter)||iter<(legacy?100000:Iterations)||iter>2000000)return false;
                byte[] salt=Convert.FromBase64String(p[2]); expect=Convert.FromBase64String(p[3]);
                if(salt.Length!=16||expect.Length!=(legacy?20:32))return false;
                if(legacy) { using(var d=new Rfc2898DeriveBytes(password,salt,iter))actual=d.GetBytes(20); }
                else { using(var d=new Rfc2898DeriveBytes(password,salt,iter,HashAlgorithmName.SHA256))actual=d.GetBytes(32); }
                bool ok=Crypto.ConstantEquals(expect,actual);upgrade=ok&&legacy;return ok;
            } catch { upgrade=false;return false; }
            finally { if(actual!=null)Array.Clear(actual,0,actual.Length);if(expect!=null)Array.Clear(expect,0,expect.Length); }
        }
    }
}
