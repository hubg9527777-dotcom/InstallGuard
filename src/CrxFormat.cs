using System;
using System.IO;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
namespace InstallGuard
{
    internal static class CrxFormat
    {
        public static byte[] Join(params byte[][] chunks) { using(var m=new MemoryStream()) { foreach(var b in chunks)m.Write(b,0,b.Length);return m.ToArray(); } }
        static byte[] Var(ulong n) { var b=new List<byte>(); while(n>=128){b.Add((byte)((n&127)|128));n>>=7;}b.Add((byte)n);return b.ToArray(); }
        public static byte[] Field(int n,byte[] b) { return Join(Var((ulong)(n*8+2)),Var((ulong)b.Length),b); }
        static byte[] Len(int n) { if(n<128)return new byte[]{(byte)n};var b=new List<byte>();while(n>0){b.Insert(0,(byte)n);n>>=8;}b.Insert(0,(byte)(128+b.Count));return b.ToArray(); }
        static byte[] Der(byte tag,byte[] b) { return Join(new byte[]{tag},Len(b.Length),b); }
        static byte[] Integer(byte[] b) { int i=0;while(i<b.Length-1&&b[i]==0)i++;byte[] t=new byte[b.Length-i+((b[i]&128)!=0?1:0)];Buffer.BlockCopy(b,i,t,t.Length-(b.Length-i),b.Length-i);return Der(2,t); }
        public static byte[] PublicKey(RSAParameters p)
        { return Der(48,Join(new byte[]{0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00},Der(3,Join(new byte[]{0},Der(48,Join(Integer(p.Modulus),Integer(p.Exponent))))))); }
        public static byte[] HashBytes(byte[] b) { using(var s=SHA256.Create())return s.ComputeHash(b); }
        public static byte[] Little(int v) { return new byte[]{(byte)v,(byte)(v>>8),(byte)(v>>16),(byte)(v>>24)}; }
        public static byte[] SignatureInput(byte[] signed,byte[] zip)
        {return Join(Encoding.ASCII.GetBytes("CRX3 SignedData\0"),Little(signed.Length),signed,zip);}
        public static byte[] Package(byte[] header,byte[] zip)
        {return Join(Encoding.ASCII.GetBytes("Cr24"),Little(3),Little(header.Length),header,zip);}
    }
}
