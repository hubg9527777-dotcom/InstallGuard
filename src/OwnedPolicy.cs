// Registry ownership ledger. Only previously absent values may be claimed.
// Journal is written before mutation; previous and desired data both allow recovery after interruption.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Xml.Serialization;
using Microsoft.Win32;

namespace InstallGuard
{
    public sealed class PolicyValue
    {
        public string Key;
        public string Name;
        public int Kind;
        public string Data;
        public string Previous;
        public int PreviousKind;
        public bool Remove;
        public string Id { get { return Key + "\n" + Name; } }
    }
    public sealed class PolicyJournal
    {
        public List<PolicyValue> Values = new List<PolicyValue>();
        public List<string> Keys = new List<string>();
    }
    internal static class OwnedPolicy
    {
        static string JournalPath { get { return Path.Combine(Paths.DataDir, "policy-journal.xml"); } }
        public static bool Exists { get { return File.Exists(JournalPath); } }
        public static string Encode(object value, RegistryValueKind kind)
        {
            if (kind == RegistryValueKind.MultiString)
                return string.Join(";", ((string[])value).Select(s => Convert.ToBase64String(Encoding.UTF8.GetBytes(s))).ToArray());
            if (kind == RegistryValueKind.DWord) return ((int)value).ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (kind == RegistryValueKind.QWord) return ((long)value).ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (kind == RegistryValueKind.String || kind == RegistryValueKind.ExpandString)
                return Convert.ToBase64String(Encoding.UTF8.GetBytes((string)value));
            throw new InvalidDataException("Unsupported registry kind: " + kind);
        }
        static object Decode(string data, RegistryValueKind kind)
        {
            if (kind == RegistryValueKind.MultiString)
                return data.Split(';').Select(s => Encoding.UTF8.GetString(Convert.FromBase64String(s))).ToArray();
            if (kind == RegistryValueKind.DWord) return int.Parse(data, System.Globalization.CultureInfo.InvariantCulture);
            if (kind == RegistryValueKind.QWord) return long.Parse(data, System.Globalization.CultureInfo.InvariantCulture);
            return Encoding.UTF8.GetString(Convert.FromBase64String(data));
        }
        public static PolicyValue Make(string key, string name, object value, RegistryValueKind kind)
        { return new PolicyValue { Key = key, Name = name, Kind = (int)kind, Data = Encode(value, kind) }; }
        public static bool Matches(PolicyValue current, PolicyValue expected)
        {
            return current == null || (expected != null && ((current.Kind == expected.Kind && current.Data == expected.Data)
                || (current.Kind == expected.PreviousKind && current.Data == expected.Previous)));
        }
        static PolicyValue Read(RegistryKey root, PolicyValue v)
        {
            using (RegistryKey k = root.OpenSubKey(v.Key))
            {
                if (k == null || !k.GetValueNames().Contains(v.Name, StringComparer.OrdinalIgnoreCase)) return null;
                RegistryValueKind kind = k.GetValueKind(v.Name);
                return Make(v.Key, v.Name, k.GetValue(v.Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames), kind);
            }
        }
        static PolicyJournal Load()
        {
            if (!Exists) return new PolicyJournal();
            if((File.GetAttributes(JournalPath)&FileAttributes.ReparsePoint)!=0)throw new IOException("策略恢复记录路径异常");
            using (var f = File.OpenRead(JournalPath)) return ReadJournal(f);
        }
        internal static PolicyJournal ReadJournal(Stream stream)
        {
            // Explicitly refuse DTD/external entities even on different framework defaults.
            var settings=new System.Xml.XmlReaderSettings { DtdProcessing=System.Xml.DtdProcessing.Prohibit, XmlResolver=null, MaxCharactersInDocument=16L*1024*1024 };
            using(var reader=System.Xml.XmlReader.Create(stream,settings))return (PolicyJournal)new XmlSerializer(typeof(PolicyJournal)).Deserialize(reader);
        }
        static void Save(PolicyJournal j)
        {
            using (var s = new MemoryStream())
            {
                new XmlSerializer(typeof(PolicyJournal)).Serialize(s, j);
                LineFile.AtomicWrite(JournalPath, s.ToArray());
            }
        }
        public static bool Owns(string key, string name)
        { return Load().Values.Any(v => string.Equals(v.Id, key + "\n" + name, StringComparison.OrdinalIgnoreCase)); }
        static void RecordMissingKeys(RegistryKey root, PolicyJournal j, string key)
        {
            int p = key.LastIndexOf('\\');
            if (p > 0) RecordMissingKeys(root, j, key.Substring(0, p));
            using (RegistryKey k = root.OpenSubKey(key))
                if (k == null && !j.Keys.Contains(key, StringComparer.OrdinalIgnoreCase)) j.Keys.Add(key);
        }
        public static void VerifyExact(IEnumerable<PolicyValue> values)
        {
            using(var root=Reg.Hklm())foreach(var v in values){var cur=Read(root,v);if(cur==null||cur.Kind!=v.Kind||cur.Data!=v.Data)throw new InvalidOperationException("Policy readback failed: "+v.Id);}
        }
        public static void VerifyAbsent(IEnumerable<PolicyValue> values)
        {
            using(var root=Reg.Hklm())foreach(var v in values)if(Read(root,v)!=null)throw new InvalidOperationException("Policy still present: "+v.Id);
        }
        public static void Apply(List<PolicyValue> desired)
        {
            using (RegistryKey root = Reg.Hklm())
            {
                PolicyJournal old = Load();
                var map = old.Values.ToDictionary(v => v.Id, StringComparer.OrdinalIgnoreCase);
                var pending = new PolicyJournal { Keys = new List<string>(old.Keys) };
                var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (PolicyValue v in desired)
                {
                    if (!ids.Add(v.Id)) throw new InvalidOperationException("Duplicate policy: " + v.Id);
                    PolicyValue cur = Read(root, v), owned;
                    map.TryGetValue(v.Id, out owned);
                    if (!Matches(cur, owned)) throw new InvalidOperationException("Foreign or changed policy: " + v.Key + " / " + v.Name);
                    if (cur != null) { v.Previous = cur.Data; v.PreviousKind = cur.Kind; }
                    pending.Values.Add(v);
                    RecordMissingKeys(root, pending, v.Key);
                }
                foreach (PolicyValue v in old.Values)
                    if (!ids.Contains(v.Id))
                    {
                        if (!Matches(Read(root, v), v)) throw new InvalidOperationException("Changed owned policy: " + v.Key);
                        v.Remove = true;
                        pending.Values.Add(v);
                    }
                Save(pending);
                foreach (PolicyValue v in pending.Values)
                {
                    if (v.Remove) Delete(root, v);
                    else
                    {
                        PolicyValue cur = Read(root, v);
                        if (cur != null && cur.Kind == v.Kind && cur.Data == v.Data) continue;
                        using (RegistryKey k = root.CreateSubKey(v.Key))
                            k.SetValue(v.Name, Decode(v.Data, (RegistryValueKind)v.Kind), (RegistryValueKind)v.Kind);
                    }
                }
                // Keep both values in journal until all writes finish; do not retain stale prior values afterward.
                foreach (PolicyValue v in desired) { v.Previous = null; v.PreviousKind = 0; }
                pending.Values = desired;
                PruneKeys(root, pending);
                if (pending.Values.Count == 0 && pending.Keys.Count == 0) File.Delete(JournalPath);
                else Save(pending);
            }
        }
        static void Delete(RegistryKey root, PolicyValue v)
        {
            PolicyValue cur = Read(root, v);
            if (cur == null) return;
            if (!Matches(cur, v)) throw new InvalidOperationException("Preserved externally changed policy: " + v.Key + " / " + v.Name);
            using (RegistryKey k = root.OpenSubKey(v.Key, true)) if (k != null) k.DeleteValue(v.Name, false);
        }
        static void PruneKeys(RegistryKey root, PolicyJournal j)
        {
            foreach (string key in j.Keys.OrderByDescending(k => k.Length).ToArray())
            {
                bool absent, empty;
                using (RegistryKey k = root.OpenSubKey(key)) { absent = k == null; empty = !absent && k.ValueCount == 0 && k.SubKeyCount == 0; }
                if (empty) root.DeleteSubKey(key, false);
                if (absent || empty || !j.Values.Any(v => v.Key.Equals(key, StringComparison.OrdinalIgnoreCase) || v.Key.StartsWith(key + "\\", StringComparison.OrdinalIgnoreCase)))
                    j.Keys.Remove(key);
            }
        }
        public static void Remove()
        {
            if (!Exists) return;
            using (RegistryKey root = Reg.Hklm())
            {
                PolicyJournal j = Load();
                var errors = new List<string>();
                foreach (PolicyValue v in j.Values.ToArray())
                {
                    try { Delete(root, v); if(Read(root,v)!=null)throw new IOException("Policy removal readback failed: "+v.Id); j.Values.Remove(v); }
                    catch (Exception ex) { errors.Add(ex.Message); }
                }
                PruneKeys(root, j);
                if (j.Values.Count == 0 && j.Keys.Count == 0) File.Delete(JournalPath); else Save(j);
                if (errors.Count != 0) throw new InvalidOperationException(string.Join("; ", errors.ToArray()));
            }
        }
    }
}
