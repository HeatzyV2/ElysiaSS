// What .NET Framework 4.8 (Windows PowerShell 5.1) lacks compared with .NET 10, so that src/SsTool.Core compiles here unchanged.
using System.Collections;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace System.Runtime.CompilerServices { public static class IsExternalInit { } }

namespace System
{
    public struct Index
    {
        readonly int v; readonly bool end;
        public Index(int value, bool fromEnd = false) { v = value; end = fromEnd; }
        public int GetOffset(int length) { return end ? length - v : v; }
        public static implicit operator Index(int i) { return new Index(i); }
    }

    public struct Range
    {
        readonly Index s, e;
        public Range(Index start, Index end) { s = start; e = end; }
        public Index Start { get { return s; } }
        public Index End { get { return e; } }
        public static Range StartAt(Index i) { return new Range(i, new Index(0, true)); }
        public static Range EndAt(Index i) { return new Range(new Index(0), i); }
    }

    public struct Span<T>
    {
        public readonly T[] A; public readonly int O, N;
        public Span(T[] a, int o, int n) { A = a; O = o; N = n; }
        public int Length { get { return N; } }
        public T this[int i] { get { return A[O + i]; } set { A[O + i] = value; } }
    }

    public struct ReadOnlySpan<T>
    {
        public readonly T[] A; public readonly int O, N;
        public ReadOnlySpan(T[] a, int o, int n) { A = a; O = o; N = n; }
        public int Length { get { return N; } }
        public T this[int i] { get { return A[O + i]; } }
        public ReadOnlySpan<T> Slice(int o, int n) { return new ReadOnlySpan<T>(A, O + o, n); }
        public static implicit operator ReadOnlySpan<T>(T[] a) { return new ReadOnlySpan<T>(a, 0, a.Length); }
        public static implicit operator ReadOnlySpan<T>(Span<T> s) { return new ReadOnlySpan<T>(s.A, s.O, s.N); }
    }
}

namespace System.Collections.Generic
{
    public sealed class IReadOnlySet<T>
    {
        readonly HashSet<T> s;
        IReadOnlySet(HashSet<T> set) { s = set; }
        public bool Contains(T x) { return s.Contains(x); }
        public static implicit operator IReadOnlySet<T>(HashSet<T> set) { return new IReadOnlySet<T>(set); }
    }

    public sealed class ReferenceEqualityComparer : IEqualityComparer<object>
    {
        public static readonly ReferenceEqualityComparer Instance = new ReferenceEqualityComparer();
        bool IEqualityComparer<object>.Equals(object a, object b) { return ReferenceEquals(a, b); }
        int IEqualityComparer<object>.GetHashCode(object o) { return o.GetHashCode(); }
    }
}

namespace System.IO
{
    public sealed class EnumerationOptions
    {
        public bool RecurseSubdirectories { get; set; }
        public bool IgnoreInaccessible { get; set; }
        public int MaxRecursionDepth { get; set; }
        public FileAttributes AttributesToSkip { get; set; }
    }
}

namespace System.Text.Encodings.Web { public sealed class JavaScriptEncoder { public static readonly JavaScriptEncoder UnsafeRelaxedJsonEscaping = new JavaScriptEncoder(); } }
namespace System.Text.Json.Serialization { public sealed class JsonStringEnumConverter { } }

namespace System.Text.Json
{
    public enum JsonSerializerDefaults { General, Web }

    public sealed class JsonSerializerOptions
    {
        public readonly bool Web;
        public JsonSerializerOptions() { Converters = new List<object>(); }
        public JsonSerializerOptions(JsonSerializerDefaults d) : this() { Web = d == JsonSerializerDefaults.Web; }
        public bool WriteIndented { get; set; }
        public System.Text.Encodings.Web.JavaScriptEncoder Encoder { get; set; }
        public List<object> Converters { get; private set; }
    }

    /// <summary>The small part of System.Text.Json the tool uses. Reading is done by the framework's own JavaScriptSerializer.</summary>
    public static class JsonSerializer
    {
        public static object Read(string json) { return new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue }.DeserializeObject(json); }

        public static string Serialize(object o, JsonSerializerOptions opt = null)
        {
            var sb = new StringBuilder(); Write(sb, o, opt ?? new JsonSerializerOptions(), 0); return sb.ToString();
        }

        static void Line(StringBuilder sb, JsonSerializerOptions opt, int depth) { if (opt.WriteIndented) sb.Append("\r\n").Append(' ', depth * 2); }

        static void Write(StringBuilder sb, object o, JsonSerializerOptions opt, int depth)
        {
            if (o == null) sb.Append("null");
            else if (o is string || o is Enum) Quote(sb, o.ToString());
            else if (o is bool) sb.Append((bool)o ? "true" : "false");
            else if (o is DateTimeOffset) Quote(sb, ((DateTimeOffset)o).ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", System.Globalization.CultureInfo.InvariantCulture));
            else if (o is IFormattable) sb.Append(((IFormattable)o).ToString(null, System.Globalization.CultureInfo.InvariantCulture));
            else if (o is IEnumerable)
            {
                sb.Append('['); bool any = false;
                foreach (var x in (IEnumerable)o) { if (any) sb.Append(','); any = true; Line(sb, opt, depth + 1); Write(sb, x, opt, depth + 1); }
                if (any) Line(sb, opt, depth); sb.Append(']');
            }
            else
            {
                sb.Append('{'); bool any = false;
                foreach (var p in o.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
                {
                    if (any) sb.Append(','); any = true; Line(sb, opt, depth + 1);
                    Quote(sb, opt.Web ? char.ToLowerInvariant(p.Name[0]) + p.Name.Substring(1) : p.Name);
                    sb.Append(opt.WriteIndented ? ": " : ":"); Write(sb, p.GetValue(o, null), opt, depth + 1);
                }
                if (any) Line(sb, opt, depth); sb.Append('}');
            }
        }

        static void Quote(StringBuilder sb, string s)
        {
            sb.Append('"');
            foreach (var c in s)
                if (c == '"' || c == '\\') sb.Append('\\').Append(c);
                else if (c < 0x20 || char.IsSurrogate(c) || c == 0x2028 || c == 0x2029) sb.Append("\\u").Append(((int)c).ToString("x4"));
                else sb.Append(c);
            sb.Append('"');
        }

        public static T Deserialize<T>(string json, JsonSerializerOptions opt) { return (T)Make(Read(json), typeof(T)); }

        /// <summary>Fills a record through its constructor: JSON key = parameter name, case ignored.</summary>
        static object Make(object v, Type t)
        {
            if (v == null) return null;
            if (t.IsEnum) return Enum.Parse(t, (string)v, true);
            if (t.IsArray)
            {
                var src = (object[])v; var a = Array.CreateInstance(t.GetElementType(), src.Length);
                for (int i = 0; i < src.Length; i++) a.SetValue(Make(src[i], t.GetElementType()), i);
                return a;
            }
            var d = v as Dictionary<string, object>;
            if (d == null) return Convert.ChangeType(v, t);
            var c = t.GetConstructors().OrderByDescending(x => x.GetParameters().Length).First();
            return c.Invoke(c.GetParameters().Select(p => { var k = d.Keys.FirstOrDefault(x => x.Equals(p.Name, StringComparison.OrdinalIgnoreCase)); return k == null ? null : Make(d[k], p.ParameterType); }).ToArray());
        }
    }

    public struct JsonProperty { public string Name { get; set; } }

    public sealed class JsonElement
    {
        readonly object v;
        public JsonElement(object value) { v = value; }
        public IEnumerable<JsonProperty> EnumerateObject() { return ((Dictionary<string, object>)v).Keys.Select(k => new JsonProperty { Name = k }); }
        public JsonElement GetProperty(string n) { return new JsonElement(((Dictionary<string, object>)v)[n]); }
        public JsonElement this[int i] { get { return new JsonElement(((object[])v)[i]); } }
        public IEnumerable<JsonElement> EnumerateArray() { return ((object[])v).Select(x => new JsonElement(x)); }
        public string GetString() { return (string)v; }
    }

    public sealed class JsonDocument : IDisposable
    {
        public JsonElement RootElement { get; private set; }
        public static JsonDocument Parse(string s) { return new JsonDocument { RootElement = new JsonElement(JsonSerializer.Read(s)) }; }
        public static JsonDocument Parse(Stream s) { using (var r = new StreamReader(s, Encoding.UTF8)) return Parse(r.ReadToEnd()); }
        public void Dispose() { }
    }
}

namespace SsTool
{
    /// <summary>Same place in the name lookup as System.IO for the tool's code, but with the .NET 10 behaviour: odd characters never throw, long paths work.</summary>
    public static class Path
    {
        public static string GetFileName(string p) { return p == null ? null : p.Substring(p.LastIndexOfAny(new[] { '\\', '/', ':' }) + 1); }
        public static string GetExtension(string p) { var n = GetFileName(p); if (n == null) return null; var i = n.LastIndexOf('.'); return i < 0 || i == n.Length - 1 ? "" : n.Substring(i); }
        public static string GetFileNameWithoutExtension(string p) { var n = GetFileName(p); if (n == null) return null; var i = n.LastIndexOf('.'); return i < 0 ? n : n.Substring(0, i); }
        public static bool IsPathRooted(string p) { return p != null && (p.Length > 0 && (p[0] == '\\' || p[0] == '/') || p.Length > 1 && p[1] == ':' && char.IsLetter(p[0])); }
        public static string Combine(params string[] parts)
        {
            var r = "";
            foreach (var p in parts) { if (p == null) throw new ArgumentNullException("parts"); if (p.Length == 0) continue; r = r.Length == 0 || IsPathRooted(p) ? p : r[r.Length - 1] == '\\' || r[r.Length - 1] == '/' || r[r.Length - 1] == ':' ? r + p : r + "\\" + p; }
            return r;
        }
        public static string GetDirectoryName(string p) { return string.IsNullOrEmpty(p) ? null : System.IO.Path.GetDirectoryName(p); }
        public static string GetFullPath(string p) { return System.IO.Path.GetFullPath(p); }
        public static string GetTempPath() { return System.IO.Path.GetTempPath(); }
        public static string GetRelativePath(string from, string to)
        {
            string[] a = GetFullPath(from).TrimEnd('\\').Split('\\'), b = GetFullPath(to).TrimEnd('\\').Split('\\'); int i = 0;
            while (i < a.Length && i < b.Length && a[i].Equals(b[i], StringComparison.OrdinalIgnoreCase)) i++;
            if (i == 0) return to;
            var r = string.Join("\\", Enumerable.Repeat("..", a.Length - i).Concat(b.Skip(i)));
            return r.Length == 0 ? "." : r;
        }
        internal static string Long(string p) { return p.Length >= 248 && p.Length > 2 && p[1] == ':' && p[2] == '\\' ? @"\\?\" + p : p; }
        internal static string Short(string p) { return p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p.Substring(4) : p; }
    }

    public static class File
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

        /// <summary>.NET Framework refuses "file:stream" names, Windows does not: needed to read where a file was downloaded from.</summary>
        static Stream Open(string p)
        {
            if (p.IndexOf(':', 2) < 0) return new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read);
            var h = CreateFileW(Path.Long(p), 0x80000000, 1, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h.IsInvalid) throw new FileNotFoundException(p);
            return new System.IO.FileStream(h, FileAccess.Read);
        }
        public static Stream OpenRead(string p) { return Open(p); }
        public static bool Exists(string p) { return p != null && System.IO.File.Exists(Path.Long(p)); }
        public static string ReadAllText(string p) { return ReadAllText(p, Encoding.UTF8); }
        public static string ReadAllText(string p, Encoding e) { using (var r = new StreamReader(Open(p), e, true)) return r.ReadToEnd(); }
        public static byte[] ReadAllBytes(string p) { using (var s = Open(p)) using (var m = new MemoryStream()) { s.CopyTo(m); return m.ToArray(); } }
        public static DateTime GetLastWriteTime(string p) { return System.IO.File.GetLastWriteTime(Path.Long(p)); }
        public static DateTime GetCreationTime(string p) { return System.IO.File.GetCreationTime(Path.Long(p)); }
        // The next three only write where the user asked (Exporter button, dev screenshot, tests).
        public static void WriteAllText(string p, string t) { System.IO.File.WriteAllText(p, t); }
        public static Stream Create(string p) { return System.IO.File.Create(p); }
    }

    public class FileStream : System.IO.FileStream { public FileStream(string p, FileMode m, FileAccess a, FileShare s) : base(Path.Long(p), m, a, s) { } }

    /// <summary>
    /// .NET Framework runs a long "(?:word1|word2...)" list about a hundred times slower than .NET 10: the scan would hit its time limit and skip jars.
    /// Such a list is first looked for in one pass; the real regex, which still decides alone, only reads the texts that hold one of its words.
    /// </summary>
    public class Regex : System.Text.RegularExpressions.Regex
    {
        static readonly MatchCollection None = new System.Text.RegularExpressions.Regex("(?!)").Matches("");
        readonly string[][] words; readonly List<string[]>[] byStart;
        public Regex(string p) : this(p, RegexOptions.None) { }
        public Regex(string p, RegexOptions o) : base(p, o)
        {
            const string sep = "[ _-]?", tail = ")(?![a-z])";
            if ((o & RegexOptions.IgnoreCase) == 0 || !p.StartsWith("(?:", StringComparison.Ordinal) || !p.EndsWith(tail, StringComparison.Ordinal)) return;
            words = p.Substring(3, p.Length - 3 - tail.Length).Split('|').Select(w => w.Split(new[] { sep }, StringSplitOptions.None)).ToArray();
            if (words.Any(w => w[0].Length < 2 || w.Any(x => x.Any(c => c < 'a' || c > 'z')))) { words = null; return; } // not a plain word list
            byStart = new List<string[]>[1024];
            foreach (var w in words) { int k = Key(w[0][0], w[0][1]); (byStart[k] ?? (byStart[k] = new List<string[]>())).Add(w); }
        }
        static int Key(char a, char b) { return (a & 31) << 5 | b & 31; }

        public new MatchCollection Matches(string s) { return words == null || HasWord(s) ? base.Matches(s) : None; }

        bool HasWord(string s)
        {
            for (int i = 0; i + 1 < s.Length; i++)
            {
                var l = byStart[Key(s[i], s[i + 1])];
                if (l != null) foreach (var w in l) if (At(s, i, w)) return true;
            }
            return false;
        }
        static bool At(string s, int i, string[] parts)
        {
            for (int k = 0; k < parts.Length; k++)
            {
                if (k > 0 && i < s.Length && (s[i] == ' ' || s[i] == '_' || s[i] == '-')) i++;
                var p = parts[k];
                if (i + p.Length > s.Length) return false;
                for (int j = 0; j < p.Length; j++) if ((s[i + j] | 0x20) != p[j]) return false;
                i += p.Length;
            }
            return true;
        }
    }

    public static class ZipFile
    {
        public static System.IO.Compression.ZipArchive OpenRead(string p)
        {
            var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read);
            try { return new System.IO.Compression.ZipArchive(f, System.IO.Compression.ZipArchiveMode.Read); } catch { f.Dispose(); throw; }
        }
    }

    public sealed class FileInfo
    {
        readonly System.IO.FileInfo f;
        public FileInfo(string p) { f = new System.IO.FileInfo(Path.Long(p)); }
        internal FileInfo(System.IO.FileInfo i) { f = i; }
        public string FullName { get { return Path.Short(f.FullName); } }
        public string Name { get { return f.Name; } }
        public string Extension { get { return Path.GetExtension(f.Name); } }
        public bool Exists { get { return f.Exists; } }
        public long Length { get { return f.Length; } }
        public DateTime LastWriteTime { get { return f.LastWriteTime; } }
        public DateTime LastWriteTimeUtc { get { return f.LastWriteTimeUtc; } }
    }

    public sealed class DirectoryInfo
    {
        readonly string p;
        public DirectoryInfo(string path) { p = path; }
        public IEnumerable<FileInfo> EnumerateFiles(string pattern, EnumerationOptions o) { return Directory.Walk(p, pattern, o, 0).OfType<System.IO.FileInfo>().Select(i => new FileInfo(i)); }
    }

    public static class Directory
    {
        /// <summary>Breadth of .NET 10's EnumerationOptions: folders the user cannot open are skipped instead of ending the walk. pattern is "*", "*.*" or "*.ext".</summary>
        internal static IEnumerable<FileSystemInfo> Walk(string dir, string pattern, EnumerationOptions o, int depth)
        {
            var subs = new List<string>();
            IEnumerator<FileSystemInfo> e;
            // .NET Framework already throws here, not at the first MoveNext, when the folder is locked or gone.
            try { e = new System.IO.DirectoryInfo(Path.Long(dir)).EnumerateFileSystemInfos().GetEnumerator(); }
            catch (Exception x) { if (depth > 0 && o.IgnoreInaccessible && (x is UnauthorizedAccessException || x is IOException)) yield break; throw; }
            using (e)
                while (true)
                {
                    try { if (!e.MoveNext()) break; }
                    catch (Exception x) { if (depth > 0 && o.IgnoreInaccessible && (x is UnauthorizedAccessException || x is IOException)) break; throw; }
                    var i = e.Current;
                    if ((i.Attributes & o.AttributesToSkip) != 0) continue;
                    if (o.RecurseSubdirectories && depth < o.MaxRecursionDepth && (i.Attributes & FileAttributes.Directory) != 0) subs.Add(Path.Short(i.FullName));
                    if (pattern == "*" || pattern == "*.*" || i.Name.EndsWith(pattern.Substring(1), StringComparison.OrdinalIgnoreCase)) yield return i;
                }
            foreach (var s in subs) foreach (var i in Walk(s, pattern, o, depth + 1)) yield return i;
        }
        public static bool Exists(string p) { return p != null && System.IO.Directory.Exists(Path.Long(p)); }
        public static DateTime GetLastWriteTime(string p) { return System.IO.Directory.GetLastWriteTime(Path.Long(p)); }
        public static System.IO.DirectoryInfo GetParent(string p) { return System.IO.Directory.GetParent(p); }
        public static IEnumerable<string> EnumerateDirectories(string p) { return System.IO.Directory.EnumerateDirectories(Path.Long(p)).Select(Path.Short); }
        public static IEnumerable<string> EnumerateDirectories(string p, string pattern, EnumerationOptions o) { return Walk(p, pattern, o, 0).OfType<System.IO.DirectoryInfo>().Select(i => Path.Short(i.FullName)); }
        public static IEnumerable<string> EnumerateFiles(string p) { return EnumerateFiles(p, "*", SearchOption.TopDirectoryOnly); }
        public static IEnumerable<string> EnumerateFiles(string p, string pattern) { return EnumerateFiles(p, pattern, SearchOption.TopDirectoryOnly); }
        public static IEnumerable<string> EnumerateFiles(string p, string pattern, SearchOption s) { return System.IO.Directory.EnumerateFiles(Path.Long(p), pattern, s).Select(Path.Short); }
        public static IEnumerable<string> EnumerateFiles(string p, string pattern, EnumerationOptions o) { return Walk(p, pattern, o, 0).OfType<System.IO.FileInfo>().Select(i => Path.Short(i.FullName)); }
    }

    /// <summary>The script plays the part of the exe: webhook.txt is looked for next to it, and "Relancer en administrateur" restarts it.</summary>
    public static class AppContext { public static string BaseDirectory = "."; }

    public static class Compat
    {
        static readonly MethodInfo Clone = typeof(object).GetMethod("MemberwiseClone", BindingFlags.Instance | BindingFlags.NonPublic);
        /// <summary>First half of a C# "record with { ... }".</summary>
        public static T Copy<T>(T record) { return (T)Clone.Invoke(record, null); }

        public static bool Contains(this string s, string v, StringComparison c) { return s.IndexOf(v, c) >= 0; }
        public static bool Contains(this string s, char c) { return s.IndexOf(c) >= 0; }
        public static bool StartsWith(this string s, char c) { return s.Length > 0 && s[0] == c; }
        public static string[] Split(this string s, char c, StringSplitOptions o)
        {
            var r = s.Split(c).AsEnumerable();
            if (((int)o & 2) != 0) r = r.Select(x => x.Trim());
            if (((int)o & 1) != 0) r = r.Where(x => x.Length > 0);
            return r.ToArray();
        }
        public static bool TryAdd<K, V>(this Dictionary<K, V> d, K k, V v) { if (d.ContainsKey(k)) return false; d.Add(k, v); return true; }
        public static bool Remove<K, V>(this Dictionary<K, V> d, K k, out V v) { return d.TryGetValue(k, out v) && d.Remove(k); }
        public static V GetValueOrDefault<K, V>(this Dictionary<K, V> d, K k) { V v; d.TryGetValue(k, out v); return v; }
        public static V GetValueOrDefault<K, V>(this Dictionary<K, V> d, K k, V other) { V v; return d.TryGetValue(k, out v) ? v : other; }
        public static void Deconstruct<K, V>(this KeyValuePair<K, V> p, out K k, out V v) { k = p.Key; v = p.Value; }
        public static T MaxBy<T, K>(this IEnumerable<T> s, Func<T, K> f) { return s.Aggregate((a, b) => Comparer<K>.Default.Compare(f(b), f(a)) > 0 ? b : a); }
        public static IEnumerable<T[]> Chunk<T>(this IEnumerable<T> s, int n) { return s.Select((x, i) => new { x, i }).GroupBy(p => p.i / n, p => p.x).Select(g => g.ToArray()); }
        public static IEnumerable<R> Select<R>(this MatchCollection m, Func<Match, R> f) { return m.Cast<Match>().Select(f); }
        public static int Read(this Stream s, byte[] b) { return s.Read(b, 0, b.Length); }
        public static void Write(this Stream s, byte[] b) { s.Write(b, 0, b.Length); }
        public static HttpResponseMessage Send(this HttpClient h, HttpRequestMessage r) { return h.SendAsync(r).GetAwaiter().GetResult(); }
        public static Stream ReadAsStream(this HttpContent c) { return c.ReadAsStreamAsync().GetAwaiter().GetResult(); }
        public static Task<string> ReadAsStringAsync(this HttpContent c, CancellationToken t) { return c.ReadAsStringAsync(); }
        public static Span<T> AsSpan<T>(this T[] a, int o, int n) { return new Span<T>(a, o, n); }

        [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl)] static extern unsafe byte* memchr(byte* p, int c, UIntPtr n);

        /// <summary>First place of p in s, -1 if absent. memchr skips to each candidate first byte at full memory speed.</summary>
        public static unsafe int IndexOf(this Span<byte> s, byte[] p)
        {
            int n = s.N - p.Length;
            if (n < 0) return -1;
            fixed (byte* a = &s.A[s.O]) fixed (byte* w = p)
            {
                byte* c = a, last = a + n;
                while (c <= last && (c = memchr(c, w[0], (UIntPtr)(ulong)(last - c + 1))) != null)
                {
                    int i = 1; while (i < p.Length && c[i] == w[i]) i++;
                    if (i == p.Length) return (int)(c - a);
                    c++;
                }
                return -1;
            }
        }
    }
}
