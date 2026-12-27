// Static members of .NET 10 types that .NET Framework 4.8 lacks (C# 14 extension members, compiled to plain static calls).
using System.Security.Cryptography;
using System.Text;

namespace SsTool
{
    public static class StaticCompat
    {
        extension(Convert) { public static string ToHexString(byte[] b) => BitConverter.ToString(b).Replace("-", ""); }
        extension(SHA256) { public static byte[] HashData(Stream s) { using (var h = SHA256.Create()) return h.ComputeHash(s); } }
        extension(SHA1) { public static byte[] HashData(byte[] b) { using (var h = SHA1.Create()) return h.ComputeHash(b); } }
        extension(BitConverter) { public static int ToInt32(ReadOnlySpan<byte> s) => BitConverter.ToInt32(s.A, s.O); }
        extension(Encoding) { public static Encoding Latin1 => Encoding.GetEncoding(28591); }
        extension(StringSplitOptions) { public static StringSplitOptions TrimEntries => (StringSplitOptions)2; }
        extension(char) { public static bool IsAsciiLetter(char c) => (c | 0x20) >= 'a' && (c | 0x20) <= 'z'; }
        extension(string)
        {
            public static string Create<T>(int n, T state, SpanAction<char, T> f) { var a = new char[n]; f(new Span<char>(a, 0, n), state); return new string(a); }
            public static string Join(char c, IEnumerable<string> v) => string.Join(c.ToString(), v);
        }
        extension(Environment)
        {
            public static int ProcessId => System.Diagnostics.Process.GetCurrentProcess().Id;
            public static string ProcessPath => System.Diagnostics.Process.GetCurrentProcess().MainModule.FileName;
        }
    }
    public delegate void SpanAction<T, A>(Span<T> span, A arg);
}

namespace System.Text.RegularExpressions
{
    [AttributeUsage(AttributeTargets.Method)] sealed class GeneratedRegexAttribute(string pattern, RegexOptions options = RegexOptions.None) : Attribute
    { public string Pattern => pattern; public RegexOptions Options => options; }
}

namespace System.Runtime.CompilerServices
{
    public static class RuntimeHelpers { public static T[] GetSubArray<T>(T[] a, Range r) { int s = r.Start.GetOffset(a.Length); var b = new T[r.End.GetOffset(a.Length) - s]; Array.Copy(a, s, b, 0, b.Length); return b; } }
}
