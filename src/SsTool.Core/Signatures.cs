using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SsTool.Core;

public sealed record SigEntry(string Name, string Category, Severity Severity, string[]? FileNames, string[]? Packages, string[]? Sha256);

public sealed record Signatures(int Version, SigEntry[] Entries)
{
    /// <summary>Letter boundaries so "rise" does not match "enterprise". Returns the matching token.</summary>
    public static string? NameHit(SigEntry e, string lowerName)
    {
        foreach (var n in e.FileNames ?? [])
        {
            if (!lowerName.Contains(n, StringComparison.Ordinal)) continue; // cheap reject first: the USN journal has millions of names
            // Regex objects are cached: the static Regex.IsMatch(pattern) cache holds 15 patterns, we have more, so it recompiled every call (180 µs each).
            if (WordRx.GetOrAdd(n, t => new System.Text.RegularExpressions.Regex($"(?<![a-z]){System.Text.RegularExpressions.Regex.Escape(t)}(?![a-z])", System.Text.RegularExpressions.RegexOptions.CultureInvariant)).IsMatch(lowerName)) return n;
        }
        return null;
    }

    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, System.Text.RegularExpressions.Regex> WordRx = new();

    /// <summary>A name-only match is weak evidence: severity lowered by one (never below Low).</summary>
    public static Severity Weak(Severity s) => (Severity)Math.Max(1, (int)s - 1);

    /// <summary>Best name-only match, for forensic traces where only a path is known. Never High: a name proves nothing, anyone can use it.</summary>
    public (SigEntry Entry, Severity Sev, string Why)? MatchName(string nameNoExt, bool weak = true)
    {
        var n = nameNoExt.ToLowerInvariant();
        (SigEntry, Severity, string)? best = null;
        foreach (var e in Entries)
            if (NameHit(e, n) is { } hit && (weak ? Weak(e.Severity) : (Severity)Math.Min((int)Severity.Medium, (int)e.Severity)) is var sev && (best is null || sev > best.Value.Item2)) best = (e, sev, $"name contains \"{hit}\"");
        return best;
    }

    static readonly JsonSerializerOptions Opts = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    public static Signatures Parse(string json) => JsonSerializer.Deserialize<Signatures>(json, Opts)!;

    /// <summary>The list ships inside the exe, so what is audited on GitHub is what runs.</summary>
    public static Signatures LoadEmbedded()
    {
        var asm = Assembly.GetExecutingAssembly();
        var res = asm.GetManifestResourceNames().Single(n => n.EndsWith("signatures.json"));
        using var r = new StreamReader(asm.GetManifestResourceStream(res)!);
        return Parse(r.ReadToEnd());
    }
}
