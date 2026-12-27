using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>
/// Looks for known cheat clients / banned mods in mods/, versions/ of every game dir and in extra folders (Downloads, Desktop).
/// Matches by sha256 (strongest), by class paths inside jars/zips (strong), by file name (weak: severity lowered by one).
/// </summary>
public sealed class SignaturesModule(Signatures sigs, IEnumerable<string>? extraDirs = null) : IScanModule
{
    public string Name => "Cheat signatures";
    static readonly string[] Ext = { ".jar", ".zip", ".exe", ".dll", ".rar", ".7z", ".disabled", ".off" };
    static readonly EnumerationOptions Rec = new() { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var game = ctx.GameDirs.SelectMany(g => new[] { Path.Combine(g.Path, "mods"), Path.Combine(g.Path, "versions") }).Select(r => (r, extra: false));
        var roots = game.Concat((extraDirs ?? []).Select(r => (r, extra: true)));
        foreach (var (root, isExtra) in roots.Where(x => Directory.Exists(x.r)))
        {
            // version folders are named after the client ("versions/Wurst-1.21"): check dir names too
            foreach (var d in Safe(() => Directory.EnumerateDirectories(root, "*", Rec)))
                if (Match(d, null, null) is { } m && seen.Add(d)) yield return Make(m, d, Directory.GetLastWriteTime(d), null);
            foreach (var f in Safe(() => Directory.EnumerateFiles(root, "*", Rec)).Where(f => Ext.Contains(Path.GetExtension(f).ToLowerInvariant())))
                if (seen.Add(f) && Inspect(f, isExtra) is { } finding) yield return finding;
        }
    }

    Finding? Inspect(string file, bool listUnknownJar)
    {
        var jar = Path.GetExtension(file).ToLowerInvariant() is ".jar" or ".zip" or ".disabled" or ".off" ? ListEntries(file) : null;
        var m = Match(file, jar, null);
        if (m is null && sigs.Entries.Any(e => e.Sha256 is { Length: > 0 })) m = Match(file, jar, Sha(file));
        // Downloads/Desktop/Temp: every .jar is listed, known or not (a loader or injector dropped there must not pass just because it is unknown).
        if (m is null) return listUnknownJar && !ModrinthApp.Owns(file) && file.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)
            ? new Finding(Name, Severity.Info, ".jar not in signature list (Downloads/Desktop/Temp)", $"{file} — {Size(file)} — sha256 {Sha(file)}", File.GetLastWriteTime(file), "jar")
            : null;
        return Make(m.Value, file, File.GetLastWriteTime(file), Sha(file));
    }

    (SigEntry Entry, Severity Sev, string Why)? Match(string path, string[]? entries, string? sha)
    {
        (SigEntry, Severity, string)? best = null;
        void Take(SigEntry e, Severity s, string why) { if (best is null || s > best.Value.Item2) best = (e, s, why); }
        var name = Path.GetFileNameWithoutExtension(path).ToLowerInvariant();
        foreach (var e in sigs.Entries)
        {
            if (sha is not null && e.Sha256?.Contains(sha, StringComparer.OrdinalIgnoreCase) == true) Take(e, e.Severity, "exact file hash");
            foreach (var p in e.Packages ?? [])
                if (entries?.Any(x => x.Contains(p, StringComparison.OrdinalIgnoreCase)) == true) { Take(e, e.Severity, $"jar contains \"{p}\""); break; }
            if (Signatures.NameHit(e, name) is { } n) Take(e, Signatures.Weak(e.Severity), $"file name contains \"{n}\"");
        }
        return best;
    }

    Finding Make((SigEntry Entry, Severity Sev, string Why) m, string path, DateTime time, string? sha) =>
        new(Name, m.Sev, $"{m.Entry.Name} ({m.Entry.Category})", $"{path} — {m.Why}{(sha is null ? "" : $" — sha256 {sha}")}", new DateTimeOffset(time));

    static string[]? ListEntries(string file)
    {
        try { using var z = ZipFile.OpenRead(file); return z.Entries.Select(e => e.FullName).ToArray(); } catch { return null; }
    }

    internal static string? Sha(string file)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        catch { return null; }
    }

    // A file deleted while the scan runs is still reported and must not end the module.
    internal static string Size(string file)
    {
        try { return $"{new FileInfo(file).Length / 1024} KB"; } catch { return "unreadable or DELETED during the scan"; }
    }

    static IEnumerable<string> Safe(Func<IEnumerable<string>> f) { try { return f().ToList(); } catch { return []; } }
}
