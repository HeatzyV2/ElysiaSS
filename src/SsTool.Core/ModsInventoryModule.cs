using System.IO.Compression;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>
/// Lists EVERY mod of EVERY instance, known or not,
/// so a cheat missing from signatures.json is still in front of the staff's eyes.
/// </summary>
public sealed class ModsInventoryModule(Func<IEnumerable<Finding>> serverFindings) : IScanModule
{
    public string Name => "Mods of every instance";
    static readonly EnumerationOptions Rec = new() { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };

    // shortcut: first regex match per key, a nested "id"/"version" could be shown instead of the mod's own; upgrade to a JSON/TOML parser if it misleads.
    static string? Grab(string text, string pattern) => Regex.Match(text, pattern) is { Success: true } m ? m.Groups[1].Value : null;

    static readonly Regex CheatWords = new(@"(?<!anti[ -]?)\b(cheat(s|ing)?|hack(s|ed|ing)?|dup(e|es|ing)|kill ?aura|auto ?clicker|aim ?(bot|assist)|trigger ?bot|x-?ray|bypass(es)?|ghost client|reach hack|packet (toolkit|manipulation)|crystal ?aura|scaffold|flight hack)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    static string? Description(string jar)
    {
        try
        {
            using var z = ZipFile.OpenRead(jar);
            foreach (var n in new[] { "fabric.mod.json", "quilt.mod.json", "META-INF/neoforge.mods.toml", "META-INF/mods.toml" })
            {
                if (z.GetEntry(n) is not { } e) continue;
                using var r = new StreamReader(e.Open()); var t = r.ReadToEnd();
                return Grab(t, "\"description\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"") ?? Grab(t, "description\\s*=\\s*(?:\"\"\"|\")([\\s\\S]*?)(?:\"\"\"|\")");
            }
        }
        catch { }
        return null;
    }

    static bool IsZip(string f)
    {
        try { using var fs = File.OpenRead(f); return fs.ReadByte() == 'P' && fs.ReadByte() == 'K'; } catch { return false; }
    }

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        // EVERY instance, joined or not: a cheat can sit in an instance that never touched the server log.
        var joined = serverFindings().Where(f => f.Kind is "connection" or "server-list").Select(f => f.Evidence).ToList();
        foreach (var g in ctx.GameDirs)
        {
            var tag = joined.Any(e => e.StartsWith(g.Path + "\\", StringComparison.OrdinalIgnoreCase)) ? " [joined elysiasmp]" : "";
            var dir = Path.Combine(g.Path, "mods");
            var files = new List<string>();
            try
            {
                // Any extension: a renamed jar (.txt, .dat, none) is a mod too if it is a zip with mod metadata.
                if (Directory.Exists(dir))
                    files = Directory.EnumerateFiles(dir, "*", Rec).Where(f => f.Contains(".jar", StringComparison.OrdinalIgnoreCase) || (IsZip(f) && Meta(f).Loader is not null)).ToList();
            }
            catch { }
            yield return new Finding(Name, Severity.Info, $"{g.Launcher}: {files.Count} mod(s) in this instance{tag}", g.Path);
            foreach (var f in files.OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
            {
                var (loader, id, name, version) = Meta(f);
                var isJar = f.EndsWith(".jar", StringComparison.OrdinalIgnoreCase);
                var disabled = isJar ? "" : f.EndsWith(".disabled") || f.EndsWith(".off") ? " [DISABLED]" : $" [DISGUISED as {Path.GetExtension(f)}]";
                var title = loader is null ? $"Mod without metadata: {Path.GetFileName(f)}{disabled}" : $"Mod: {name ?? id} {version} [{id}] ({loader}){disabled}";
                var sev = disabled.StartsWith(" [DISGUISED") ? Severity.Medium : Severity.Info;
                // A client no signature knows (home-made, renamed, new) often gives itself away in its own description.
                if (Description(f) is { } desc && CheatWords.Match(desc) is { Success: true } w)
                {
                    yield return new Finding(Name, Severity.Medium, $"Mod describes itself like a cheat: {name ?? id}", $"{f} — \"{(desc.Length > 160 ? desc[..160] + "…" : desc)}\" (matched \"{w.Value}\")", File.GetLastWriteTime(f), "mod");
                }
                yield return new Finding(Name, sev, title, $"{f} — {new FileInfo(f).Length / 1024} KB — sha256 {SignaturesModule.Sha(f)}{tag}", File.GetLastWriteTime(f), "mod");
                foreach (var nested in Nested(f)) yield return new Finding(Name, Severity.Info, $"Mod bundled inside {Path.GetFileName(f)}: {nested}", f, null, "mod");
            }

            // Fabric keeps a copy of every mod it has loaded: a jar deleted from mods/ can still be here.
            var present = files.Select(f => Path.GetFileNameWithoutExtension(f).ToLowerInvariant()).ToList();
            foreach (var cache in new[] { "processedMods", "remappedJars" })
            {
                var cdir = Path.Combine(g.Path, ".fabric", cache);
                IEnumerable<string> cached;
                try { cached = Directory.Exists(cdir) ? Directory.EnumerateFiles(cdir, "*", SearchOption.AllDirectories).ToList() : []; } catch { continue; }
                foreach (var c in cached)
                {
                    var n = Path.GetFileNameWithoutExtension(c).ToLowerInvariant();
                    var stem = n.Contains('_') ? n[..n.LastIndexOf('_')] : n;
                    if (present.Any(p => p.Contains(stem) || stem.Contains(p))) continue;
                    yield return new Finding(Name, Severity.Info, $"Mod remembered by Fabric but no longer in mods/: {Path.GetFileName(c)}", $"{c} — possibly a deleted mod ({g.Launcher})", File.GetLastWriteTime(c), "mod");
                }
            }
        }
    }

    /// <summary>Jar-in-jar entries that are not Fabric API modules (those are bundled by the hundred and are noise).</summary>
    static IEnumerable<string> Nested(string jar)
    {
        var names = new List<string>();
        try
        {
            using var z = ZipFile.OpenRead(jar);
            foreach (var e in z.Entries)
                if (e.FullName.StartsWith("META-INF/jars/", StringComparison.OrdinalIgnoreCase) && e.Name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)
                    && !e.Name.StartsWith("fabric-", StringComparison.OrdinalIgnoreCase)) names.Add(e.Name);
        }
        catch { }
        return names;
    }

    internal static (string? Loader, string? Id, string? Name, string? Version) Meta(string jar)
    {
        try
        {
            using var z = ZipFile.OpenRead(jar);
            string? Read(string n) { var e = z.GetEntry(n); if (e is null) return null; using var r = new StreamReader(e.Open()); return r.ReadToEnd(); }
            if (Read("fabric.mod.json") is { } fab) return ("Fabric", Grab(fab, "\"id\"\\s*:\\s*\"([^\"]+)\""), Grab(fab, "\"name\"\\s*:\\s*\"([^\"]+)\""), Grab(fab, "\"version\"\\s*:\\s*\"([^\"]+)\""));
            if (Read("quilt.mod.json") is { } q) return ("Quilt", Grab(q, "\"id\"\\s*:\\s*\"([^\"]+)\""), Grab(q, "\"name\"\\s*:\\s*\"([^\"]+)\""), Grab(q, "\"version\"\\s*:\\s*\"([^\"]+)\""));
            var toml = Read("META-INF/neoforge.mods.toml") ?? Read("META-INF/mods.toml");
            if (toml is not null) return ("Forge/NeoForge", Grab(toml, "modId\\s*=\\s*\"([^\"]+)\""), Grab(toml, "displayName\\s*=\\s*\"([^\"]+)\""), Grab(toml, "(?m)^\\s*version\\s*=\\s*\"([^\"]+)\""));
            if (Read("mcmod.info") is { } old) return ("Forge (legacy)", Grab(old, "\"modid\"\\s*:\\s*\"([^\"]+)\""), Grab(old, "\"name\"\\s*:\\s*\"([^\"]+)\""), Grab(old, "\"version\"\\s*:\\s*\"([^\"]+)\""));
        }
        catch { /* unreadable / locked / not a zip: reported as "without metadata" */ }
        return default;
    }
}
