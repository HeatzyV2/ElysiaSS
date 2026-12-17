using System.IO.Compression;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>
/// Lists EVERY mod of the instances where the server was joined (log or servers.dat), known or not,
/// so a cheat missing from signatures.json is still in front of the staff's eyes.
/// </summary>
public sealed class ModsInventoryModule(Func<IEnumerable<Finding>> serverFindings) : IScanModule
{
    public string Name => "Mods of instances that joined the server";
    static readonly EnumerationOptions Rec = new() { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };

    // shortcut: first regex match per key, a nested "id"/"version" could be shown instead of the mod's own; upgrade to a JSON/TOML parser if it misleads.
    static string? Grab(string text, string pattern) => Regex.Match(text, pattern) is { Success: true } m ? m.Groups[1].Value : null;

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var joined = serverFindings().Where(f => f.Kind is "connection" or "server-list").Select(f => f.Evidence).ToList();
        foreach (var g in ctx.GameDirs.Where(g => joined.Any(e => e.StartsWith(g.Path + "\\", StringComparison.OrdinalIgnoreCase))))
        {
            var dir = Path.Combine(g.Path, "mods");
            var files = new List<string>();
            try
            {
                if (Directory.Exists(dir))
                    files = Directory.EnumerateFiles(dir, "*", Rec)
                        .Where(f => f.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) || (f.Contains(".jar", StringComparison.OrdinalIgnoreCase) && (f.EndsWith(".disabled") || f.EndsWith(".off")))).ToList();
            }
            catch { }
            yield return new Finding(Name, Severity.Info, $"{g.Launcher}: {files.Count} mod(s) in this instance", g.Path);
            foreach (var f in files.OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
            {
                var (loader, id, name, version) = Meta(f);
                var disabled = f.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ? "" : " [DISABLED]";
                var title = loader is null ? $"Mod without metadata: {Path.GetFileName(f)}{disabled}" : $"Mod: {name ?? id} {version} [{id}] ({loader}){disabled}";
                yield return new Finding(Name, Severity.Info, title, $"{f} — {new FileInfo(f).Length / 1024} KB — sha256 {SignaturesModule.Sha(f)}", File.GetLastWriteTime(f), "mod");
            }
        }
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
