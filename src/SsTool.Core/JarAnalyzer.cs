using System.IO.Compression;
using System.Text.Json;

namespace SsTool.Core;

public sealed record JarReport(string FileName, string? Sha256, long Size, string? Loader, string? Id, string? Name, string? Version,
    Dictionary<string, string> Manifest, List<string> NativeLibs, List<string> NestedJars, List<(string Package, int Classes)> Packages,
    int ClassCount, bool Obfuscated, string SuggestedJson, List<string> Notes);

/// <summary>
/// Reads a suspected cheat jar (never runs it, never extracts it) and proposes a signatures.json entry: sha256, package names, manifest agents, native libraries.
/// Meant to be run by the staff on a sample, in a virtual machine.
/// </summary>
public static class JarAnalyzer
{
    // Libraries bundled inside many jars: not useful to recognise a specific client.
    static readonly string[] Libs = { "org/objectweb/", "kotlin/", "kotlinx/", "com/google/", "org/apache/", "org/lwjgl/", "javax/", "io/netty/", "com/sun/", "org/json/",
        "okhttp3/", "okio/", "com/fasterxml/", "net/minecraft/", "org/spongepowered/", "net/fabricmc/", "net/minecraftforge/", "org/slf4j/", "org/jetbrains/", "it/unimi/",
        "org/bouncycastle/", "org/intellij/", "META-INF/", "org/yaml/", "org/joml/", "com/mojang/", "net/neoforged/", "org/jline/", "org/w3c/", "org/xml/" };
    static readonly string[] ManifestKeys = { "Main-Class", "Premain-Class", "Agent-Class", "Launcher-Agent-Class", "Can-Redefine-Classes", "Can-Retransform-Classes",
        "Can-Set-Native-Method-Prefix", "Add-Opens", "Implementation-Title", "Implementation-Version" };

    public static JarReport Analyze(string path)
    {
        var info = new FileInfo(path);
        using var z = ZipFile.OpenRead(path);
        var entries = z.Entries.Select(e => e.FullName).ToList();

        var manifest = new Dictionary<string, string>();
        if (z.GetEntry("META-INF/MANIFEST.MF") is { } mf && mf.Length < 1_000_000)
        {
            using var r = new StreamReader(mf.Open());
            foreach (var line in r.ReadToEnd().Split('\n'))
                if (line.IndexOf(':') is var i and > 0 && ManifestKeys.Contains(line[..i].Trim(), StringComparer.OrdinalIgnoreCase)) manifest[line[..i].Trim()] = line[(i + 1)..].Trim();
        }

        var classes = entries.Where(e => e.EndsWith(".class") && !e.StartsWith("META-INF/")).ToList();
        var own = classes.Where(c => !Libs.Any(l => c.StartsWith(l, StringComparison.OrdinalIgnoreCase))).ToList();
        string Prefix(string c) { var seg = c.Split('/')[..^1]; return string.Join('/', seg.Take(3)); }
        var packages = own.Where(c => c.Contains('/')).GroupBy(Prefix).Select(g => (Package: g.Key, Classes: g.Count()))
            .Where(g => g.Classes >= Math.Max(3, own.Count / 10)).OrderByDescending(g => g.Classes).Take(5).ToList();

        var names = classes.Select(c => c[(c.LastIndexOf('/') + 1)..^6]).Where(n => !n.Contains('$')).ToList();
        bool obfuscated = names.Count >= 10 && names.Count(n => n.Length <= 2) * 2 >= names.Count;

        var (loader, id, name, version) = ModsInventoryModule.Meta(path);
        var native = entries.Where(e => new[] { ".dll", ".so", ".dylib", ".jnilib" }.Any(x => e.EndsWith(x, StringComparison.OrdinalIgnoreCase))).ToList();
        var nested = entries.Where(e => e.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)).ToList();
        var sha = SignaturesModule.Sha(path);

        var notes = new List<string>();
        if (manifest.ContainsKey("Premain-Class") || manifest.ContainsKey("Agent-Class") || manifest.ContainsKey("Launcher-Agent-Class"))
            notes.Add("Java agent in the manifest: this jar can run inside another JVM (attach/injection).");
        if (manifest.TryGetValue("Can-Redefine-Classes", out var c) && c.Equals("true", StringComparison.OrdinalIgnoreCase)) notes.Add("Can-Redefine-Classes: true (it can rewrite classes of the game while it runs).");
        if (native.Count > 0) notes.Add($"Contains {native.Count} native librar{(native.Count == 1 ? "y" : "ies")}: JNI / injection candidate.");
        if (nested.Count > 0) notes.Add($"Contains {nested.Count} nested jar(s): analyse them too.");
        if (obfuscated) notes.Add("Obfuscated (most class names are 1-2 letters): package names will not recognise it. Rely on the sha256 of each version, and on strings found in the game's memory while it runs.");
        if (loader is null && manifest.Count == 0) notes.Add("No mod metadata and no useful manifest.");

        var stem = Path.GetFileNameWithoutExtension(path).ToLowerInvariant();
        var json = JsonSerializer.Serialize(new
        {
            name = name ?? id ?? Path.GetFileNameWithoutExtension(path),
            category = "Cheat client",
            severity = "High",
            fileNames = stem.Length >= 5 ? new[] { stem } : Array.Empty<string>(),
            packages = obfuscated ? Array.Empty<string>() : packages.Select(p => p.Package).ToArray(),
            sha256 = sha is null ? Array.Empty<string>() : new[] { sha },
        }, new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });

        return new JarReport(info.Name, sha, info.Length, loader, id, name, version, manifest, native, nested, packages, classes.Count, obfuscated, json, notes);
    }

    public static string Describe(JarReport r)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"{r.FileName}  ({r.Size / 1024} KB, {r.ClassCount} classes)");
        sb.AppendLine($"sha256: {r.Sha256}");
        if (r.Loader is not null) sb.AppendLine($"metadata: {r.Name ?? r.Id} {r.Version} [{r.Id}] ({r.Loader})");
        foreach (var kv in r.Manifest) sb.AppendLine($"manifest {kv.Key}: {kv.Value}");
        foreach (var p in r.Packages) sb.AppendLine($"package {p.Package}  ({p.Classes} classes)");
        foreach (var n in r.NativeLibs) sb.AppendLine($"native: {n}");
        sb.AppendLine(); foreach (var n in r.Notes) sb.AppendLine("! " + n);
        sb.AppendLine("\nSuggested signatures.json entry (review it before adding, remove anything too generic):\n" + r.SuggestedJson);
        return sb.ToString();
    }
}
