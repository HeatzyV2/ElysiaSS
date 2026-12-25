using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>sha256 prefixes (16 hex) of published cheats: recognises the exact file whatever its name. Format: hash;name;C (client) or S (source).</summary>
public static class KnownCheats
{
    static readonly Lazy<Dictionary<string, (string Name, bool Source)>> Table = new(() =>
    {
        var asm = Assembly.GetExecutingAssembly();
        using var r = new StreamReader(asm.GetManifestResourceStream(asm.GetManifestResourceNames().Single(n => n.EndsWith("cheat-hashes.txt")))!);
        return r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split(';'))
            .Where(p => p.Length == 3).ToDictionary(p => p[0], p => (p[1], p[2] == "S"));
    });
    public static int Count => Table.Value.Count;
    public static (string Name, bool Source)? Find(string? sha256) => sha256 is { Length: >= 16 } && Table.Value.TryGetValue(sha256[..16].ToLowerInvariant(), out var v) ? v : null;

    /// <summary>Sites that distribute cheats. Matches the host itself or a subdomain, never a substring ("vape.gg" is not "myvape.ggg").</summary>
    static readonly string[] Domains = { "meteorclient.com", "wurstclient.net", "liquidbounce.net", "ccbluex.net", "vape.gg", "doomsdayclient.com", "rusherhack.org", "futureclient.net",
        "intent.store", "riseclient.com", "impactclient.net", "sigmaclient.info", "boze.dev", "aristois.net", "prestigeclient.vip" };
    public static string? Domain(string host)
    {
        host = host.TrimEnd('.').ToLowerInvariant();
        return Domains.FirstOrDefault(d => host == d || host.EndsWith("." + d));
    }
}

/// <summary>
/// Opens a jar (and the jars inside it) and judges its CODE, so a renamed, unknown or home-made cheat is seen: cheat module names in class names
/// and in string constants (which survive class-name obfuscation), client-like package layout, hidden loaders, obfuscation, Java agents. Never runs anything.
/// </summary>
public static class JarInspector
{
    public sealed class Facts
    {
        public int Classes, ShortNames, OddNames, Structure, DoomsdayBlobs;
        public long Opaque;
        public bool Defines;
        /// <summary>The Doomsday loader: a Java agent whose real code is encrypted in net/java/a, b, c... (seen in a sample from doomsdayclient.com, whatever the file name).</summary>
        public string? Known => Agent && DoomsdayBlobs >= 3 ? "Doomsday" : null;
        public bool Agent, Plugin, Mod, Loader, ImGui, Truncated, Encrypted;
        public readonly SortedSet<string> ClassModules = new(StringComparer.Ordinal), TextModules = new(StringComparer.Ordinal), LoaderClasses = new(StringComparer.Ordinal);
    }

    const long MaxInflated = 80L << 20; // per jar: enough for every real client, stops a zip bomb
    const string Names = "kill[ _-]?aura|trigger[ _-]?bot|aim[ _-]?assist|aim[ _-]?bot|auto[ _-]?clicker|crystal[ _-]?aura|auto[ _-]?crystal|anchor[ _-]?aura|auto[ _-]?anchor|auto[ _-]?hit[ _-]?crystal|auto[ _-]?double[ _-]?hand|hover[ _-]?totem|auto[ _-]?inventory[ _-]?totem|auto[ _-]?totem|legit[ _-]?totem|shield[ _-]?disabler|auto[ _-]?mace|elytra[ _-]?fly|anti[ _-]?knockback|bed[ _-]?aura|surround[ _-]?break|self[ _-]?destruct|chest[ _-]?stealer|no[ _-]?fall|nuker|scaffold|auto[ _-]?pot|auto[ _-]?web|player[ _-]?esp|storage[ _-]?esp|chest[ _-]?esp|hole[ _-]?esp";
    static readonly Regex Text = new($"(?:{Names})(?![a-z])", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex ClassName = new($"^(?:{Names}|reach|velocity|flight|criticals|tracers|x-?ray)(?:module|hack|feature|mod)?$", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);
    static readonly Regex Layout = new(@"/(?:modules?|hacks?|features?|cheats?)/(?:impl/)?(?:combat|movement|ghost|crystal|exploit|blatant)/", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex LoaderName = new(@"^(PayloadLoader|PayloadUpdater|PayloadCache|PayloadDownloader|MemoryFs|MemoryFileSystem|MemoryClassLoader|InMemoryClassLoader|InMemoryJar\w*|RemoteLoader|RemoteClassLoader|Stage2\w*)$", RegexOptions.Compiled);
    static string Norm(string s) => s.ToLowerInvariant().Replace(" ", "").Replace("_", "").Replace("-", "");

    public static Facts? Read(string file)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var z = new ZipArchive(fs, ZipArchiveMode.Read);
            var f = new Facts(); long left = MaxInflated;
            Walk(z, f, 0, ref left);
            return f;
        }
        catch { return null; }
    }

    static byte[]? Bytes(ZipArchiveEntry e, ref long left)
    {
        if (left <= 0) return null;
        using var s = e.Open(); using var ms = new MemoryStream();
        var buf = new byte[81920]; int n;
        while ((n = s.Read(buf)) > 0) { ms.Write(buf, 0, n); if ((left -= n) <= 0) return null; } // counts real bytes: the size in the header can lie
        return ms.ToArray();
    }

    static void Walk(ZipArchive z, Facts f, int depth, ref long left)
    {
        foreach (var e in z.Entries)
        {
            var n = e.FullName.TrimEnd('/'); // "Foo.class/" hides a class from most tools, the JVM still loads it
            try
            {
                if (n.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                {
                    f.Classes++;
                    var simple = n[(n.LastIndexOf('/') + 1)..^6].Split('$')[0];
                    if (simple.Length <= 2 || simple.All(c => "Il1".Contains(c)) || simple.All(c => "Oo0".Contains(c))) f.ShortNames++;
                    if (n.Any(c => c < 0x20 || c > 0x7E)) f.OddNames++;
                    if (ClassName.IsMatch(simple)) f.ClassModules.Add(Regex.Replace(Norm(simple), "(module|hack|feature|mod)$", ""));
                    if (LoaderName.IsMatch(simple)) f.LoaderClasses.Add(simple);
                    if (Layout.IsMatch("/" + n)) f.Structure++;
                    if (Bytes(e, ref left) is not { } b) { f.Truncated = true; continue; }
                    var t = Encoding.Latin1.GetString(b);
                    // The letter before is checked here, not by a lookbehind: that keeps the regex's fast vectorised search.
                    foreach (Match m in Text.Matches(t)) if (m.Index == 0 || !char.IsAsciiLetter(t[m.Index - 1])) f.TextModules.Add(Norm(m.Value));
                    // Downloads bytes AND defines classes from them in the same class: a loader whose real code is not in this jar.
                    if (t.Contains("defineClass", StringComparison.Ordinal)) f.Defines = true;
                    if (t.Contains("defineClass", StringComparison.Ordinal) && (t.Contains("java/net/URL", StringComparison.Ordinal) || t.Contains("java/net/http/HttpClient", StringComparison.Ordinal))) f.Loader = true;
                }
                else if (n.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                {
                    if (n.Contains("imgui", StringComparison.OrdinalIgnoreCase)) f.ImGui = true;
                    if (depth >= 3) continue;
                    if (Bytes(e, ref left) is not { } b) { f.Truncated = true; continue; }
                    using var sub = new ZipArchive(new MemoryStream(b), ZipArchiveMode.Read);
                    Walk(sub, f, depth + 1, ref left);
                }
                else if (e.Length > 0 && !n.StartsWith("META-INF/") && !n[(n.LastIndexOf('/') + 1)..].Contains('.'))
                {
                    f.Opaque += e.Length;
                    if (Regex.IsMatch(n, "^net/java/[a-z]$")) f.DoomsdayBlobs++;
                }
                else if (depth == 0 && n is "plugin.yml" or "paper-plugin.yml" or "bungee.yml" or "velocity-plugin.json") f.Plugin = true;
                else if (depth == 0 && n is "fabric.mod.json" or "quilt.mod.json" or "META-INF/mods.toml" or "META-INF/neoforge.mods.toml" or "mcmod.info") f.Mod = true;
                else if (depth == 0 && n == "META-INF/MANIFEST.MF" && Bytes(e, ref left) is { } mf)
                    f.Agent = Regex.IsMatch(Encoding.UTF8.GetString(mf), @"(?im)^(Premain-Class|Agent-Class|Launcher-Agent-Class):");
            }
            catch (InvalidDataException) { f.Encrypted = true; } // broken or password-protected entry
        }
    }

    /// <summary>Null = nothing cheat-like. Never High: clues in the code of an unknown file are for a human to check, only an identified cheat is called one.</summary>
    public static (Severity Sev, string Why)? Judge(Facts f)
    {
        // A server plugin (anti-cheats name their checks KillAura, Reach...) never runs in the client.
        if (f.Plugin && !f.Mod) return null;
        var why = new List<string>(); int points = 0;
        var all = f.ClassModules.Union(f.TextModules).ToList();
        if (all.Count >= 6) { points += 4; why.Add($"{all.Count} module names cheats use: {string.Join(", ", all.Take(12))}"); }
        else if (all.Count >= 3) { points += all.Count >= 5 ? 3 : 2; why.Add($"module names cheats use: {string.Join(", ", all)}"); }
        // The layout alone proves nothing: ViaFabricPlus sorts its settings under features/movement.
        if (f.Structure >= 5 && all.Count > 0) { points += 1; why.Add($"classes sorted like in a client ({f.Structure} classes under modules/combat, movement, ghost...)"); }
        if (f.LoaderClasses.Count > 0) { points += 2; why.Add($"hidden loader classes: {string.Join(", ", f.LoaderClasses)}"); }
        bool obf = f.Classes >= 20 && f.ShortNames * 10 >= f.Classes * 6;
        if (f.Loader && (obf || f.Classes < 40)) { points += 2; why.Add("downloads code and loads it in memory: the real client may not be in this file"); }
        if (f.Defines && f.Classes < 40 && f.Opaque > 100_000) { points += 3; why.Add($"{f.Opaque / 1024} KB of data without a file type next to only {f.Classes} classes that load code: the real program is probably encrypted inside"); }
        if (f.OddNames > 0 && f.OddNames * 5 >= f.Classes) { points += 1; why.Add($"{f.OddNames} class names with invisible/odd characters"); }
        if (f.Encrypted && f.Classes > 0) { points += 1; why.Add("contains unreadable or protected entries"); }
        if (f.Agent && !f.Mod && points > 0) { points += 1; why.Add("Java agent (made to be injected)"); }
        if (obf) { points += 1; why.Add($"obfuscated ({100 * f.ShortNames / f.Classes}% of class names)"); }
        if (f.ImGui && points > 0) { points += 1; why.Add("bundles ImGui (overlay menu)"); }
        return points >= 3 || f.LoaderClasses.Count > 0 ? (Severity.Medium, string.Join("; ", why)) : points == 2 && all.Count > 0 ? (Severity.Low, string.Join("; ", why)) : points >= 2 ? (Severity.Medium, string.Join("; ", why)) : points == 1 && obf ? (f.Mod ? Severity.Medium : Severity.Low, string.Join("; ", why) + ": its code cannot be judged automatically, ask the player what it is and have it inspected") : null;
    }
}

/// <summary>Where a file was downloaded from: Windows stores it in the Zone.Identifier stream. Only the host is kept (a full URL can carry private tokens).</summary>
public static class Origin
{
    public static List<string> Hosts(string file)
    {
        try { return Parse(File.ReadAllText(file + ":Zone.Identifier")); } catch { return []; }
    }
    public static List<string> Parse(string text) => Regex.Matches(text, @"(?im)^(?:HostUrl|ReferrerUrl)=(\S+)").Select(m => Uri.TryCreate(m.Groups[1].Value, UriKind.Absolute, out var u) ? u.Host : "").Where(h => h.Length > 0).Distinct().ToList();
}

/// <summary>Opens every jar/zip (whatever its extension) of every instance, Downloads, Desktop, Documents, Temp and removable drives, plus the jars named on Java command lines.</summary>
public sealed class CheatContentModule(IEnumerable<string> extraDirs, Func<IReadOnlySet<string>> onModrinth, TimeSpan? budget = null) : IScanModule
{
    public string Name => "File content analysis";
    static readonly System.IO.EnumerationOptions Rec = new() { RecurseSubdirectories = true, MaxRecursionDepth = 5, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
    static readonly HashSet<string> Hashable = new(StringComparer.OrdinalIgnoreCase) { ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".disabled", ".off", ".tmp", ".old", ".bak" };
    static readonly HashSet<string> Documents = new(StringComparer.OrdinalIgnoreCase) { ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub", ".apk", ".xpi", ".crx", ".nupkg", ".vsix", ".whl" };
    const long MaxFile = 250L << 20;
    readonly ConcurrentDictionary<string, ((Severity Sev, string Why)? Verdict, bool Partly, string? Known)> verdicts = new();

    static bool IsZip(string f)
    {
        try { using var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); return s.ReadByte() == 'P' && s.ReadByte() == 'K' && s.ReadByte() == 3 && s.ReadByte() == 4; } catch { return false; }
    }

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var files = new Dictionary<string, (FileInfo Info, int Rank)>(StringComparer.OrdinalIgnoreCase); int rank = 0; // game files first, then Downloads/Desktop/Temp/USB, Documents last
        // Renamed files (.txt, .dat...) are read after the real jars and programs of the same place; under 2 KB nothing useful fits.
        void AddInfo(FileInfo i) { try { var jar = Hashable.Contains(i.Extension); if (i.Length < MaxFile && i.Length > (jar ? 0 : 2048) && !Documents.Contains(i.Extension)) files.TryAdd(i.FullName, (i, rank + (jar ? 0 : 3))); } catch { } }
        void Add(string f) { try { var i = new FileInfo(f); if (i.Exists) AddInfo(i); } catch { } }
        void AddDir(string d) { try { if (Directory.Exists(d)) foreach (var f in new DirectoryInfo(d).EnumerateFiles("*", Rec)) AddInfo(f); } catch { } }
        foreach (var f in JavaCommandLines().SelectMany(JarsIn)) { Add(f); if (Directory.Exists(f)) AddDir(f); }
        foreach (var g in ctx.GameDirs)
        {
            AddDir(Path.Combine(g.Path, "versions"));
            // mods, but also mods-backup, "mods old", coremods... where a cheat waits to be moved back
            try { foreach (var d in Directory.EnumerateDirectories(g.Path)) if (Path.GetFileName(d).Contains("mods", StringComparison.OrdinalIgnoreCase)) AddDir(d); } catch { }
            try { foreach (var f in Directory.EnumerateFiles(g.Path)) Add(f); } catch { }
        }
        rank = 1;
        foreach (var d in extraDirs.Concat(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Select(d => d.RootDirectory.FullName)).Distinct(StringComparer.OrdinalIgnoreCase)) AddDir(d);
        rank = 2; AddDir(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));

        var known = onModrinth(); var limit = budget ?? TimeSpan.FromSeconds(90);
        var found = new ConcurrentBag<Finding>(); int read = 0, skipped = 0, jarsSkipped = 0; var sw = Stopwatch.StartNew();
        // Then newest first: if the time cap hits, only old files of the last folders are missed.
        Parallel.ForEach(Partitioner.Create(files.Values.OrderBy(i => i.Rank).ThenByDescending(i => i.Info.LastWriteTimeUtc).Select(i => i.Info), EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount / 2) }, i =>
        {
            if (sw.Elapsed > limit) { Interlocked.Increment(ref skipped); if (Hashable.Contains(i.Extension)) Interlocked.Increment(ref jarsSkipped); return; }
            try
            {
                var zip = IsZip(i.FullName);
                if (!zip && !Hashable.Contains(i.Extension)) return;
                Interlocked.Increment(ref read);
                foreach (var f in Check(i, zip, known)) found.Add(f);
            }
            catch { }
        });
        foreach (var f in found.OrderByDescending(f => f.Severity).ThenByDescending(f => f.Time)) yield return f;
        yield return new Finding(Name, jarsSkipped > 0 ? Severity.Low : Severity.Info, "File content analysis done", $"{read} file(s) opened and compared with {KnownCheats.Count} known cheat fingerprints{(skipped > 0 ? $" — TIME LIMIT: {jarsSkipped} jar/program(s) and {skipped - jarsSkipped} other file(s) not read, the oldest of Documents and Downloads first" : "")}");
    }

    IEnumerable<Finding> Check(FileInfo i, bool zip, IReadOnlySet<string> known)
    {
        var path = i.FullName; var sha = SignaturesModule.Sha(path); var time = new DateTimeOffset(i.LastWriteTime);
        var hosts = Origin.Hosts(path); var from = hosts.Count > 0 ? $" — downloaded from {string.Join(", ", hosts)}" : "";
        if (KnownCheats.Find(sha) is { } k)
        {
            yield return new Finding(Name, k.Source ? Severity.Medium : Severity.High, $"KNOWN CHEAT{(k.Source ? " (source code)" : "")}: {k.Name}", $"{path} — exact file recognised by its fingerprint, whatever its name{from}", time, "trace");
            yield break;
        }
        if (hosts.Select(KnownCheats.Domain).FirstOrDefault(d => d is not null) is { } site)
            yield return new Finding(Name, Severity.Medium, $"À vérifier : fichier venant d'un site de client : {i.Name}", $"{path} — {site}", time, "trace");
        if (!zip) yield break;
        // The same file in ten folders is opened once.
        var (judged, partly, client) = verdicts.GetOrAdd(sha ?? path, _ => JarInspector.Read(path) is { } x ? (JarInspector.Judge(x), x.Truncated, x.Known) : (null, false, null));
        if (client is not null)
        {
            yield return new Finding(Name, Severity.High, $"KNOWN CHEAT: {client}", $"{path} — recognised by its loader structure, whatever its name{from}", time, "trace");
            yield break;
        }
        if (judged is not { } v) yield break;
        if (ModrinthApp.Owns(path) && !v.Why.Contains("module names")) yield break;
        // On CurseForge many normal mods are obfuscated.
        if (v.Why.StartsWith("obfuscated") && hosts.Any(h => h.EndsWith("curseforge.com") || h.EndsWith("forgecdn.net"))) v.Sev = Severity.Low;
        // Reviewed and published on Modrinth: names in the code are not enough there.
        if (known.Contains(path)) yield return new Finding(Name, Severity.Info, $"Publié sur Modrinth, noms de modules dans le code : {i.Name}", $"{path} — {v.Why}", time, "mod");
        else yield return new Finding(Name, v.Sev, $"À vérifier : {i.Name}{(v.Why.StartsWith("obfuscated") ? " (code illisible)" : " (code)")}", $"{path} — {v.Why}{(partly ? " (partly read)" : "")}{from}", time, v.Sev >= Severity.Medium ? "trace" : "mod");
    }

    static IEnumerable<string> JavaCommandLines()
    {
        var l = new List<string>();
        try { using var s = new System.Management.ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name='java.exe' OR Name='javaw.exe'"); foreach (var o in s.Get()) if (o["CommandLine"] is string c) l.Add(c); } catch { }
        return l;
    }

    /// <summary>Jars and folders a Java command line loads code from, outside the normal mods folder.</summary>
    public static IEnumerable<string> JarsIn(string cmd)
    {
        foreach (Match m in Regex.Matches(cmd, @"(?:""-javaagent:([^""=]+)|-javaagent:""([^""=]+)|-javaagent:([^\s""=]+)|-jar\s+""([^""]+)""|-jar\s+(\S+))"))
            yield return m.Groups.Cast<Group>().Skip(1).First(g => g.Success).Value;
        foreach (Match m in Regex.Matches(cmd, @"(?:""-Dfabric\.addMods=([^""]+)""|-Dfabric\.addMods=""([^""]+)""|-Dfabric\.addMods=(\S+))"))
            foreach (var p in m.Groups.Cast<Group>().Skip(1).First(g => g.Success).Value.Split(';', StringSplitOptions.RemoveEmptyEntries)) yield return p;
    }
}
