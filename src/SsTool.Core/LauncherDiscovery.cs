namespace SsTool.Core;

/// <summary>
/// Finds Minecraft game directories by their folder structure, not by hardcoded launcher paths,
/// so unknown / renamed / portable launchers and custom drives are found too.
/// </summary>
public static class LauncherDiscovery
{
    static readonly string[] MarkerDirs = { "mods", "versions", "saves", "logs", "resourcepacks", "config", "shaderpacks", "screenshots" };
    static readonly string[] MarkerFiles = { "options.txt", "servers.dat", "launcher_profiles.json", "usercache.json", "realms_persistent.json" };
    // A folder is a game dir if one of these files exists, or if several of these game-specific dirs do ("logs"/"config" alone match any app).
    static readonly string[] StrongFiles = { "options.txt", "servers.dat", "launcher_profiles.json" };
    static readonly string[] GameDirsMarkers = { "mods", "saves", "versions", "resourcepacks", "shaderpacks", "screenshots" };

    static readonly HashSet<string> Skip = new(StringComparer.OrdinalIgnoreCase)
    { "Windows", "$Recycle.Bin", "System Volume Information", "node_modules", ".git", "Program Files", "Program Files (x86)", "ProgramData", "WinSxS",
      "Cache", "Code Cache", "GPUCache", "Temp", "Packages", "site-packages", ".gradle", ".nuget", ".cargo", ".rustup", ".npm", "Google", "Mozilla", "Microsoft", "Steam" };

    // First match wins; checked against the lowercased path.
    static readonly (string Key, string Name)[] Launchers =
    {
        ("prismlauncher", "Prism Launcher"), ("multimc", "MultiMC"), ("polymc", "PolyMC"), ("lunarclient", "Lunar Client"),
        ("badlion", "Badlion Client"), ("feather", "Feather Client"), ("curseforge", "CurseForge"), ("modrinthapp", "Modrinth App"),
        ("com.modrinth", "Modrinth App"), ("atlauncher", "ATLauncher"), ("tlauncher", "TLauncher"), ("gdlauncher", "GDLauncher"),
        ("sklauncher", "SKLauncher"), ("technic", "Technic"), ("ftb", "FTB"), ("labymod", "LabyMod"), ("salwyrr", "Salwyrr"),
        ("\\.minecraft", "Vanilla launcher"),
    };

    public static IReadOnlyList<GameDir> Discover(IEnumerable<(string Root, int MaxDepth)> roots)
    {
        var found = new System.Collections.Concurrent.ConcurrentDictionary<string, GameDir>(StringComparer.OrdinalIgnoreCase);
        // Parallel over each root's direct children: the walk is I/O bound and the profile folder is huge.
        var work = roots.Where(r => Directory.Exists(r.Root)).SelectMany(r => TopLevel(r.Root, r.MaxDepth, found)).ToList();
        Parallel.ForEach(work, w => Walk(w.Dir, w.Depth, found));
        return found.Values.OrderBy(g => g.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Whole user profile (deep: instances live under AppData\Roaming\X\instances\Y\minecraft), other drives shallow.</summary>
    public static IReadOnlyList<GameDir> DiscoverDefault()
    {
        var roots = new List<(string, int)>();
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        roots.Add((profile, 8));
        foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
            roots.Add((d.RootDirectory.FullName, 3));
        return Discover(roots);
    }

    static IEnumerable<(string Dir, int Depth)> TopLevel(string root, int depth, System.Collections.Concurrent.ConcurrentDictionary<string, GameDir> found)
    {
        if (IsGameDir(root)) { Walk(root, depth, found); return []; }
        try { return Directory.EnumerateDirectories(root, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint })
                .Where(s => !Skip.Contains(Path.GetFileName(s))).Select(s => (s, depth - 1)).ToList(); }
        catch { return []; }
    }

    static void Walk(string dir, int depth, System.Collections.Concurrent.ConcurrentDictionary<string, GameDir> found)
    {
        if (IsGameDir(dir))
        {
            var key = Path.GetFullPath(dir).TrimEnd('\\');
            found.TryAdd(key, new GameDir(key, Label(key)));
            return; // don't descend into a game dir
        }
        if (depth <= 0) return;
        IEnumerable<string> subs;
        try
        {
            subs = Directory.EnumerateDirectories(dir, "*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }).ToList();
        }
        catch { return; }
        foreach (var s in subs)
            if (!Skip.Contains(Path.GetFileName(s))) Walk(s, depth - 1, found);
    }

    static bool IsGameDir(string dir)
    {
        if (StrongFiles.Any(f => File.Exists(Path.Combine(dir, f))) || File.Exists(Path.Combine(dir, "logs", "latest.log"))) return true;
        return GameDirsMarkers.Count(d => Directory.Exists(Path.Combine(dir, d))) >= 3;
    }

    static string Label(string path)
    {
        var p = path.ToLowerInvariant();
        foreach (var (key, name) in Launchers)
            if (p.Contains(key.Replace("\\\\", "\\"))) return name;
        return "Unknown (detected by structure)";
    }
}
