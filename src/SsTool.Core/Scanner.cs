namespace SsTool.Core;

public sealed record ScanResult(IReadOnlyList<GameDir> GameDirs, List<Finding> Findings, DateTimeOffset At, bool Admin, IReadOnlyList<string> Log);

/// <summary>Runs every module in order (shared by the CLI and the UI). A module that crashes becomes a finding, it never stops the scan.</summary>
public static class Scanner
{
    [System.Runtime.InteropServices.DllImport("shell32.dll")]
    static extern int SHGetKnownFolderPath(ref Guid id, uint flags, IntPtr token, out IntPtr path);

    static string? KnownFolder(string guid)
    {
        var g = new Guid(guid);
        if (SHGetKnownFolderPath(ref g, 0, IntPtr.Zero, out var p) != 0) return null;
        var s = System.Runtime.InteropServices.Marshal.PtrToStringUni(p);
        System.Runtime.InteropServices.Marshal.FreeCoTaskMem(p);
        return s;
    }

    /// <summary>The user's Temp folder: loaders often drop or unpack a jar there. Only .jar files are watched live in it (Temp churns too much otherwise).</summary>
    public static string[] TempDirs() =>
        new[] { Path.GetTempPath().TrimEnd('\\'), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Temp") }
            .Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

    /// <summary>Downloads and Desktop as Windows really defines them (OneDrive can move them), plus the plain profile paths.</summary>
    public static string[] ExtraDirs()
    {
        var p = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return new[]
        {
            KnownFolder("374DE290-123F-4565-9164-39C4925E467B"), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Path.Combine(p, "Downloads"), Path.Combine(p, "Desktop"),
        }.Where(d => !string.IsNullOrEmpty(d) && Directory.Exists(d)).Select(d => d!).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>
    /// One line per thing to look at: a file reported by several modules keeps its strongest finding (the others move to Info), and the versions or
    /// copies of one unproven mod become a single line that lists every path.
    /// </summary>
    public static List<Finding> Merge(List<Finding> all)
    {
        static string? File(Finding f) => f.Module is "Cheat signatures" or "Mods of every instance" or "File content analysis" && f.Evidence.IndexOf(" — ", StringComparison.Ordinal) is > 0 and var i && Path.IsPathRooted(f.Evidence[..i]) ? f.Evidence[..i].ToLowerInvariant() : null;
        var best = all.Where(f => f.Severity > Severity.Info && File(f) is not null).GroupBy(f => File(f)!).ToDictionary(g => g.Key, g => g.MaxBy(f => f.Severity)!);
        all = all.Select(f => f.Severity > Severity.Info && File(f) is { } p && !ReferenceEquals(best[p], f) ? f with { Severity = Severity.Info } : f).ToList();

        static string Stem(Finding f) { var n = Path.GetFileName(File(f)!); var s = System.Text.RegularExpressions.Regex.Replace(n, @"[-_ (+]*v?\d.*$|\.jar.*$", ""); return s.Length > 2 ? s : n; }
        var res = new List<Finding>(); var groups = all.Where(f => f.Module == "File content analysis" && f.Severity is Severity.Medium or Severity.Low && File(f) is not null).GroupBy(f => (f.Severity, Stem(f))).Where(g => g.Count() > 1).ToList();
        var grouped = groups.SelectMany(g => g).ToHashSet(ReferenceEqualityComparer.Instance);
        res.AddRange(all.Where(f => !grouped.Contains(f)));
        foreach (var g in groups)
        {
            var l = g.OrderByDescending(f => f.Time).ToList();
            res.Add(l[0] with { Title = $"{l[0].Title} — {l.Count} fichiers", Evidence = l[0].Evidence + " — autres copies ou versions : " + string.Join(" ; ", l.Skip(1).Select(f => f.Evidence[..f.Evidence.IndexOf(" — ", StringComparison.Ordinal)])) });
        }
        return res;
    }

    public static ScanResult Run(Signatures sigs, IProgress<string>? progress = null)
    {
        var log = new List<string>();
        void L(string m) => log.Add($"[{DateTime.Now:HH:mm:ss}] {m}");
        var admin = Forensics.IsAdmin();
        L($"Elysia SS {Tool.Version}, {(admin ? "administrateur" : "sans droits administrateur")}, Windows {Environment.OSVersion.Version}");
        var all = new List<Finding>();

        progress?.Report("Recherche des dossiers Minecraft…");
        IReadOnlyList<GameDir> dirs = [];
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try { dirs = LauncherDiscovery.DiscoverDefault(); L($"Dossiers Minecraft : {dirs.Count} en {sw.Elapsed.TotalSeconds:0.0} s"); }
        catch (Exception e) { all.Add(Forensics.Skipped("Minecraft folder discovery", e.Message)); L($"ERREUR découverte des dossiers : {e}"); }

        if (admin) try { System.Diagnostics.Process.EnterDebugMode(); } catch { } // lets an administrator list handles and read processes, nothing is written
        var modrinth = new ModrinthModule();
        var drives = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady && d.DriveFormat == "NTFS").Select(d => d.Name[..1]).ToList();
        IScanModule[] modules =
        [
            new ServerLogsModule(), new ModsInventoryModule(() => all), new SignaturesModule(sigs, ExtraDirs().Concat(TempDirs())), new ProcessesModule(sigs),
            new MinecraftProcessModule(sigs), new PrefetchModule(sigs), new RegistryExecutionModule(sigs), new RecentFilesModule(sigs),
            new RecycleBinModule(sigs), .. drives.Select(d => new UsnModule(sigs, d)), new UsbModule(sigs),
            new GameLogsModule(), new StreamProofModule(), new MacrosModule(), modrinth, new CheatContentModule(ExtraDirs().Concat(TempDirs()), () => modrinth.KnownPaths),
            new GameHandlesModule(sigs), new SystemTracesModule(sigs), .. drives.Select(d => new RenameLogModule(sigs, d)),
        ];
        var ctx = new ScanContext(dirs);
        foreach (var m in modules)
        {
            progress?.Report($"{m.Name}…");
            sw.Restart(); int n = 0;
            try
            {
                // one by one, so what a module found before failing is kept
                foreach (var f in m.Run(ctx)) { all.Add(f); n++; }
                L($"{m.Name} : {n} constat(s) en {sw.Elapsed.TotalSeconds:0.0} s");
            }
            catch (Exception e)
            {
                all.Add(Forensics.Skipped(m.Name, e.Message));
                L($"{m.Name} : ERREUR après {n} constat(s), {sw.Elapsed.TotalSeconds:0.0} s\n{e}");
            }
        }
        all = Merge(all);
        progress?.Report("Corrélation avec les connexions elysiasmp…");
        try { all.AddRange(Correlator.Run(all, TimeSpan.FromHours(4)).ToList()); }
        catch (Exception e) { all.Add(Forensics.Skipped("Correlation", e.Message)); L($"ERREUR corrélation : {e}"); }
        L($"Terminé : {all.Count} constat(s)");
        return new ScanResult(dirs, all, DateTimeOffset.Now, admin, log);
    }
}
