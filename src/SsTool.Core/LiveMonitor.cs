using System.Diagnostics;
using System.Management;

namespace SsTool.Core;

/// <summary>
/// Watches while the screenshare is running: new processes, DLLs loaded into Java, class names / injected PE in game memory,
/// and .jar/.exe files created, deleted or renamed in mods/versions/Downloads/Desktop (deleting a cheat during the SS is the classic move).
/// Read-only. Only reports what appears AFTER Start (the scan covers what was already there).
/// </summary>
public sealed class LiveMonitor : IDisposable
{
    public const string ModuleName = "Surveillance live";
    static readonly string[] Ext = { ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat", ".disabled" };
    static readonly string[] UserFolders = { @"\Desktop\", @"\Downloads\", @"\AppData\Local\Temp\" };

    public event Action<Finding>? Detected;

    readonly Signatures sigs;
    readonly IReadOnlyList<GameDir> dirs;
    readonly TimeSpan tick, memEvery;
    readonly CancellationTokenSource cts = new();
    readonly List<FileSystemWatcher> watchers = [];
    readonly HashSet<int> pids = [];
    readonly Dictionary<int, HashSet<string>> dlls = [];
    readonly HashSet<string> seen = [];
    readonly Dictionary<string, SigEntry> patterns;
    Task? loop;
    ManagementEventWatcher? wmi;

    public LiveMonitor(Signatures sigs, IReadOnlyList<GameDir> dirs, TimeSpan? tick = null, TimeSpan? memEvery = null)
    {
        this.sigs = sigs; this.dirs = dirs; this.tick = tick ?? TimeSpan.FromSeconds(2); this.memEvery = memEvery ?? TimeSpan.FromSeconds(30);
        patterns = sigs.Entries.SelectMany(e => (e.Packages ?? []).Select(p => (p, e))).GroupBy(x => x.p).ToDictionary(g => g.Key, g => g.First().e);
    }

    void Raise(Severity s, string title, string evidence, string? dedupe = null)
    {
        if (dedupe is not null) { lock (seen) { if (!seen.Add(dedupe)) return; } }
        try { Detected?.Invoke(new Finding(ModuleName, s, title, evidence, DateTimeOffset.Now, "live")); } catch { /* a faulty subscriber must not kill the monitor */ }
    }

    public void Start(IEnumerable<string> watchDirs, IEnumerable<string>? jarOnlyDirs = null)
    {
        foreach (var p in Process.GetProcesses()) { pids.Add(p.Id); p.Dispose(); }
        var jarOnly = (jarOnlyDirs ?? []).Where(Directory.Exists).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var roots = dirs.SelectMany(g => new[] { Path.Combine(g.Path, "mods"), Path.Combine(g.Path, "versions") }).Concat(watchDirs).Where(Directory.Exists).Concat(jarOnly).Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var r in roots)
        {
            var onlyJar = jarOnly.Contains(r);
            try
            {
                var w = new FileSystemWatcher(r) { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName, InternalBufferSize = 64 * 1024 };
                w.Created += (_, e) => OnFile("Fichier apparu", e.FullPath, Severity.Low, onlyJar: onlyJar);
                w.Deleted += (_, e) => OnFile("Fichier supprimé", e.FullPath, Severity.Medium, onlyJar: onlyJar);
                w.Renamed += (_, e) => OnFile("Fichier renommé", e.OldFullPath + "  →  " + e.FullPath, Severity.Medium, e.FullPath, onlyJar);
                w.EnableRaisingEvents = true;
                watchers.Add(w);
            }
            catch { /* folder vanished or not watchable */ }
        }
        StartWmi();
        loop = Task.Run(Loop);
    }

    /// <summary>
    /// WMI process-creation events carry the command line at creation, so a short-lived loader (java -jar injector.jar) is caught even if it
    /// exits before the next poll. Needs rights WMI may refuse to a standard user: then the polling in Tick() is the fallback.
    /// shortcut: WMI polls once a second, a process living under a second can still be missed; upgrade to ETW (Win32_ProcessStartTrace, admin).
    /// </summary>
    void StartWmi()
    {
        try
        {
            wmi = new ManagementEventWatcher(new WqlEventQuery("__InstanceCreationEvent", TimeSpan.FromSeconds(1), "TargetInstance ISA 'Win32_Process'"));
            wmi.EventArrived += (_, e) =>
            {
                try
                {
                    var t = (ManagementBaseObject)e.NewEvent["TargetInstance"];
                    OnProcess((int)(uint)t["ProcessId"], Path.GetFileNameWithoutExtension((string)t["Name"]), t["ExecutablePath"] as string, t["CommandLine"] as string ?? "");
                }
                catch { }
            };
            wmi.Start();
        }
        catch { wmi?.Dispose(); wmi = null; }
    }

    void OnFile(string what, string shown, Severity baseSev, string? path = null, bool onlyJar = false)
    {
        path ??= shown;
        if (!(onlyJar ? new[] { ".jar" } : Ext).Any(x => path.EndsWith(x, StringComparison.OrdinalIgnoreCase))) return;
        if (ModrinthApp.Owns(path)) return;
        var sig = sigs.MatchName(Path.GetFileNameWithoutExtension(path), weak: false);
        Raise(sig is { } s && s.Sev > baseSev ? s.Sev : baseSev, $"{what} pendant la surveillance{(sig is { } k ? $" ({k.Entry.Name})" : "")}", shown);
    }

    async Task Loop()
    {
        var lastMem = DateTime.UtcNow;
        while (!cts.IsCancellationRequested)
        {
            try
            {
                Tick();
                if (DateTime.UtcNow - lastMem > memEvery) { lastMem = DateTime.UtcNow; MemoryPass(); }
            }
            catch (Exception e) { Raise(Severity.Info, "Erreur de surveillance", e.Message); }
            try { await Task.Delay(tick, cts.Token); } catch (OperationCanceledException) { break; }
        }
    }

    void Tick()
    {
        var procs = Process.GetProcesses();
        try
        {
            var now = procs.Select(p => p.Id).ToHashSet();
            foreach (var p in procs)
            {
                if (pids.Add(p.Id)) NewProcess(p);
                if (IsJava(p.ProcessName)) { JavaDlls(p); JavaThreads(p.Id); }
            }
            pids.RemoveWhere(id => !now.Contains(id));
            foreach (var k in dlls.Keys.Where(k => !now.Contains(k)).ToList()) dlls.Remove(k);
        }
        finally { foreach (var p in procs) p.Dispose(); }
    }

    static bool IsJava(string n) => n.Equals("java", StringComparison.OrdinalIgnoreCase) || n.Equals("javaw", StringComparison.OrdinalIgnoreCase);

    void NewProcess(Process p)
    {
        string? path = null;
        try { path = p.MainModule?.FileName; } catch { }
        OnProcess(p.Id, p.ProcessName, path, IsJava(p.ProcessName) ? ProcessInfo.CommandLine(p.Id) ?? "" : "");
    }

    void OnProcess(int pid, string name, string? path, string cmd)
    {
        foreach (var (sev, title, ev) in ProcessRules.Generic(name, path, sigs)) Raise(sev, $"Nouveau processus : {title}", $"PID {pid} {ev}", $"proc|{pid}|{title}");
        if (!IsJava(name)) return;
        Raise(Severity.Info, "Java démarré", $"PID {pid} {path} {cmd}", $"java|{pid}");
        foreach (var (sev, title, ev) in ProcessRules.JavaRules(cmd, sigs)) Raise(sev, title, $"PID {pid}: {ev}", $"jr|{pid}|{title}|{ev}");
    }

    void JavaThreads(int pid)
    {
        foreach (var t in MemoryScanner.SuspiciousThreads(pid))
            Raise(Severity.Medium, "Thread démarré hors de tout module dans le jeu (code injecté probable)", $"PID {pid}: thread {t.Tid} à 0x{t.Start:X} dans {t.Region}", $"thr|{pid}|{t.Tid}");
    }

    void JavaDlls(Process p)
    {
        List<ProcessModule> mods;
        try { mods = p.Modules.Cast<ProcessModule>().ToList(); } catch { return; }
        string? exe = null;
        try { exe = p.MainModule?.FileName; } catch { }
        var known = dlls.TryGetValue(p.Id, out var k) ? k : dlls[p.Id] = [];
        var trusted = ModuleCheck.TrustedDirs(exe, dirs);
        foreach (var m in mods)
        {
            var path = m.FileName.Replace(@"\\?\", "");
            if (!known.Add(path)) continue;
            if (ModuleCheck.Classify(path, File.Exists(path), sigs, trusted, Authenticode.Signer) is var (sev, why))
                Raise(sev, $"DLL chargée dans Java : {Path.GetFileName(path)}", $"PID {p.Id}: {path} — {why}", $"dll|{p.Id}|{path}");
        }
    }

    void MemoryPass()
    {
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (!IsJava(p.ProcessName)) continue;
                var r = MemoryScanner.Scan(p.Id, patterns.Keys, TimeSpan.FromSeconds(60));
                if (r.Error is not null) continue;
                foreach (var (pat, addr) in r.Hits)
                    Raise(patterns[pat].Severity, $"{patterns[pat].Name} détecté en mémoire", $"PID {p.Id}: \"{pat}\" à 0x{addr:X}", $"mem|{p.Id}|{pat}");
                foreach (var (addr, size) in r.MappedPes)
                    Raise(Severity.Medium, "Image PE mappée à la main dans le jeu (injection probable)", $"PID {p.Id}: 0x{addr:X}, {size / 1024} Ko", $"pe|{p.Id}|{addr}");
            }
            finally { p.Dispose(); }
        }
    }

    public void Dispose()
    {
        cts.Cancel();
        try { wmi?.Stop(); wmi?.Dispose(); } catch { }
        foreach (var w in watchers) w.Dispose();
        try { loop?.Wait(3000); } catch { }
        cts.Dispose();
    }
}
