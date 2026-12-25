using System.Diagnostics;
using System.Management;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>Every running process: known cheat/autoclicker/macro names, and unsigned programs running from user folders.</summary>
public sealed class ProcessesModule(Signatures sigs) : IScanModule
{
    public string Name => "Running processes";
    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        int total = 0, unreadable = 0;
        foreach (var p in Process.GetProcesses())
        {
            total++;
            string? path = null; DateTimeOffset? started = null;
            try { path = p.MainModule?.FileName; } catch { unreadable++; }
            try { started = p.StartTime; } catch { }
            foreach (var (sev, title, ev) in ProcessRules.Generic(p.ProcessName, path, sigs))
                yield return new Finding(Name, sev, title, $"PID {p.Id} {ev}", started, "process");
        }
        yield return new Finding(Name, Severity.Info, $"{total} processes inspected", unreadable == 0 ? "all readable" : $"{unreadable} not readable (run as administrator)");
    }
}

public static class CmdLine
{
    /// <summary>Suspicious JVM arguments. Agents let code run inside the game, so they are worth showing even though some launchers use them legitimately.</summary>
    public static IEnumerable<(Severity Sev, string Why)> Flags(string cmd, Signatures sigs)
    {
        foreach (Match m in Regex.Matches(cmd, @"-javaagent:(?:""([^""]+)""|(\S+))"))
        {
            var path = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
            var jar = Path.GetFileNameWithoutExtension(path.Split('=')[0]);
            // The Modrinth App always adds this agent; its content is still checked by the file content analysis.
            yield return Regex.IsMatch(path, @"\\ModrinthApp\\meta\\launcher-files\\theseus-[0-9a-f]+\.jar$", RegexOptions.IgnoreCase) ? (Severity.Info, $"-javaagent {path}: Modrinth App's own agent") : sigs.MatchName(jar, weak: false) is { } s ? (s.Sev, $"-javaagent {path}: {s.Entry.Name}") : (Severity.Low, $"-javaagent {path}");
        }
        foreach (Match m in Regex.Matches(cmd, @"-agent(?:path|lib):(?!jdwp)(\S+)"))
            yield return (Severity.Medium, $"native JVM agent {m.Value}");
        foreach (Match m in Regex.Matches(cmd, @"-Xbootclasspath/a:(\S+)"))
            yield return (Severity.Low, $"extra boot classpath {m.Groups[1].Value}");
        foreach (Match m in Regex.Matches(cmd, @"-Dfabric\.addMods=\S+")) yield return (Severity.Medium, $"mods loaded from outside the mods folder: {m.Value}");
        foreach (Match m in Regex.Matches(cmd, @"-Djava\.system\.class\.loader=\S+")) yield return (Severity.Medium, $"class loader replaced: {m.Value}");
        if (Regex.IsMatch(cmd, @"-noverify|-Xverify:none")) yield return (Severity.Low, "bytecode verification disabled");
    }
}

public static class ModuleCheck
{
    static readonly Regex OsTemp = new(@"\\(lwjgl_[^\\]+\\|jna\d+\.dll$|lib(?:opus|rnnoise|speex|lame)4j-[0-9a-f]+\\)", RegexOptions.IgnoreCase); // LWJGL, JNA and Simple Voice Chat unpack their natives to %TEMP%

    /// <summary>Folders where a DLL inside Minecraft is expected (OS, Java, the game dirs and their launcher folder).</summary>
    public static List<string> TrustedDirs(string? javaExe, IEnumerable<GameDir> games)
    {
        var t = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
        };
        if (Path.GetDirectoryName(Path.GetDirectoryName(javaExe)) is { Length: > 3 } home) t.Add(home);
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        foreach (var g in games) { t.Add(g.Path); t.Add(LauncherRoot(g.Path, profile)); }
        return t.Where(x => !string.IsNullOrEmpty(x)).ToList();
    }

    /// <summary>The launcher's own folder (C:\Users\x\.lunarclient, ...\AppData\Roaming\Prism), never Downloads/Desktop.</summary>
    public static string LauncherRoot(string gameDir, string profile)
    {
        var rel = Path.GetRelativePath(profile, gameDir);
        if (rel.StartsWith("..") || Path.IsPathRooted(rel)) return gameDir;
        var seg = rel.Split('\\');
        if (seg[0] is "Downloads" or "Desktop" or "Documents") return gameDir;
        return Path.Combine(profile, string.Join('\\', seg.Take(seg[0].Equals("AppData", StringComparison.OrdinalIgnoreCase) ? 3 : 1)));
    }

    public static (Severity Sev, string Why)? Classify(string path, bool exists, Signatures sigs, IReadOnlyCollection<string> trusted, Func<string, string?> signerOf)
    {
        if (!exists) return (Severity.High, "file no longer on disk (deleted after being loaded)");
        if (sigs.MatchName(Path.GetFileNameWithoutExtension(path), weak: false) is { } m) return (m.Sev, m.Why);
        if (path.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase)) return (Severity.Medium, "loaded from Desktop/Downloads");
        if (trusted.Any(d => path.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase)) || OsTemp.IsMatch(path)) return null;
        return signerOf(path) is null ? (Severity.Low, "unsigned DLL outside the usual folders") : null;
    }
}

/// <summary>
/// For each running java/javaw: JVM arguments, loaded DLLs, class names in memory, manually mapped PE images.
/// Read-only. If Minecraft is not running it says so (start the game, rerun).
/// </summary>
public sealed class MinecraftProcessModule(Signatures sigs) : IScanModule
{
    public string Name => "Minecraft process";

    public static bool IsGame(string cmd) => Regex.IsMatch(cmd, @"net\.minecraft|net\.fabricmc|knotclient|cpw\.mods|net\.neoforged|--gameDir|--accessToken|lunarclient|badlion|feather|labymod|org\.quiltmc|theseus", RegexOptions.IgnoreCase);

    // What an injected or obfuscated client still leaves in memory: its module names (menu, config) and package layout. Needs several at once.
    static readonly string[] Words = { "KillAura", "TriggerBot", "AimAssist", "AutoCrystal", "CrystalAura", "AnchorAura", "AutoAnchor", "HoverTotem", "AutoDoubleHand", "AutoHitCrystal", "ShieldDisabler", "SelfDestruct", "Kill Aura", "Trigger Bot", "Aim Assist", "Auto Crystal", "Crystal Aura", "Anchor Aura", "Hover Totem", "Auto Double Hand", "Self Destruct" };
    static readonly string[] Layouts = { "/modules/combat/", "/module/combat/", "/hacks/combat/", "/features/combat/", "/modules/ghost/", "/modules/crystal/", "/modules/impl/combat/", "/module/impl/combat/", "/module/modules/combat/" };

    /// <summary>Verdict on generic names found in memory: chat or a mod's description can hold one or two, a client holds many.</summary>
    public static Severity? JudgeMemory(int words, int layouts) => layouts > 0 && words >= 4 || words >= 6 ? Severity.High : layouts > 0 && words >= 2 || words >= 4 ? Severity.Medium : null;

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var (procs, err) = JavaProcesses();
        if (err is not null) { yield return Forensics.Skipped("Java processes", err); yield break; }
        if (procs.Count == 0) { yield return new Finding(Name, Severity.Info, "No Java process running", "DLL and memory analysis skipped: start Minecraft and rerun the scan."); yield break; }

        var patterns = sigs.Entries.SelectMany(e => (e.Packages ?? []).Select(p => (p, e))).GroupBy(x => x.p).ToDictionary(g => g.Key, g => g.First().e);
        foreach (var (pid, exe, cmd) in procs)
        {
            yield return new Finding(Name, Severity.Info, $"Java process PID {pid}", $"{exe} {cmd}", null, "process");
            foreach (var (sev, title, ev) in ProcessRules.JavaRules(cmd, sigs)) yield return new Finding(Name, sev, title, $"PID {pid}: {ev}");

            foreach (var f in Dlls(pid, exe, ctx)) yield return f;
            foreach (var t in MemoryScanner.SuspiciousThreads(pid))
                yield return new Finding(Name, Severity.High, "Thread started outside any module inside the game (typical of injected code)", $"PID {pid}: thread {t.Tid} starts at 0x{t.Start:X} in {t.Region}");

            var r = MemoryScanner.Scan(pid, IsGame(cmd) ? [.. patterns.Keys, .. Words, .. Layouts] : [.. patterns.Keys], TimeSpan.FromSeconds(90));
            if (r.Error is not null) { yield return Forensics.Skipped("Memory", r.Error); continue; }
            var words = r.Hits.Keys.Where(Words.Contains).ToList(); var layouts = r.Hits.Keys.Where(Layouts.Contains).ToList();
            if (JudgeMemory(words.Select(w => w.Replace(" ", "")).Distinct().Count(), layouts.Count) is { } ms)
                yield return new Finding(Name, ms, "Cheat module names in game memory", $"PID {pid}: {string.Join(", ", words.Concat(layouts))} — code or menu of a client, even if no jar is left on disk", null, "trace");
            foreach (var (p, addr) in r.Hits.Where(h => patterns.ContainsKey(h.Key)))
                yield return new Finding(Name, patterns[p].Severity, $"{patterns[p].Name} found in game memory", $"PID {pid}: class path \"{p}\" at 0x{addr:X} (code loaded now or earlier in this session)", null, "trace");
            foreach (var (addr, size) in r.MappedPes)
                yield return new Finding(Name, Severity.High, "Manually mapped PE image in the game (typical of DLL injection)", $"PID {pid}: private memory at 0x{addr:X}, {size / 1024} KB, starts with an MZ/PE header without being loaded by Windows");
            yield return new Finding(Name, Severity.Info, $"Memory scanned (PID {pid})", $"{r.Bytes >> 20} MB read{(r.Truncated ? " — STOPPED EARLY (time/size cap), result incomplete" : "")}");
        }
    }

    IEnumerable<Finding> Dlls(int pid, string? exe, ScanContext ctx)
    {
        List<ProcessModule>? mods = null; string? why = null;
        try { mods = Process.GetProcessById(pid).Modules.Cast<ProcessModule>().ToList(); } catch (Exception e) { why = e.Message; }
        if (mods is null) { yield return Forensics.Skipped("Loaded DLLs", $"PID {pid}: {why} (run as administrator)"); yield break; }

        var trusted = ModuleCheck.TrustedDirs(exe, ctx.GameDirs);
        int flagged = 0;
        foreach (var m in mods)
        {
            var path = m.FileName.Replace(@"\\?\", "");
            if (ModuleCheck.Classify(path, File.Exists(path), sigs, trusted, Authenticode.Signer) is not var (sev, reason)) continue;
            flagged++;
            yield return new Finding(Name, sev, $"Suspicious DLL loaded in Java: {Path.GetFileName(path)}", $"PID {pid}: {path} — {reason}", null, "dll");
        }
        yield return new Finding(Name, Severity.Info, $"{mods.Count} DLLs loaded in PID {pid}", $"{flagged} flagged");
    }

    static (List<(int Pid, string? Exe, string Cmd)> List, string? Err) JavaProcesses()
    {
        try
        {
            using var s = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name='java.exe' OR Name='javaw.exe'");
            var l = new List<(int, string?, string)>();
            foreach (ManagementObject o in s.Get()) l.Add(((int)(uint)o["ProcessId"], o["ExecutablePath"] as string, o["CommandLine"] as string ?? ""));
            return (l, null);
        }
        catch (Exception e) { return ([], e.Message); }
    }
}
