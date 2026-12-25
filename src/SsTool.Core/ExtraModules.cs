using System.Diagnostics;
using System.IO.Compression;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>Windows hidden from screen capture (WDA_EXCLUDEFROMCAPTURE) and transparent click-through overlays: a cheat HUD the staff cannot see in a screenshare.</summary>
public sealed class StreamProofModule : IScanModule
{
    public string Name => "Stream-proof windows";
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int L, T, R, B; }

    // Password managers and overlays of well-known software legitimately hide from capture / float on top.
    static readonly Regex Legit = new(@"^(1password|keepass.*|bitwarden|dashlane|lastpass|nordpass|proton ?pass)$", RegexOptions.IgnoreCase);
    static readonly Regex OverlayOk = new(@"^(discord.*|nvcontainer|nvidia.*|steam.*|gameoverlayui.*|medal.*|obs.*|overwolf.*|rtss|msiafterburner|xboxgamebar|gamebar.*|explorer|textinputhost|shellexperiencehost|searchhost|startmenuexperiencehost|lghub.*|razer.*|chrome|msedge|firefox|opera.*|brave|applicationframehost|systemsettings|ctfmon|dwm|lockapp|widgets|powertoys.*|snippingtool|screenclippinghost|sharex|rainmeter|msedgewebview2|teams|ms-teams|spotify|nahimic.*|icue|steelseries.*|amdrsserv|radeonsoftware|copilot|claude|code|elysiass)$", RegexOptions.IgnoreCase);

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var found = new List<Finding>();
        int hidden = 0, overlays = 0;
        EnumWindows((h, _) =>
        {
            try
            {
                if (!IsWindowVisible(h)) return true;
                GetWindowThreadProcessId(h, out var pid);
                if (pid == Environment.ProcessId) return true;
                string proc = $"PID {pid}", path = "";
                try { using var p = Process.GetProcessById((int)pid); proc = p.ProcessName; path = p.MainModule?.FileName ?? ""; } catch { }
                var sb = new StringBuilder(256); GetWindowText(h, sb, 256);
                GetWindowRect(h, out var r); int w = r.R - r.L, hh = r.B - r.T;
                var ex = GetWindowLong(h, -20);
                bool top = (ex & 0x8) != 0, transp = (ex & 0x20) != 0 && (ex & 0x80000) != 0;
                GetWindowDisplayAffinity(h, out var aff);
                var title = sb.Length == 0 ? "(no title)" : sb.ToString();
                if (aff != 0)
                {
                    hidden++;
                    var sev = Legit.IsMatch(proc) ? Severity.Info : proc.StartsWith("java", StringComparison.OrdinalIgnoreCase) || (top && transp) ? Severity.Medium : Severity.Low;
                    found.Add(new Finding(Name, sev, $"Window hidden from screen capture: {proc}.exe", $"\"{title}\" — {(aff == 0x11 ? "invisible to capture" : "shown black in capture")} — {w}x{hh} — {path}. The staff cannot see it in a screenshare: ask the player to show it."));
                }
                else if (top && transp && w >= 300 && hh >= 200 && !OverlayOk.IsMatch(proc))
                {
                    overlays++;
                    found.Add(new Finding(Name, proc.StartsWith("java", StringComparison.OrdinalIgnoreCase) ? Severity.Medium : Severity.Low, $"Transparent overlay over the screen: {proc}.exe", $"\"{title}\" — {w}x{hh} — {path}. Click-through window laid over the game (possible ESP/HUD)."));
                }
            }
            catch { }
            return true;
        }, IntPtr.Zero);
        foreach (var f in found) yield return f;
        yield return new Finding(Name, Severity.Info, "Stream-proof check done", $"{hidden} window(s) hidden from capture, {overlays} unknown overlay(s)");
    }
}

/// <summary>The game's own logs (7 days, .log.gz and crash reports): cheat names, and mods loaded at launch whose jar is gone from the mods folder.</summary>
public sealed class GameLogsModule : IScanModule
{
    public string Name => "Game logs";
    // Only what a loaded cheat leaves: a mod-list entry ("\t- meteor-client 1.0") or its Java package in a log/stack trace. A bare name is often chat or a description.
    static readonly Regex Cheat = new(@"(meteordevelopment\.|net\.wurstclient|net\.ccbluex|dev\.boze\.|org\.rusherhack|^\t+- (meteor-client|wurst|liquidbounce|rusherhack|thunderhack|bleachhack|boze|aristois|phobos|konas|earthhack)\b)", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled);
    static readonly Regex Toggle = new(@"\b(toggled|enabled|disabled)\b[^\r\n]{0,30}\b(KillAura|Kill Aura|TriggerBot|AimAssist|AutoCrystal|CrystalAura|AnchorAura|AutoTotem|Scaffold|Flight|NoFall|XRay|X-Ray|Freecam|AutoClicker)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex ModLine = new(@"^\t- ([A-Za-z0-9_\-\.]+) ", RegexOptions.Compiled);
    static readonly Regex Builtin = new(@"^(minecraft|java|fabricloader|quilt_loader|mixinextras|fabric-api-base)$", RegexOptions.IgnoreCase);

    static string Read(string file)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > 40_000_000) return "";
            using var st = file.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) ? (Stream)new GZipStream(fs, CompressionMode.Decompress) : fs;
            using var sr = new StreamReader(st, Encoding.UTF8, true);
            return sr.ReadToEnd();
        }
        catch { return ""; }
    }

    /// <summary>The whole log line around a match, so the staff can judge a hit (a chat message or a mod description is not a loaded cheat).</summary>
    static string Line(string t, int i)
    {
        var a = t.LastIndexOf('\n', i) + 1; var b = t.IndexOf('\n', i); if (b < 0) b = t.Length;
        var l = t[a..b].Trim(); return l.Length > 220 ? l[..220] + "…" : l;
    }

    /// <summary>First match not on a chat line (players and servers can type any name in chat).</summary>
    static Match? First(Regex rx, string text)
    {
        for (var m = rx.Match(text); m.Success; m = m.NextMatch())
            if (!Line(text, m.Index).Contains("[CHAT]", StringComparison.Ordinal)) return m;
        return null;
    }

    static IEnumerable<string> ModIds(string jar)
    {
        var ids = new List<string>();
        try
        {
            using var z = ZipFile.OpenRead(jar);
            foreach (var n in new[] { "fabric.mod.json", "quilt.mod.json", "META-INF/mods.toml" })
            {
                var e = z.GetEntry(n); if (e is null) continue;
                using var r = new StreamReader(e.Open()); var t = r.ReadToEnd();
                foreach (Match m in Regex.Matches(t, n.EndsWith("toml") ? "modId\\s*=\\s*\"([^\"]+)\"" : "\"id\"\\s*:\\s*\"([^\"]+)\"")) ids.Add(m.Groups[1].Value.ToLowerInvariant());
            }
        }
        catch { }
        return ids;
    }

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var since = DateTime.Now.AddDays(-7);
        foreach (var g in ctx.GameDirs)
        {
            var logs = Path.Combine(g.Path, "logs"); var crash = Path.Combine(g.Path, "crash-reports");
            var files = new List<string>();
            try
            {
                if (Directory.Exists(logs)) files.AddRange(Directory.EnumerateFiles(logs).Where(f => f.EndsWith(".log") || f.EndsWith(".log.gz")));
                if (Directory.Exists(crash)) files.AddRange(Directory.EnumerateFiles(crash, "*.txt"));
            }
            catch { }
            foreach (var f in files.Where(f => File.GetLastWriteTime(f) >= since))
            {
                var text = Read(f);
                if (text.Length == 0) continue;
                var t = File.GetLastWriteTime(f);
                if (First(Cheat, text) is { } m) yield return new Finding(Name, Severity.Medium, $"À vérifier : nom de client dans un log du jeu : {m.Value.Trim()}", $"{f} ({g.Launcher}) — line: {Line(text, m.Index)}", t, "trace");
                if (First(Toggle, text) is { } tg) yield return new Finding(Name, Severity.Medium, $"À vérifier : module activé dans un log du jeu : {tg.Value.Trim()}", $"{f} ({g.Launcher}) — line: {Line(text, tg.Index)}", t, "trace");
                if (!f.EndsWith("latest.log", StringComparison.OrdinalIgnoreCase)) continue;

                var loaded = new List<string>(); bool inList = false;
                foreach (var line in text.Split('\n'))
                {
                    var l = line.TrimEnd('\r');
                    if (Regex.IsMatch(l, @"Loading \d+ mods:")) { inList = true; loaded.Clear(); continue; }
                    if (!inList) continue;
                    if (ModLine.Match(l) is { Success: true } mm) loaded.Add(mm.Groups[1].Value.ToLowerInvariant());
                    else if (!l.StartsWith('\t')) inList = false;
                }
                if (loaded.Count == 0) continue;
                var present = new HashSet<string>();
                try { foreach (var j in Directory.EnumerateFiles(Path.Combine(g.Path, "mods"), "*.jar", SearchOption.AllDirectories)) present.UnionWith(ModIds(j)); } catch { }
                var missing = loaded.Where(id => !Builtin.IsMatch(id) && !Regex.IsMatch(id, @"^fabric-[a-z0-9-]+-v\d+$") && !present.Contains(id)).ToList();
                // A mod developer's Gradle run loads its mods from the Gradle cache: nothing was deleted. An emptied mods folder elsewhere stays Medium.
                bool dev = false;
                for (var d = Directory.GetParent(g.Path); d is not null && !dev; d = d.Parent) dev = File.Exists(Path.Combine(d.FullName, "build.gradle")) || File.Exists(Path.Combine(d.FullName, "build.gradle.kts"));
                if (missing.Count > 0)
                    yield return new Finding(Name, dev ? Severity.Low : Severity.Medium, $"{(dev ? "Development run, mods loaded from outside the mods folder" : "Mods loaded by the game but deleted since")}: {string.Join(", ", missing.Take(10))}", $"{f}: these mods are in the launch log but their jar is not in the mods folder ({g.Launcher}).", t, "trace");
            }
        }
    }
}

/// <summary>Autoclickers and macros: running AutoHotkey/clicker processes, and .ahk/.lua/macro files on disk read for click loops.</summary>
public sealed class MacrosModule : IScanModule
{
    public string Name => "Macros and autoclickers";
    static readonly Regex ClickProg = new(@"(auto.?click|clicker|op.?auto|gs.?auto|tinytask|jitbit|pulover)", RegexOptions.IgnoreCase);
    static readonly Regex MouseSoft = new(@"^(lghub|lghub_agent|razer.*|rzsynapse.*|steelseriesgg|bloody\d*|glorious.*|roccat.*|ngenuity.*)$", RegexOptions.IgnoreCase);
    static readonly Regex Click = new(@"(^\s*(Click|MouseClick|ControlClick)\b|\bClick\s*\(|\bSend(Input|Play|Event)?\b[^\r\n]{0,40}\{\s*(Click|LButton|RButton)|\bPress(AndRelease)?MouseButton\s*\(|\bmouse_event\b|\bpyautogui\.click|\bmouse\.click)", RegexOptions.IgnoreCase | RegexOptions.Multiline);
    static readonly Regex Loop = new(@"(^\s*(Loop|While|SetTimer|repeat|for|Do)\b|\bwhile\s*\(|\bwhile\s+true|\bSetTimer\b)", RegexOptions.IgnoreCase | RegexOptions.Multiline);
    static readonly Regex Held = new(@"(GetKeyState\s*\(?\s*""?(LButton|RButton|XButton[12])|IsMouseButtonPressed\s*\(|^\s*[~$*!^+#]*(LButton|RButton|XButton1|XButton2|MButton)(\s+up)?\s*::)", RegexOptions.IgnoreCase | RegexOptions.Multiline);
    static readonly Regex Rand = new(@"(\bRandom\b|math\.random|random\.(uniform|randint))", RegexOptions.IgnoreCase);

    /// <summary>Null when the script does not click on its own.</summary>
    public static (Severity Sev, string Why)? Analyse(string t)
    {
        bool click = Click.IsMatch(t), loop = Loop.IsMatch(t), held = Held.IsMatch(t);
        if (click && (loop || held)) return (Severity.Medium, "sends mouse clicks in a loop" + (held ? " while a mouse button is held" : "") + (Rand.IsMatch(t) ? ", with a random delay to look human" : ""));
        if (click) return (Severity.Low, "sends mouse clicks");
        return null;
    }

    static string Text(string f) { try { var fi = new FileInfo(f); return fi.Length is 0 or > 4_000_000 ? "" : File.ReadAllText(f, Encoding.Latin1); } catch { return ""; } }

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cmds = new Dictionary<int, string>();
        try { using var s = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process"); foreach (ManagementObject o in s.Get()) cmds[Convert.ToInt32(o["ProcessId"])] = o["CommandLine"]?.ToString() ?? ""; } catch { }
        foreach (var p in Process.GetProcesses())
        {
            string? path = null; try { path = p.MainModule?.FileName; } catch { }
            var name = p.ProcessName;
            if (name.StartsWith("autohotkey", StringComparison.OrdinalIgnoreCase))
            {
                var scr = Regex.Match(cmds.GetValueOrDefault(p.Id, ""), "\"?([^\"]+\\.ahk2?)\"?", RegexOptions.IgnoreCase) is { Success: true } m ? m.Groups[1].Value : null;
                seen.Add(scr ?? "");
                var a = scr is not null && File.Exists(scr) ? Analyse(Text(scr)) : null;
                yield return new Finding(Name, a?.Sev ?? Severity.Medium, $"AutoHotkey script RUNNING: {(scr is null ? "unknown script" : Path.GetFileName(scr))}", $"PID {p.Id} {scr} — {a?.Why ?? "may remap keys: ask the player to close it and show it"}", null, "process");
            }
            else if (ClickProg.IsMatch(name) || (path is not null && ClickProg.IsMatch(Path.GetFileName(path))))
                yield return new Finding(Name, Severity.Medium, $"Autoclicker RUNNING: {name}", $"PID {p.Id} {path}", null, "process");
            else if (MouseSoft.IsMatch(name))
                yield return new Finding(Name, Severity.Info, $"Mouse software open: {name}", "May hold macros: ask the player to open its Macros / Assignments tab.");
        }
        var roots = Scanner.ExtraDirs().Append(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)).Append(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)).Distinct(StringComparer.OrdinalIgnoreCase);
        var opt = new System.IO.EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        int n = 0;
        foreach (var root in roots)
        {
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*.*", opt).Where(f => Regex.IsMatch(f, @"\.(ahk2?|ah2|amc2?|mcr|pmc|lua|au3)$", RegexOptions.IgnoreCase)); } catch { continue; }
            foreach (var f in files)
            {
                if (seen.Contains(f) || n >= 60) continue;
                var recent = File.GetLastWriteTime(f) >= DateTime.Now.AddDays(-30);
                var isMacroFile = !f.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) && !f.EndsWith(".ahk", StringComparison.OrdinalIgnoreCase) && !f.EndsWith(".ahk2", StringComparison.OrdinalIgnoreCase) && !f.EndsWith(".au3", StringComparison.OrdinalIgnoreCase);
                var a = isMacroFile ? null : Analyse(Text(f));
                if (f.EndsWith(".lua", StringComparison.OrdinalIgnoreCase) && !Regex.IsMatch(Text(f), "PressMouseButton|PressAndReleaseMouseButton|MoveMouseRelative")) continue;
                n++;
                if (a is { } r) yield return new Finding(Name, r.Sev == Severity.Medium && !recent ? Severity.Low : r.Sev, $"Macro script: {Path.GetFileName(f)}", $"{f} — {r.Why} — modified {File.GetLastWriteTime(f):yyyy-MM-dd}", File.GetLastWriteTime(f), "trace");
                else if (isMacroFile) yield return new Finding(Name, recent ? Severity.Low : Severity.Info, $"Recorded macro file: {Path.GetFileName(f)}", $"{f} — recorded mouse/keyboard macro — modified {File.GetLastWriteTime(f):yyyy-MM-dd}", File.GetLastWriteTime(f), "trace");
            }
        }
    }
}

/// <summary>
/// Asks Modrinth which mod jars it knows. ONLY the SHA-1 of each jar leaves the PC (no path, name, user or machine info).
/// A jar unknown to Modrinth is not proof of cheating (CurseForge-only mods, private builds) but is what the staff should look at first.
/// </summary>
public sealed class ModrinthModule : IScanModule
{
    public string Name => "Modrinth check";
    /// <summary>Jars Modrinth recognised in the last run (used to avoid false alarms on published mods).</summary>
    public IReadOnlySet<string> KnownPaths { get; private set; } = new HashSet<string>();
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var byHash = new Dictionary<string, string>(); var paths = new List<(string Hash, string Path)>();
        foreach (var g in ctx.GameDirs)
        {
            IEnumerable<string> jars;
            try { jars = Directory.EnumerateFiles(Path.Combine(g.Path, "mods"), "*.jar", SearchOption.AllDirectories).Where(j => !j.Contains("\\dependencies\\", StringComparison.OrdinalIgnoreCase)).ToList(); } catch { continue; } // launcher-bundled libraries (Lunar) are not on Modrinth
            foreach (var j in jars)
                try { var h = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(File.ReadAllBytes(j))).ToLowerInvariant(); byHash[h] = j; paths.Add((h, j)); } catch { }
        }
        if (byHash.Count == 0) yield break;

        var known = new HashSet<string>();
        string? error = null;
        foreach (var chunk in byHash.Keys.Chunk(200))
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, "https://api.modrinth.com/v2/version_files")
                { Content = new StringContent(System.Text.Json.JsonSerializer.Serialize(new { hashes = chunk, algorithm = "sha1" }), Encoding.UTF8, "application/json") };
                req.Headers.UserAgent.ParseAdd($"ElysiaSS/{Tool.Version}");
                using var r = Http.Send(req);
                if (!r.IsSuccessStatusCode) { error = $"HTTP {(int)r.StatusCode}"; break; }
                using var doc = System.Text.Json.JsonDocument.Parse(r.Content.ReadAsStream());
                foreach (var p in doc.RootElement.EnumerateObject()) known.Add(p.Name.ToLowerInvariant());
            }
            catch (Exception e) { error = e.Message; break; }
        }
        KnownPaths = paths.Where(p => known.Contains(p.Hash)).Select(p => p.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (error is not null) { yield return new Finding(Name, Severity.Info, "Modrinth check skipped", $"{error} (offline?)"); yield break; }

        foreach (var (h, path) in byHash.Where(kv => !known.Contains(kv.Key)))
            yield return new Finding(Name, Severity.Info, $"Mod unknown to Modrinth: {Path.GetFileName(path)}", $"{path} — sha1 {h} — not a Modrinth release (CurseForge-only, private build or cheat): have it inspected.", File.GetLastWriteTime(path), "mod");
        yield return new Finding(Name, Severity.Info, "Modrinth check done", $"{known.Count}/{byHash.Count} jar(s) recognised (only their SHA-1 was sent to api.modrinth.com)");
    }
}
