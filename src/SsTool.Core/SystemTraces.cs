using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace SsTool.Core;

/// <summary>Programs holding a handle on the game that lets them read or write its memory: injectors, external cheats. Handles are only listed, nothing is changed.</summary>
public sealed class GameHandlesModule(Signatures sigs) : IScanModule
{
    public string Name => "Programs touching the game";
    const uint VmWrite = 0x20, VmOperation = 0x8, CreateThread = 0x2, VmRead = 0x10;
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int need);
    [DllImport("kernel32.dll")] static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool DuplicateHandle(SafeProcessHandle src, IntPtr h, IntPtr dst, out IntPtr dup, uint access, bool inherit, uint opt);
    [DllImport("kernel32.dll")] static extern int GetProcessId(IntPtr h);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    static readonly Regex Interpreter = new(@"^(powershell|pwsh|python[\w.]*|javaw?|cmd|wscript|cscript|mshta|rundll32|node|autohotkey\w*)$", RegexOptions.IgnoreCase);

    /// <summary>pid -> access rights it holds on <paramref name="target"/>.</summary>
    public static (Dictionary<int, uint> Openers, int Unreadable) Openers(int target)
    {
        var res = new Dictionary<int, uint>(); int unreadable = 0;
        using var self = Process.GetCurrentProcess(); var own = self.Handle; // a real process handle of ours: gives the "Process" type index
        int len = 1 << 22; IntPtr buf = Marshal.AllocHGlobal(len);
        try
        {
            int st;
            while ((st = NtQuerySystemInformation(64, buf, len, out var need)) == unchecked((int)0xC0000004) && len < 1 << 29) { Marshal.FreeHGlobal(buf); buf = IntPtr.Zero; len = Math.Max(need, len) + (1 << 20); buf = Marshal.AllocHGlobal(len); }
            if (st != 0) throw new Win32Exception($"handle list refused (0x{st:X})");
            long count = Marshal.ReadInt64(buf); int type = -1;
            // entry (40 bytes): object, pid, handle, access(4), backtrace(2), type(2), attributes(4), reserved(4)
            for (long i = 0; i < count && type < 0; i++) { var e = buf + (nint)(16 + i * 40); if (Marshal.ReadInt64(e, 8) == self.Id && Marshal.ReadInt64(e, 16) == own.ToInt64()) type = (ushort)Marshal.ReadInt16(e, 30); }
            if (type < 0) throw new Win32Exception("process handle type not found");
            var owners = new Dictionary<int, SafeProcessHandle>();
            try
            {
                for (long i = 0; i < count; i++)
                {
                    var e = buf + (nint)(16 + i * 40); int pid = (int)Marshal.ReadInt64(e, 8); uint access = (uint)Marshal.ReadInt32(e, 24);
                    if ((ushort)Marshal.ReadInt16(e, 30) != type || pid == self.Id || pid == target || pid <= 4 || (access & (VmWrite | VmOperation | CreateThread | VmRead)) == 0) continue;
                    if (!owners.TryGetValue(pid, out var o)) { owners[pid] = o = OpenProcess(0x40, false, pid); if (o.IsInvalid) unreadable++; }
                    if (o.IsInvalid || !DuplicateHandle(o, (IntPtr)Marshal.ReadInt64(e, 16), new IntPtr(-1), out var d, 0x1000, false, 0)) continue;
                    try { if (GetProcessId(d) == target) res[pid] = res.GetValueOrDefault(pid) | access; } finally { CloseHandle(d); }
                }
            }
            finally { foreach (var o in owners.Values) o.Dispose(); }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return (res, unreadable);
    }

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        var games = Process.GetProcesses().Where(p => p.ProcessName.ToLowerInvariant() is "java" or "javaw" && MinecraftProcessModule.IsGame(ProcessInfo.CommandLine(p.Id) ?? "")).ToList();
        if (games.Count == 0) { yield return new Finding(Name, Severity.Info, "Minecraft is not running", "Start the game and rerun: programs that read or modify it cannot be seen otherwise."); yield break; }
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\";
        foreach (var g in games)
        {
            Dictionary<int, uint> openers; int unreadable; string? err = null;
            try { (openers, unreadable) = Openers(g.Id); } catch (Exception e) { openers = []; unreadable = 0; err = e.Message; }
            if (err is not null) { yield return Forensics.Skipped(Name, err); continue; }
            var parent = ProcessInfo.Parent(g.Id); // the launcher that started the game always holds full rights on it
            foreach (var (pid, access) in openers)
            {
                string name = $"PID {pid}"; string? path = null;
                try { using var p = Process.GetProcessById(pid); name = p.ProcessName; path = p.MainModule?.FileName; } catch { }
                bool write = (access & (VmWrite | VmOperation | CreateThread)) != 0, script = Interpreter.IsMatch(name);
                var signer = path is null || script ? null : Authenticode.Signer(path);
                var system = path is not null && !script && path.StartsWith(windows, StringComparison.OrdinalIgnoreCase);
                var sev = sigs.MatchName(name, weak: false) is not null ? Severity.High : system || signer is not null || (pid == parent && !script) ? Severity.Info : path is null ? Severity.Low : write && pid != parent ? Severity.High : Severity.Medium; // a launcher can be a script: to check, not proof
                yield return new Finding(Name, sev, $"{(write ? "Can MODIFY" : "READS")} Minecraft: {name}",
                    $"PID {pid} {path ?? "(path unreadable)"} — rights 0x{access:X} on the game (PID {g.Id}) — {(pid == parent ? "started the game (launcher), " : "")}{(system ? "Windows program" : signer is not null ? $"signed {signer}" : "NOT signed or a script host")}{(script ? " — " + ProcessInfo.CommandLine(pid) : "")}", null, "process");
            }
            yield return new Finding(Name, Severity.Info, $"Handles on the game checked (PID {g.Id})", $"{openers.Count} program(s) can read or write it{(unreadable > 0 ? $", {unreadable} protected program(s) not verifiable" : "")}");
        }
    }
}

/// <summary>Traces left outside the files: jars Java really ran (Prefetch), global JVM options, Defender exclusions and detections, cheat sites in the DNS cache.</summary>
public sealed class SystemTracesModule(Signatures sigs) : IScanModule
{
    public string Name => "System traces";
    [DllImport("ntdll.dll")] static extern int RtlGetCompressionWorkSpaceSize(ushort fmt, out uint size, out uint frag);
    [DllImport("ntdll.dll")] static extern int RtlDecompressBufferEx(ushort fmt, byte[] dst, int dstLen, byte[] src, int srcLen, out int final, byte[] work);
    [DllImport("dnsapi.dll")] static extern bool DnsGetCacheDataTable(out IntPtr table);
    [DllImport("dnsapi.dll")] static extern void DnsFree(IntPtr p, int type);

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        foreach (var part in new Func<IEnumerable<Finding>>[] { JavaPrefetch, JvmOptions, Defender, Dns })
        {
            List<Finding> l = [];
            try { foreach (var f in part()) l.Add(f); } catch (Exception e) { l.Add(Forensics.Skipped(part.Method.Name, e.Message)); }
            foreach (var f in l) yield return f;
        }
    }

    /// <summary>Windows 10+ Prefetch is "MAM\x04" + size + Xpress-Huffman data.</summary>
    public static byte[]? Unpack(byte[] b)
    {
        if (b.Length < 8 || b[0] != 'M' || b[1] != 'A' || b[2] != 'M') return b;
        int size = BitConverter.ToInt32(b, 4), start = (b[3] & 0x80) != 0 ? 12 : 8; // 0x80: a CRC follows the size
        if (size is <= 0 or > 64 << 20 || RtlGetCompressionWorkSpaceSize(4, out var ws, out _) != 0) return null;
        var o = new byte[size];
        return RtlDecompressBufferEx(4, o, size, b[start..], b.Length - start, out _, new byte[ws]) == 0 ? o : null;
    }

    /// <summary>Paths of the jars in a Java prefetch file: what java opened in its first seconds, still there after the jar was deleted.</summary>
    public static IEnumerable<string> JarsIn(byte[] pf) =>
        Regex.Matches(Encoding.Unicode.GetString(pf), @"\\[^\0:*?""<>|]{3,400}?\.JAR(?=\0)", RegexOptions.IgnoreCase).Select(m => m.Value).Distinct(StringComparer.OrdinalIgnoreCase);

    IEnumerable<Finding> JavaPrefetch()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in Directory.EnumerateFiles(@"C:\Windows\Prefetch", "JAVA*.pf"))
        {
            if (Unpack(File.ReadAllBytes(f)) is not { } b) continue;
            foreach (var jar in JarsIn(b))
            {
                // \VOLUME{...}\USERS\X\DOWNLOADS\A.JAR -> \USERS\X\DOWNLOADS\A.JAR
                var p = Regex.Replace(jar, @"^\\(VOLUME\{[^}]+\}|DEVICE\\HARDDISKVOLUME\d+)", "", RegexOptions.IgnoreCase);
                if (!seen.Add(p)) continue;
                var hit = sigs.MatchName(Path.GetFileNameWithoutExtension(p), weak: false);
                var user = Regex.IsMatch(p, @"\\(DOWNLOADS|DESKTOP|DOCUMENTS|TEMP|\$RECYCLE\.BIN)\\", RegexOptions.IgnoreCase);
                if (hit is null && !user) continue; // launcher libraries
                var gone = !DriveInfo.GetDrives().Where(d => d.IsReady).Any(d => File.Exists(d.Name.TrimEnd('\\') + p));
                yield return new Finding(Name, hit?.Sev ?? (gone ? Severity.Medium : Severity.Low), $"Java ran a jar from a user folder: {Path.GetFileName(p)}{(gone ? " (DELETED since)" : "")}", $"{p} — from {Path.GetFileName(f)}{(hit is { } h ? $" — {h.Entry.Name}" : "")}", File.GetLastWriteTime(f), "trace");
            }
        }
    }

    /// <summary>JAVA_TOOL_OPTIONS and friends inject an agent in EVERY Java program without showing on the game's command line.</summary>
    IEnumerable<Finding> JvmOptions()
    {
        foreach (var (hive, path) in new[] { (Registry.CurrentUser, "Environment"), (Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment") })
        {
            using var k = hive.OpenSubKey(path);
            foreach (var n in new[] { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" })
                if (k?.GetValue(n) is string { Length: > 0 } v)
                    yield return new Finding(Name, Regex.IsMatch(v, "-javaagent|-agentpath|-agentlib|addMods|bootclasspath") ? Severity.High : Severity.Low, $"Global Java option {n}", $"{v} — applied to every Java program, Minecraft included");
        }
    }

    IEnumerable<Finding> Defender()
    {
        foreach (var kind in new[] { "Paths", "Processes", "Extensions" })
        {
            RegistryKey? k = null; bool denied = false;
            try { k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\" + kind); } catch { denied = true; }
            if (denied) { yield return Forensics.Skipped("Defender exclusions", "access denied, run as administrator"); break; }
            using (k)
                foreach (var v in k?.GetValueNames() ?? [])
                    yield return new Finding(Name, sigs.MatchName(Path.GetFileNameWithoutExtension(v), weak: false)?.Sev ?? (v.TrimStart('.').Equals("jar", StringComparison.OrdinalIgnoreCase) ? Severity.Medium : Severity.Low), $"Antivirus exclusion: {v}", $"Defender does not scan it ({kind}). Cheat loaders ask for this: ask the player why.");
        }
        var q = new EventLogQuery("Microsoft-Windows-Windows Defender/Operational", PathType.LogName, "*[System[(EventID=1116) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]");
        using var rd = new EventLogReader(q); var seen = new HashSet<string>();
        for (var e = rd.ReadEvent(); e is not null; e = rd.ReadEvent())
            using (e)
            {
                var x = System.Xml.Linq.XDocument.Parse(e.ToXml());
                string D(string n) => x.Descendants().FirstOrDefault(d => d.Name.LocalName == "Data" && (string?)d.Attribute("Name") == n)?.Value ?? "";
                var threat = D("Threat Name"); var path = D("Path");
                if (seen.Add(threat + path)) yield return new Finding(Name, sigs.MatchName(Path.GetFileNameWithoutExtension(path)) is not null ? Severity.High : path.Contains(".jar", StringComparison.OrdinalIgnoreCase) ? Severity.Medium : Severity.Low, $"Defender detected: {threat}", path, e.TimeCreated is { } t ? new DateTimeOffset(t) : null, "defender");
            }
    }

    /// <summary>Only names on the cheat-site list are reported: the rest of what the player visits is never shown.</summary>
    IEnumerable<Finding> Dns()
    {
        var hits = new HashSet<string>();
        if (!DnsGetCacheDataTable(out var p)) yield break;
        while (p != IntPtr.Zero)
        {
            // DNS_CACHE_ENTRY: next, name, type(2), dataLength(2), flags(4)
            var next = Marshal.ReadIntPtr(p); var name = Marshal.ReadIntPtr(p, IntPtr.Size);
            if (name != IntPtr.Zero) { if (KnownCheats.Domain(Marshal.PtrToStringUni(name) ?? "") is { } d) hits.Add(d); DnsFree(name, 0); }
            DnsFree(p, 0); p = next;
        }
        foreach (var d in hits) yield return new Finding(Name, Severity.Medium, $"Cheat site contacted recently: {d}", "In the Windows DNS cache: a program or the browser contacted it since the last restart. Not proof of use by itself.");
    }
}
