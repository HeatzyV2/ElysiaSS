using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace SsTool.Core;

/// <summary>
/// theseus.jar is the Modrinth App's own agent: unpacked in Temp\.tmpXXXXXX, kept in meta\launcher-files. Not worth a line.
/// Name AND place are required, and its content is still compared with known cheats, so naming a cheat theseus.jar hides nothing.
/// </summary>
public static class ModrinthApp
{
    static readonly System.Text.RegularExpressions.Regex Own = new(@"(^|\\meta\\launcher-files\\|\\Temp\\\.tmp[a-z0-9]{6}\\)theseus(-[0-9a-f]{40})?\.jar$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    public static bool Owns(string path) => Own.IsMatch(path);
}

/// <summary>Shared helpers for forensic modules. All of them only READ (live registry / files); nothing is written.</summary>
public static class Forensics
{
    public const string ModuleName = "Windows forensics";

    public static bool IsAdmin() => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    /// <summary>A finding if the executable/file name in <paramref name="path"/> matches a known cheat, else null.</summary>
    public static Finding? Hit(Signatures sigs, string source, string path, DateTimeOffset? time)
    {
        var name = Path.GetFileNameWithoutExtension(path.TrimEnd('\\'));
        if (string.IsNullOrEmpty(name) || sigs.MatchName(name) is not { } m) return null;
        return new Finding(ModuleName, m.Sev, $"Trace of {m.Entry.Name} ({source})", $"{path} — {m.Why}", time, "trace");
    }

    /// <summary>Known-cheat match on any file type, plus EVERY .jar even if unknown: a cheat missing from the list must not slip through.</summary>
    public static Finding? JarOrHit(Signatures sigs, string source, string path, DateTimeOffset? time) =>
        Hit(sigs, source, path, time)
        ?? (path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && !ModrinthApp.Owns(path) ? new Finding(ModuleName, Severity.Info, $".jar not in signature list ({source})", path, time, "jar") : null);

    public static Finding Skipped(string what, string why) => new(ModuleName, Severity.Info, $"{what} not analysed", why);

    public static DateTimeOffset? FileTime(long ft) => ft > 0 && ft < 2650467743999999999 ? DateTimeOffset.FromFileTime(ft) : null;

    public static string Rot13(string s) => string.Create(s.Length, s, (span, src) =>
    {
        for (int i = 0; i < src.Length; i++)
        {
            var c = src[i];
            span[i] = c is >= 'a' and <= 'z' ? (char)('a' + (c - 'a' + 13) % 26) : c is >= 'A' and <= 'Z' ? (char)('A' + (c - 'A' + 13) % 26) : c;
        }
    });

    public static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        try { return Directory.EnumerateFiles(dir, pattern).ToList(); } catch { return []; }
    }
}

/// <summary>Prefetch: which executables ran. File name = EXE-HASH.pf, creation ≈ first run, last write ≈ last run. Needs admin.</summary>
public sealed class PrefetchModule(Signatures sigs, string dir = @"C:\Windows\Prefetch") : IScanModule
{
    public string Name => "Prefetch";
    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        if (!Directory.Exists(dir)) { yield return Forensics.Skipped("Prefetch", "folder missing (Prefetch disabled, or an SSD with the service off — itself worth noting)"); yield break; }
        List<string>? files = null;
        try { files = Directory.EnumerateFiles(dir, "*.pf").ToList(); } catch { }
        if (files is null) { yield return Forensics.Skipped("Prefetch", "access denied, run as administrator"); yield break; }
        foreach (var f in files)
        {
            var n = Path.GetFileNameWithoutExtension(f);
            var exe = n.Contains('-') ? n[..n.LastIndexOf('-')] : n;
            if (Forensics.Hit(sigs, "Prefetch", exe, File.GetLastWriteTime(f)) is { } h)
                yield return h with { Evidence = $"{f} — first seen {File.GetCreationTime(f):yyyy-MM-dd HH:mm}, last run {File.GetLastWriteTime(f):yyyy-MM-dd HH:mm}" };
        }
    }
}

/// <summary>UserAssist, BAM, MuiCache, Compatibility Assistant: programs the user ran, even if deleted since.</summary>
public sealed class RegistryExecutionModule(Signatures sigs) : IScanModule
{
    public string Name => "Registry execution history";

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        foreach (var f in UserAssist()) yield return f;
        foreach (var f in Bam()) yield return f;
        foreach (var f in NamesOnly("MuiCache", Registry.CurrentUser, @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", trim: true)) yield return f;
        foreach (var f in NamesOnly("Compatibility Assistant", Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store")) yield return f;
        foreach (var f in NamesOnly("AppCompat Layers", Registry.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers")) yield return f;
    }

    IEnumerable<Finding> UserAssist()
    {
        using var root = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
        foreach (var guid in root?.GetSubKeyNames() ?? [])
        {
            using var count = root!.OpenSubKey(guid + @"\Count");
            foreach (var v in count?.GetValueNames() ?? [])
            {
                var path = Forensics.Rot13(v);
                if (count!.GetValue(v) is not byte[] d || d.Length < 68) continue;
                if (Forensics.Hit(sigs, "UserAssist", path, Forensics.FileTime(BitConverter.ToInt64(d, 60))) is { } h)
                {
                    var runs = BitConverter.ToUInt32(d, 4);
                    // never run = only seen/pinned, not proof of use
                    yield return h with { Evidence = $"{path} — run {runs} time(s)", Severity = runs == 0 ? Severity.Info : h.Severity };
                }
            }
        }
    }

    IEnumerable<Finding> Bam()
    {
        RegistryKey? root = null;
        try { root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"); } catch { }
        if (root is null) { yield return Forensics.Skipped("BAM", "key missing or access denied, run as administrator"); yield break; }
        using (root)
            foreach (var sid in root.GetSubKeyNames())
            {
                using var k = root.OpenSubKey(sid);
                foreach (var v in k?.GetValueNames() ?? [])
                    if (k!.GetValue(v) is byte[] { Length: >= 8 } d && Forensics.Hit(sigs, "BAM", v, Forensics.FileTime(BitConverter.ToInt64(d, 0))) is { } h)
                        yield return h;
            }
    }

    IEnumerable<Finding> NamesOnly(string source, RegistryKey hive, string path, bool trim = false)
    {
        using var k = hive.OpenSubKey(path);
        foreach (var v in (k?.GetValueNames() ?? []).Select(v => trim ? v.Replace(".FriendlyAppName", "").Replace(".ApplicationCompany", "") : v).Distinct())
            if (Forensics.Hit(sigs, source, v, null) is { } h) yield return h;
    }
}

/// <summary>Recent files (.lnk files Windows creates when something is opened). Name = target name, last write = last opening.</summary>
public sealed class RecentFilesModule(Signatures sigs, string? dir = null) : IScanModule
{
    public string Name => "Recent files / LNK";
    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        dir ??= Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Recent");
        foreach (var f in Forensics.SafeFiles(dir, "*.lnk"))
            if (Forensics.JarOrHit(sigs, "Recent file (LNK)", Path.GetFileNameWithoutExtension(f), File.GetLastWriteTime(f)) is { } h)
                yield return h with { Evidence = f };
    }
}

/// <summary>USB storage devices ever plugged in (informational) + every .jar currently on a removable drive.</summary>
public sealed class UsbModule(Signatures sigs) : IScanModule
{
    public string Name => "USB devices";
    static readonly EnumerationOptions Rec = new() { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady))
            foreach (var f in Forensics.SafeFiles(d.RootDirectory.FullName, "*.jar").Concat(JarsDeep(d.RootDirectory.FullName)).Distinct())
                if (Forensics.JarOrHit(sigs, $"Removable drive {d.Name}", f, File.GetLastWriteTime(f)) is { } h) yield return h;
        RegistryKey? k = null;
        try { k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USBSTOR"); } catch { }
        if (k is null) { yield return Forensics.Skipped("USB history", "key missing or access denied"); yield break; }
        using (k)
            foreach (var dev in k.GetSubKeyNames())
                yield return new Finding(Forensics.ModuleName, Severity.Info, "USB storage device seen", dev);
    }

    static IEnumerable<string> JarsDeep(string root)
    {
        try { return Directory.EnumerateFiles(root, "*.jar", Rec).ToList(); } catch { return []; }
    }
}

/// <summary>Recycle Bin: $I files hold the original path and deletion time of what the player deleted.</summary>
public sealed class RecycleBinModule(Signatures sigs, IEnumerable<string>? roots = null) : IScanModule
{
    public string Name => "Recycle Bin";
    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        roots ??= DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => Path.Combine(d.RootDirectory.FullName, "$Recycle.Bin"));
        foreach (var root in roots)
        {
            IEnumerable<string> sids;
            try { sids = Directory.EnumerateDirectories(root).ToList(); } catch { continue; }
            foreach (var sid in sids)
                foreach (var f in Forensics.SafeFiles(sid, "$I*"))
                    if (Parse(f) is { } e && Forensics.JarOrHit(sigs, "Recycle Bin", e.Path, e.Deleted) is { } h)
                        yield return h with { Title = h.Title.Replace("Trace of", "Deleted file:"), Evidence = $"{e.Path} — deleted {e.Deleted:yyyy-MM-dd HH:mm}" };
        }
    }

    /// <summary>$I layout: version(8) size(8) deletion FILETIME(8) then path (v2: length(4)+UTF-16, v1: fixed 520 bytes).</summary>
    public static (string Path, DateTimeOffset? Deleted)? Parse(string file)
    {
        try
        {
            var b = File.ReadAllBytes(file);
            if (b.Length < 28) return null;
            var path = BitConverter.ToInt64(b, 0) == 2
                ? Encoding.Unicode.GetString(b, 28, Math.Min(b.Length - 28, Math.Max(0, BitConverter.ToInt32(b, 24)) * 2))
                : Encoding.Unicode.GetString(b, 24, b.Length - 24);
            return (path.TrimEnd('\0'), Forensics.FileTime(BitConverter.ToInt64(b, 16)));
        }
        catch { return null; }
    }
}
