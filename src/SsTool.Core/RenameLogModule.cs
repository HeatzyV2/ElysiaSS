using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SsTool.Core;

/// <summary>
/// Logs file RENAMES from the NTFS USN journal (old name -> new name, with the folder), because renaming a cheat is the first bypass:
/// "meteor-client.jar" becomes "sodium-extra.jar", "x.jar" becomes "x.txt" and back. Also tells when the journal itself looks wiped
/// and when Windows event logs were cleared. Read-only, needs administrator.
/// </summary>
public sealed class RenameLogModule(Signatures sigs, string drive = "C") : IScanModule
{
    public string Name => "Rename log";
    const uint RenameOld = 0x1000, RenameNew = 0x2000;
    const int MaxEvents = 3000; // a rename storm (installer, update) must not bury the staff
    static readonly string[] Exe = { ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat", ".cmd", ".ps1", ".ahk", ".lua", ".disabled", ".off", ".msi", ".scr", ".lnk" };

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern SafeFileHandle OpenFileById(SafeFileHandle hint, ref FileIdDesc id, uint access, uint share, IntPtr sec, uint flags);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint len, uint flags);
    [StructLayout(LayoutKind.Sequential)] struct FileIdDesc { public int Size; public int Type; public long FileId; public long Pad; }

    static string? FolderOf(SafeFileHandle vol, long parent, Dictionary<long, string?> cache)
    {
        if (cache.TryGetValue(parent, out var c)) return c;
        string? path = null;
        try
        {
            var d = new FileIdDesc { Size = 24, Type = 0, FileId = parent };
            using var h = OpenFileById(vol, ref d, 0x80, 7, IntPtr.Zero, 0x02000000);
            if (!h.IsInvalid) { var sb = new StringBuilder(520); if (GetFinalPathNameByHandleW(h, sb, 520, 0) > 0) path = sb.ToString().Replace(@"\\?\", ""); }
        }
        catch { }
        return cache[parent] = path; // a deleted folder cannot be resolved: null
    }

    /// <summary>Pairs RENAME_OLD_NAME and RENAME_NEW_NAME records of the same file (same FRN) into old -> new.</summary>
    public static void Collect(byte[] buf, int got, Dictionary<long, (string Name, long Parent)> pending, List<(string Old, string New, long Parent, DateTimeOffset Time)> renames, ref DateTimeOffset? first)
    {
        int o = 8; // first 8 bytes = next USN
        while (o + 60 <= got)
        {
            int len = BitConverter.ToInt32(buf, o);
            if (len <= 0 || o + len > got) break;
            if (BitConverter.ToUInt16(buf, o + 4) == 2 && Forensics.FileTime(BitConverter.ToInt64(buf, o + 32)) is { } t)
            {
                first ??= t;
                var reason = BitConverter.ToUInt32(buf, o + 40);
                if ((reason & (RenameOld | RenameNew)) != 0)
                {
                    long frn = BitConverter.ToInt64(buf, o + 8), parent = BitConverter.ToInt64(buf, o + 16);
                    var name = Encoding.Unicode.GetString(buf, o + BitConverter.ToUInt16(buf, o + 58), BitConverter.ToUInt16(buf, o + 56));
                    if ((reason & RenameOld) != 0) pending[frn] = (name, parent);
                    else if (pending.Remove(frn, out var old) && !old.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                        renames.Add((old.Name, name, parent, t));
                }
            }
            o += len;
        }
    }

    static string Ext(string n) => Path.GetExtension(n).ToLowerInvariant();
    // Extensions downloads, updaters and launchers use on their own: going through them is not a disguise.
    static readonly string[] Transit = { ".tmp", ".temp", ".crdownload", ".part", ".partial", ".download", ".opdownload", ".old", ".bak", ".new", ".disabled", ".off", ".pending", ".update" };
    /// <summary>A program that became something else (.jar -> .txt) or the reverse.</summary>
    public static bool Disguised(string oldName, string newName)
    {
        static bool Prog(string e) => e is ".jar" or ".exe" or ".dll";
        string a = Ext(oldName), b = Ext(newName);
        return Prog(a) != Prog(b) && !Transit.Contains(a) && !Transit.Contains(b) && !Exe.Contains(Prog(a) ? b : a) && !newName.StartsWith("$R") && !oldName.StartsWith("$R");
    }
    static bool Relevant(string n) => Exe.Contains(Ext(n)) || n.Contains(".jar", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        foreach (var f in Tamper()) yield return f;

        using var h = CreateFileW($@"\\.\{drive}:", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) { yield return Forensics.Skipped(Name, "access denied, run as administrator"); yield break; }
        var info = new byte[56];
        if (!DeviceIoControl(h, 0x900f4, [], 0, info, info.Length, out _, IntPtr.Zero)) { yield return Forensics.Skipped(Name, "USN journal not available"); yield break; }
        long id = BitConverter.ToInt64(info, 0), start = BitConverter.ToInt64(info, 8), end = BitConverter.ToInt64(info, 16);

        var pending = new Dictionary<long, (string Name, long Parent)>();
        var folders = new Dictionary<long, string?>();
        var renames = new List<(string Old, string New, long Parent, DateTimeOffset Time)>();
        DateTimeOffset? first = null;
        var buf = new byte[1 << 20];
        while (start < end)
        {
            var req = new byte[40];
            BitConverter.GetBytes(start).CopyTo(req, 0);
            BitConverter.GetBytes(0xFFFFFFFFu).CopyTo(req, 8);
            BitConverter.GetBytes(id).CopyTo(req, 32);
            if (!DeviceIoControl(h, 0x900bb, req, req.Length, buf, buf.Length, out int got, IntPtr.Zero) || got <= 8) break;
            start = BitConverter.ToInt64(buf, 0);
            Collect(buf, got, pending, renames, ref first);
        }

        yield return first is { } f0
            ? new Finding(Name, first > DateTimeOffset.Now.AddHours(-1) ? Severity.Medium : Severity.Info, "USN journal coverage",
                $"Oldest record: {f0:yyyy-MM-dd HH:mm}. {(first > DateTimeOffset.Now.AddHours(-1) ? "Less than 1 h of history: the journal was probably wiped (fsutil usn deletejournal) right before the check." : "Renames before this date are not visible.")}")
            : new Finding(Name, Severity.Medium, "USN journal is empty", "No record at all: the journal was probably wiped right before the check.");

        int shown = 0;
        foreach (var r in renames.Where(r => (Relevant(r.Old) || Relevant(r.New)) && !(ModrinthApp.Owns(r.Old) && ModrinthApp.Owns(r.New))).OrderByDescending(r => r.Time))
        {
            var folder = FolderOf(h, r.Parent, folders);
            var oldHit = sigs.MatchName(Path.GetFileNameWithoutExtension(r.Old));
            var newHit = sigs.MatchName(Path.GetFileNameWithoutExtension(r.New));
            var disguise = Disguised(r.Old, r.New) && (folder is null || folder.Contains(@"\Users\", StringComparison.OrdinalIgnoreCase) || !folder.StartsWith(drive + ":\\Windows", StringComparison.OrdinalIgnoreCase) && !folder.Contains(@"\Program Files", StringComparison.OrdinalIgnoreCase));
            var inGame = folder is not null && ctx.GameDirs.Any(g => folder.StartsWith(g.Path, StringComparison.OrdinalIgnoreCase));
            var (sev, why) =
                oldHit is { } oh && newHit is null ? (oh.Sev, $"KNOWN CHEAT NAME RENAMED TO SOMETHING ELSE ({oh.Entry.Name})") :
                newHit is { } nh ? (nh.Sev, $"renamed to a known cheat name ({nh.Entry.Name})") :
                disguise ? (Severity.Medium, $"extension changed {Ext(r.Old)} -> {(Ext(r.New).Length == 0 ? "(none)" : Ext(r.New))} (from {(Ext(r.Old).Length == 0 ? "no extension" : Ext(r.Old))})") :
                inGame && (Ext(r.Old) == ".jar" || Ext(r.New) == ".jar") ? (Severity.Low, "renamed inside a Minecraft folder") :
                (Severity.Info, "renamed");
            if (shown++ >= MaxEvents) { yield return new Finding(Name, Severity.Info, "Rename log truncated", $"Only the {MaxEvents} most recent renames are shown."); yield break; }
            yield return new Finding(Name, sev, $"Renamed: {r.Old}  →  {r.New}", $"{(folder ?? "(folder deleted or unreadable)")} — {why}", r.Time, sev >= Severity.Medium ? "trace" : "rename");
        }
    }

    /// <summary>Cleared Windows event logs (System 104, Security 1102) in the last 7 days: a way to erase traces.</summary>
    IEnumerable<Finding> Tamper()
    {
        foreach (var (log, ev) in new[] { ("System", 104), ("Security", 1102) })
        {
            var found = new List<Finding>();
            try
            {
                var q = new EventLogQuery(log, PathType.LogName, $"*[System[(EventID={ev}) and TimeCreated[timediff(@SystemTime) <= 604800000]]]");
                using var rd = new EventLogReader(q);
                for (var e = rd.ReadEvent(); e is not null; e = rd.ReadEvent())
                    using (e) found.Add(new Finding(Name, Severity.Medium, $"Windows {log} event log was cleared", $"Event {ev} at {e.TimeCreated:yyyy-MM-dd HH:mm}: someone erased traces", e.TimeCreated is { } tc ? new DateTimeOffset(tc) : null, "trace"));
            }
            catch { }
            foreach (var f in found) yield return f;
        }
    }
}
