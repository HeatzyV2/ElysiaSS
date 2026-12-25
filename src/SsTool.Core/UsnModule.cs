using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace SsTool.Core;

/// <summary>
/// NTFS USN Journal: every file create / delete / rename. Finds cheat files that were deleted or renamed before the screenshare.
/// Read-only (FSCTL_QUERY/READ_USN_JOURNAL). Needs administrator.
/// </summary>
public sealed class UsnModule(Signatures sigs, string drive = "C") : IScanModule
{
    public string Name => "USN Journal";
    const uint Create = 0x100, Delete = 0x200, RenameOld = 0x1000;
    static readonly string[] Ext = { ".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".bat" };

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        using var h = CreateFileW($@"\\.\{drive}:", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) { yield return Forensics.Skipped("USN Journal", "access denied, run as administrator"); yield break; }

        var info = new byte[56];
        if (!DeviceIoControl(h, 0x900f4, [], 0, info, info.Length, out _, IntPtr.Zero)) { yield return Forensics.Skipped("USN Journal", "journal not available on this drive"); yield break; }
        long id = BitConverter.ToInt64(info, 0), start = BitConverter.ToInt64(info, 8), end = BitConverter.ToInt64(info, 16);

        var seen = new HashSet<string>();
        var buf = new byte[1 << 20];
        while (start < end)
        {
            var req = new byte[40];
            BitConverter.GetBytes(start).CopyTo(req, 0);
            BitConverter.GetBytes(0xFFFFFFFFu).CopyTo(req, 8);
            BitConverter.GetBytes(id).CopyTo(req, 32);
            if (!DeviceIoControl(h, 0x900bb, req, req.Length, buf, buf.Length, out int got, IntPtr.Zero) || got <= 8) break;
            start = BitConverter.ToInt64(buf, 0);
            foreach (var (name, reason, time) in ParseRecords(buf, got))
            {
                // Cheap filters first: a real journal holds millions of records and almost none is an executable/archive being created, deleted or renamed.
                if ((reason & (Create | Delete | RenameOld)) == 0 || !Ext.Any(x => name.EndsWith(x, StringComparison.OrdinalIgnoreCase))) continue;
                var what = (reason & Delete) != 0 ? "deleted" : (reason & RenameOld) != 0 ? "renamed (old name)" : "created";
                if (sigs.MatchName(Path.GetFileNameWithoutExtension(name)) is { } m)
                {
                    if (seen.Add($"{name}|{what}|{time:yyyyMMddHHmm}"))
                        yield return new Finding(Forensics.ModuleName, m.Sev, $"Trace of {m.Entry.Name} (USN: {what})", $"{name} — {m.Why}", time, "trace");
                }
                // Every deleted/renamed .jar, known or not. "created" is skipped on purpose: launchers create thousands of library jars.
                else if (name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && !ModrinthApp.Owns(name) && (reason & (Delete | RenameOld)) != 0 && seen.Add($"{name}|{what}"))
                    yield return new Finding(Forensics.ModuleName, Severity.Info, $".jar not in signature list (USN: {what})", name, time, "jar");
            }
        }
    }

    /// <summary>USN_RECORD_V2: len(4) major(2) minor(2) frn(8) parent(8) usn(8) time(8) reason(4) src(4) sec(4) attr(4) nameLen(2) nameOff(2) name.</summary>
    public static IEnumerable<(string Name, uint Reason, DateTimeOffset Time)> ParseRecords(byte[] b, int length)
    {
        int o = 8; // first 8 bytes = next USN
        while (o + 60 <= length)
        {
            int len = BitConverter.ToInt32(b, o);
            if (len <= 0 || o + len > length) yield break;
            if (BitConverter.ToUInt16(b, o + 4) == 2)
            {
                var name = Encoding.Unicode.GetString(b, o + BitConverter.ToUInt16(b, o + 58), BitConverter.ToUInt16(b, o + 56));
                if (Forensics.FileTime(BitConverter.ToInt64(b, o + 32)) is { } t) yield return (name, BitConverter.ToUInt32(b, o + 40), t);
            }
            o += len;
        }
    }
}
