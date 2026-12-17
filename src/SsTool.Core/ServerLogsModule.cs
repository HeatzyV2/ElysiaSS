using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>Finds every connection to a server matching the keyword (default "elysiasmp") in game logs and servers.dat.</summary>
public sealed partial class ServerLogsModule(string keyword = "elysiasmp") : IScanModule
{
    public string Name => "Server connections";

    [GeneratedRegex(@"^\[(\d\d):(\d\d):(\d\d)\].*?Connecting to (\S+?)(,|\s|$)", RegexOptions.IgnoreCase)]
    private static partial Regex ConnectLine();
    [GeneratedRegex(@"^(\d{4})-(\d\d)-(\d\d)")]
    private static partial Regex DateInName();

    public IEnumerable<Finding> Run(ScanContext ctx)
    {
        foreach (var g in ctx.GameDirs)
        {
            foreach (var f in ScanServersDat(g)) yield return f;
            var logs = Path.Combine(g.Path, "logs");
            if (!Directory.Exists(logs)) continue;
            foreach (var file in Directory.EnumerateFiles(logs, "*.log*").Where(f => f.EndsWith(".log") || f.EndsWith(".log.gz")))
                foreach (var f in ScanLog(g, file)) yield return f;
        }
    }

    IEnumerable<Finding> ScanServersDat(GameDir g)
    {
        var p = Path.Combine(g.Path, "servers.dat");
        if (!File.Exists(p)) yield break;
        byte[] bytes;
        try { bytes = ReadAll(p); } catch { yield break; }
        // NBT stores strings as plain UTF-8, a substring search is enough.
        if (Encoding.UTF8.GetString(bytes).Contains(keyword, StringComparison.OrdinalIgnoreCase))
            yield return new Finding(Name, Severity.Info, $"{keyword} saved in server list ({g.Launcher})", p, File.GetLastWriteTime(p), "server-list");
    }

    IEnumerable<Finding> ScanLog(GameDir g, string file)
    {
        string[] lines;
        try { lines = ReadLines(file); } catch { yield break; }
        var name = Path.GetFileName(file);
        var m = DateInName().Match(name);
        var day = m.Success
            ? new DateTime(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), int.Parse(m.Groups[3].Value))
            : File.GetLastWriteTime(file).Date; // latest.log has no date in its lines or name
        foreach (var line in lines)
        {
            var c = ConnectLine().Match(line);
            if (!c.Success || !c.Groups[4].Value.Contains(keyword, StringComparison.OrdinalIgnoreCase)) continue;
            var t = day + new TimeSpan(int.Parse(c.Groups[1].Value), int.Parse(c.Groups[2].Value), int.Parse(c.Groups[3].Value));
            yield return new Finding(Name, Severity.Info, $"Connection to {c.Groups[4].Value} ({g.Launcher})", $"{file}: {line.Trim()}", new DateTimeOffset(t), "connection");
        }
    }

    // FileShare.ReadWrite: latest.log is locked for writing while the game runs.
    static byte[] ReadAll(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var ms = new MemoryStream();
        fs.CopyTo(ms);
        return ms.ToArray();
    }

    static string[] ReadLines(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Stream s = path.EndsWith(".gz") ? new GZipStream(fs, CompressionMode.Decompress) : fs;
        using var r = new StreamReader(s, Encoding.UTF8);
        return r.ReadToEnd().Split('\n');
    }
}
