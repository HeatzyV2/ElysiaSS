using System.Management;
using System.Text.RegularExpressions;

namespace SsTool.Core;

public static class ProcessInfo
{
    public static int Parent(int pid)
    {
        try
        {
            using var s = new ManagementObjectSearcher($"SELECT ParentProcessId FROM Win32_Process WHERE ProcessId={pid}");
            foreach (ManagementObject o in s.Get()) return (int)(uint)o["ParentProcessId"];
        }
        catch { }
        return -1;
    }

    /// <summary>Command line of a process through WMI, null if unavailable.</summary>
    public static string? CommandLine(int pid)
    {
        try
        {
            using var s = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId={pid}");
            foreach (ManagementObject o in s.Get()) return o["CommandLine"] as string;
        }
        catch { }
        return null;
    }
}

/// <summary>Rules shared by the scan (running processes) and the live monitor (new processes), so both judge the same way.</summary>
public static partial class ProcessRules
{
    [GeneratedRegex(@"(?:^|\s)-jar\s+(?:""([^""]+)""|(\S+))", RegexOptions.IgnoreCase)]
    private static partial Regex JarRx();
    static readonly string[] UserFolders = { @"\Desktop\", @"\Downloads\", @"\AppData\Local\Temp\", @"\Temp\" };

    static bool InUserFolder(string path) => UserFolders.Any(d => path.Contains(d, StringComparison.OrdinalIgnoreCase));

    /// <summary>Known cheat / autoclicker / macro names, and unsigned programs running from user folders.</summary>
    public static IEnumerable<(Severity Sev, string Title, string Evidence)> Generic(string name, string? path, Signatures sigs)
    {
        if (sigs.MatchName(name, weak: false) is { } m) yield return (m.Sev, $"Running: {m.Entry.Name} ({m.Entry.Category})", $"{name} {path} — {m.Why}");
        else if (path is not null && InUserFolder(path) && Authenticode.Signer(path) is null)
            yield return (Severity.Low, "Unsigned program running from a user folder", $"{name} {path}");
    }

    /// <summary>
    /// Minecraft is launched with -cp and a main class, never with -jar. A java process started with -jar is therefore either
    /// a launcher/server or a loader/injector run next to the game (that is how a "jar" cheat attaches to the JVM): always shown.
    /// </summary>
    public static IEnumerable<(Severity Sev, string Title, string Evidence)> JavaRules(string cmd, Signatures sigs)
    {
        var m = JarRx().Match(cmd);
        if (m.Success)
        {
            var jar = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
            var sig = sigs.MatchName(Path.GetFileNameWithoutExtension(jar), weak: false);
            var user = InUserFolder(jar);
            yield return (sig?.Sev ?? (user ? Severity.Medium : Severity.Low),
                sig is { } s ? $"Java -jar: {s.Entry.Name}" : "Java started with -jar (not a normal Minecraft launch)",
                $"{jar}{(user ? " (user folder)" : "")} — may be legitimate (server, launcher), check what it is");
        }
        foreach (var (sev, why) in CmdLine.Flags(cmd, sigs)) yield return (sev, "Suspicious JVM argument", why);
    }
}
