namespace SsTool.Core;

public enum Severity { Info, Low, Medium, High }

/// <summary>One piece of evidence. Kind: "connection" (server session), "trace" (forensic trace of a known cheat), "correlation". Every module returns these, scoring/report consume them.</summary>
public sealed record Finding(string Module, Severity Severity, string Title, string Evidence, DateTimeOffset? Time = null, string? Kind = null);

/// <summary>A Minecraft game directory found on disk, and which launcher it seems to belong to.</summary>
public sealed record GameDir(string Path, string Launcher);

public sealed record ScanContext(IReadOnlyList<GameDir> GameDirs);

/// <summary>Modules must be read-only: never write, delete or modify anything on the player's PC.</summary>
public interface IScanModule
{
    string Name { get; }
    IEnumerable<Finding> Run(ScanContext ctx);
}
