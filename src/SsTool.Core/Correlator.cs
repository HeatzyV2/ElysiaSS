namespace SsTool.Core;

/// <summary>Answers "did he play on the server with a cheat?": a forensic trace close in time to an elysiasmp connection.</summary>
public static class Correlator
{
    public static IEnumerable<Finding> Run(IReadOnlyList<Finding> all, TimeSpan window)
    {
        var conns = all.Where(f => f.Kind == "connection" && f.Time is not null).ToList();
        foreach (var t in all.Where(f => f.Kind == "trace" && f.Time is not null && f.Severity >= Severity.Medium)) // name-only Low traces (MuiCache, installers never run) do not escalate
        {
            var (c, delta) = conns.Select(c => (c, d: (c.Time!.Value - t.Time!.Value).Duration())).OrderBy(x => x.d).FirstOrDefault();
            if (c is null || delta > window) continue;
            yield return new Finding("Correlation", t.Severity == Severity.High ? Severity.High : Severity.Info, // being close to a connection proves nothing about an unproven item
                $"{t.Title} {(int)delta.TotalMinutes} min from an elysiasmp connection",
                $"{t.Evidence}  <->  {c.Evidence}", t.Time, "correlation");
        }
    }
}
