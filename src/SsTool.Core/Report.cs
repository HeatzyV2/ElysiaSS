using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SsTool.Core;

public static class Tool { public const string Version = "0.6.0"; }

public static class Levels
{
    /// <summary>High is reserved for a cheat recognised by its fingerprint or its own code. Everything else is only something a human must check.</summary>
    public static string Label(this Severity s) => s switch { Severity.High => "Cheat connu", Severity.Medium => "À vérifier", Severity.Low => "Faible", _ => "Info" };
}

public sealed record ReportMeta(DateTimeOffset At, bool Admin, int Instances, string? Note = null);

public sealed record Verdict(int Score, string Label, int High, int Medium, int Low);

public static class Scoring
{
    /// <summary>
    /// No score and no "cheat" verdict: only counts of what deserves a human look. Score = distinct High + Medium findings.
    /// The same finding in several instances (or the same correlation on several days) counts once. The staff decides on the evidence.
    /// </summary>
    public static Verdict Score(IEnumerable<Finding> all)
    {
        var d = all.Where(f => f.Severity > Severity.Info && f.Module != "Correlation").GroupBy(f => (f.Module, System.Text.RegularExpressions.Regex.Replace(f.Title, @" \d+ min from an elysiasmp connection$", ""))).Select(g => g.First()).ToList();
        int Count(Severity s) => d.Count(f => f.Severity == s);
        int hi = Count(Severity.High), me = Count(Severity.Medium), lo = Count(Severity.Low);
        var label = hi > 0 ? $"{hi} cheat(s) connu(s){(me > 0 ? $", {me} élément(s) à vérifier" : "")}" : me > 0 ? $"{me} élément(s) à vérifier" : "Rien de notable (vérifie quand même la liste des mods)";
        return new Verdict(hi + me, label, hi, me, lo);
    }
}

public static class ReportBuilder
{
    static readonly JsonSerializerOptions Opts = new(JsonSerializerDefaults.Web) { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    static IEnumerable<Finding> Sorted(IEnumerable<Finding> f) => f.OrderByDescending(x => x.Severity).ThenBy(x => x.Time);

    public static string Json(IReadOnlyList<Finding> all, ReportMeta meta) =>
        JsonSerializer.Serialize(new { tool = Tool.Version, meta, verdict = Scoring.Score(all), findings = Sorted(all) }, Opts);

    /// <summary>Plain text for the clipboard: the verdict and every finding above Info.</summary>
    public static string Text(IReadOnlyList<Finding> all, ReportMeta meta)
    {
        var v = Scoring.Score(all);
        var sb = new StringBuilder($"Rapport SS — {v.Label} — {meta.At:yyyy-MM-dd HH:mm}\n");
        sb.AppendLine($"Cheats connus {v.High} · À vérifier {v.Medium} · Faibles {v.Low} · admin {(meta.Admin ? "oui" : "non")} · {meta.Instances} instance(s)");
        if (!string.IsNullOrWhiteSpace(meta.Note)) sb.AppendLine($"Note : {meta.Note}");
        foreach (var f in Sorted(all).Where(f => f.Severity > Severity.Info))
            sb.AppendLine($"\n[{f.Severity.Label()}] {f.Title}\n  {f.Evidence}{(f.Time is { } t ? $"\n  {t:yyyy-MM-dd HH:mm}" : "")}");
        return sb.ToString();
    }

    /// <summary>One self-contained HTML file (no script, no external resource). Everything shown is HTML-encoded.</summary>
    public static string Html(IReadOnlyList<Finding> all, ReportMeta meta, bool includeInfo = true)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        var v = Scoring.Score(all);
        var sb = new StringBuilder();
        sb.Append("<!doctype html><meta charset=utf-8><title>Rapport SS</title><style>")
          .Append("body{font:14px/1.45 'Segoe UI',sans-serif;background:#12151a;color:#e6e8eb;margin:0;padding:28px 36px}")
          .Append("h1{font:600 22px Bahnschrift,'Segoe UI',sans-serif;margin:0 0 4px}.m{color:#8b92a0}")
          .Append("table{border-collapse:collapse;width:100%;margin-top:14px}td{padding:6px 10px;border-top:1px solid #272c34;vertical-align:top}")
          .Append(".e{font:12px Consolas,monospace;color:#aab1bd;word-break:break-all}.High{color:#ff6b66}.Medium{color:#ffa23a}.Low{color:#c8b87a}.Info{color:#6c7380}")
          .Append("details{margin-top:22px}summary{cursor:pointer;color:#8b92a0}</style>");
        sb.Append($"<h1>{E(v.Label)}</h1><div class=m>{meta.At:yyyy-MM-dd HH:mm} · Elysia SS {Tool.Version} · {(meta.Admin ? "administrateur" : "sans droits admin")} · {meta.Instances} instance(s) Minecraft · cheats connus {v.High}, à vérifier {v.Medium}, faibles {v.Low}</div>");
        if (!string.IsNullOrWhiteSpace(meta.Note)) sb.Append($"<p>Note : {E(meta.Note)}</p>");
        void Table(IEnumerable<Finding> rows)
        {
            sb.Append("<table>");
            foreach (var f in rows)
                sb.Append($"<tr><td class={f.Severity}>{f.Severity.Label()}<td class=m>{f.Time:yyyy-MM-dd HH:mm}<td>{E(f.Module)}<td><b>{E(f.Title)}</b><div class=e>{E(f.Evidence)}</div>");
            sb.Append("</table>");
        }
        Table(Sorted(all).Where(f => f.Severity > Severity.Info));
        if (includeInfo) { sb.Append("<details><summary>Informations (inventaire des mods, connexions, contexte)</summary>"); Table(Sorted(all).Where(f => f.Severity == Severity.Info)); sb.Append("</details>"); }
        return sb.ToString();
    }
}
