using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SsTool.Core;

/// <summary>
/// Sends the report to a Discord webhook the staff provides at run time (never stored in the source: a public repo would leak it).
/// Only discord.com webhook URLs are accepted, so the report cannot be sent to another server.
/// </summary>
public static partial class DiscordWebhook
{
    [GeneratedRegex(@"^https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d+/[\w-]+$")]
    private static partial Regex UrlRx();
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };
    const int MaxFile = 7_500_000;

    public static bool IsValidUrl(string? url) => url is not null && UrlRx().IsMatch(url.Trim());

    static string Cut(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    /// <summary>The text shown in the embed. The UI shows the same text before anything is sent.</summary>
    public static string Summary(IReadOnlyList<Finding> all)
    {
        var sb = new StringBuilder();
        foreach (var f in all.Where(f => f.Severity >= Severity.Medium).GroupBy(f => (f.Module, f.Title)).Select(g => g.First())
                     .OrderByDescending(f => f.Severity).ThenBy(f => f.Time).Take(12))
        {
            var line = $"**{f.Severity}** · {Cut(f.Title, 100)}\n`{Cut(f.Evidence.Replace('`', '\''), 140)}`\n";
            if (sb.Length + line.Length > 3800) break;
            sb.Append(line);
        }
        return sb.Length == 0 ? "Aucune preuve de niveau moyen ou élevé." : sb.ToString();
    }

    public static string BuildPayload(IReadOnlyList<Finding> all, ReportMeta meta)
    {
        var v = Scoring.Score(all);
        var conns = all.Where(f => f.Kind == "connection" && f.Time is not null).OrderBy(f => f.Time).ToList();
        var embed = new
        {
            title = $"Rapport SS : {v.Label} ({v.Score}/100)",
            description = Summary(all),
            color = v.Score >= 50 ? 0xFF5C57 : v.Score >= 20 ? 0xFFA23A : v.Score > 0 ? 0xC8B87A : 0x5BD18B,
            timestamp = meta.At.UtcDateTime.ToString("o"),
            footer = new { text = $"Elysia SS {Tool.Version} · lecture seule" + (string.IsNullOrWhiteSpace(meta.Note) ? "" : $" · {Cut(meta.Note, 80)}") },
            fields = new[]
            {
                new { name = "Élevées / Moyennes / Faibles", value = $"{v.High} / {v.Medium} / {v.Low}", inline = true },
                new { name = "Connexions elysiasmp", value = conns.Count == 0 ? "aucune" : $"{conns.Count}, dernière {conns[^1].Time:yyyy-MM-dd HH:mm}", inline = true },
                new { name = "Analyse", value = $"{(meta.Admin ? "administrateur" : "sans droits admin (analyse partielle)")} · {meta.Instances} instance(s)", inline = true },
            },
        };
        // allowed_mentions.parse = []: a file name like "@everyone" in the evidence must never ping anyone.
        return JsonSerializer.Serialize(new { username = "Elysia SS", allowed_mentions = new { parse = Array.Empty<string>() }, embeds = new[] { embed } });
    }

    /// <summary>Returns null on success, else a message for the staff.</summary>
    public static async Task<string?> SendAsync(string url, IReadOnlyList<Finding> all, ReportMeta meta, CancellationToken ct = default)
    {
        if (!IsValidUrl(url)) return "URL de webhook invalide (attendu : https://discord.com/api/webhooks/…).";
        var html = Encoding.UTF8.GetBytes(ReportBuilder.Html(all, meta));
        if (html.Length > MaxFile) html = Encoding.UTF8.GetBytes(ReportBuilder.Html(all, meta, includeInfo: false)); // Discord caps attachments
        using var form = new MultipartFormDataContent
        {
            { new StringContent(BuildPayload(all, meta), Encoding.UTF8, "application/json"), "payload_json" },
        };
        var file = new ByteArrayContent(html); file.Headers.ContentType = new MediaTypeHeaderValue("text/html");
        form.Add(file, "files[0]", $"rapport-ss-{meta.At:yyyyMMdd-HHmm}.html");
        try
        {
            using var r = await Http.PostAsync(url.Trim(), form, ct);
            if (r.IsSuccessStatusCode) return null;
            return $"Discord a répondu {(int)r.StatusCode} : {Cut(await r.Content.ReadAsStringAsync(ct), 200)}";
        }
        catch (Exception e) { return $"Envoi impossible : {e.Message}"; }
    }
}
