using SsTool.Core;

// Read-only scan. Prints findings; writes nothing to the player's PC.
Console.OutputEncoding = System.Text.Encoding.UTF8;

// Sample analysis for the staff (run it in a VM): ElysiaSS-cli --analyze suspect.jar. Reads the jar only, never runs it.
if (args is ["--analyze", var jar])
{
    if (!File.Exists(jar)) { Console.WriteLine($"File not found: {jar}"); return 1; }
    Console.WriteLine(JarAnalyzer.Describe(JarAnalyzer.Analyze(jar)));
    return 0;
}
Console.WriteLine(Forensics.IsAdmin() ? "Administrator: full analysis." : "NOT administrator: Prefetch, USN and BAM are skipped.");
var r = Scanner.Run(Signatures.LoadEmbedded(), new Progress<string>(Console.WriteLine));
Console.WriteLine($"\n{r.GameDirs.Count} Minecraft folder(s):");
foreach (var d in r.GameDirs) Console.WriteLine($"  [{d.Launcher}] {d.Path}");
foreach (var g in r.Findings.GroupBy(f => f.Module))
{
    Console.WriteLine($"\n== {g.Key} ==");
    foreach (var f in g.OrderBy(f => f.Time)) Console.WriteLine($"  {f.Time:yyyy-MM-dd HH:mm:ss}  [{f.Severity.Label()}] {f.Title}\n      {f.Evidence}");
}
Console.WriteLine("\n== scan log =="); foreach (var l in r.Log) Console.WriteLine(l);
Console.WriteLine("\n" + ReportBuilder.Text(r.Findings, new ReportMeta(r.At, r.Admin, r.GameDirs.Count)).Split('\n')[0]);
return 0;
