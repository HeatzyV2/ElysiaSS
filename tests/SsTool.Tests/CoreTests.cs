using System.IO.Compression;
using System.Runtime.InteropServices;
using SsTool.Core;

namespace SsTool.Tests;

public class CoreTests : IDisposable
{
    readonly string root = Directory.CreateTempSubdirectory("sstest").FullName;
    public void Dispose() => Directory.Delete(root, true);

    string Mk(params string[] parts) { var p = Path.Combine(new[] { root }.Concat(parts).ToArray()); Directory.CreateDirectory(p); return p; }

    [Fact]
    public void Finds_game_dirs_by_structure_and_ignores_random_folders()
    {
        var prism = Mk("Roaming", "PrismLauncher", "instances", "Survie", "minecraft");
        Mk("Roaming", "PrismLauncher", "instances", "Survie", "minecraft", "mods");
        File.WriteAllText(Path.Combine(prism, "options.txt"), "");
        var weird = Mk("D", "my-custom-launcher", "game");
        Mk("D", "my-custom-launcher", "game", "versions"); Mk("D", "my-custom-launcher", "game", "saves"); Mk("D", "my-custom-launcher", "game", "mods");
        var notMc = Mk("Roaming", "Discord"); Mk("Roaming", "Discord", "logs"); Mk("Roaming", "Discord", "config");

        var r = LauncherDiscovery.Discover(new[] { (root, 8) });

        Assert.Equal(2, r.Count);
        Assert.Contains(r, g => g.Path == prism && g.Launcher == "Prism Launcher");
        Assert.Contains(r, g => g.Path == weird && g.Launcher.StartsWith("Unknown"));
        Assert.DoesNotContain(r, g => g.Path == notMc);
    }

    [Fact]
    public void Finds_elysiasmp_connections_in_latest_log_gz_and_servers_dat()
    {
        var game = Mk("mc"); var logs = Mk("mc", "logs");
        File.WriteAllText(Path.Combine(logs, "latest.log"),
            "[10:00:01] [Render thread/INFO]: Connecting to play.elysiasmp.com, 25565\n[10:05:00] [main/INFO]: Connecting to hypixel.net, 25565\n");
        using (var fs = File.Create(Path.Combine(logs, "2026-12-01-1.log.gz")))
        using (var gz = new GZipStream(fs, CompressionMode.Compress))
            gz.Write("[21:30:00] [Render thread/INFO]: Connecting to ELYSIASMP.com, 25565\n"u8);
        File.WriteAllBytes(Path.Combine(game, "servers.dat"), "xx\0play.elysiasmp.com"u8.ToArray());

        var f = new ServerLogsModule().Run(new ScanContext(new[] { new GameDir(game, "test") })).ToList();

        Assert.Equal(3, f.Count);
        Assert.Contains(f, x => x.Time?.DateTime == new DateTime(2026, 12, 1, 21, 30, 0));
        Assert.DoesNotContain(f, x => x.Evidence.Contains("hypixel"));
    }
}

public class SignaturesTests : IDisposable
{
    readonly string root = Directory.CreateTempSubdirectory("sstest").FullName;
    public void Dispose() => Directory.Delete(root, true);

    void Jar(string path, params string[] entries)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var z = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var e in entries) z.CreateEntry(e);
    }

    [Fact]
    public void Flags_by_class_path_and_name_and_leaves_clean_mods_alone()
    {
        var mods = Path.Combine(root, "mc", "mods");
        Jar(Path.Combine(mods, "totally-innocent.jar"), "meteordevelopment/meteorclient/Foo.class");   // renamed cheat
        Jar(Path.Combine(mods, "freecam-1.2.jar"), "x/Y.class");                                       // name only
        Jar(Path.Combine(mods, "sodium.jar"), "me/jellysquid/Sodium.class");                           // clean
        Jar(Path.Combine(mods, "enterprise-tools.jar"), "a/B.class");                                  // "rise" must not match

        var f = new SignaturesModule(Signatures.LoadEmbedded())
            .Run(new ScanContext(new[] { new GameDir(Path.Combine(root, "mc"), "t") })).ToList();

        Assert.Equal(2, f.Count);
        Assert.Contains(f, x => x.Title.StartsWith("Meteor") && x.Severity == Severity.High);
        Assert.Contains(f, x => x.Title.StartsWith("Freecam") && x.Severity == Severity.Low);
    }
}

public class ForensicsTests : IDisposable
{
    readonly string root = Directory.CreateTempSubdirectory("sstest").FullName;
    public void Dispose() => Directory.Delete(root, true);
    static readonly Signatures Sigs = Signatures.LoadEmbedded();

    [Fact]
    public void Rot13_decodes_userassist_names()
        => Assert.Equal(@"C:\Users\x\Vape.exe", Forensics.Rot13(@"P:\Hfref\k\Incr.rkr"));

    [Fact]
    public void Recent_lnk_matches_cheat_target_names()
    {
        File.WriteAllText(Path.Combine(root, "meteor-client-1.21.jar.lnk"), "");
        File.WriteAllText(Path.Combine(root, "homework.docx.lnk"), "");
        File.WriteAllText(Path.Combine(root, "mystery-1.0.jar.lnk"), ""); // unknown jar: still listed
        var f = new RecentFilesModule(Sigs, root).Run(new ScanContext([])).ToList();
        Assert.Equal(2, f.Count);
        Assert.Contains(f, x => x.Kind == "trace");
        Assert.Contains(f, x => x.Kind == "jar" && x.Evidence.Contains("mystery"));
    }

    [Fact]
    public void Recycle_bin_I_file_gives_original_path_and_delete_time()
    {
        var sid = Path.Combine(root, "$Recycle.Bin", "S-1-5-21-1"); Directory.CreateDirectory(sid);
        void Bin(string file, string path)
        {
            var b = new List<byte>();
            b.AddRange(BitConverter.GetBytes(2L)); b.AddRange(BitConverter.GetBytes(1234L));
            b.AddRange(BitConverter.GetBytes(new DateTime(2026, 12, 1, 20, 0, 0).ToFileTime()));
            b.AddRange(BitConverter.GetBytes(path.Length + 1)); b.AddRange(System.Text.Encoding.Unicode.GetBytes(path + "\0"));
            File.WriteAllBytes(Path.Combine(sid, file), b.ToArray());
        }
        Bin("$IABC123.exe", @"C:\Users\x\Downloads\vape.exe");
        Bin("$IDEF456.jar", @"C:\Users\x\Downloads\mystery.jar");
        Bin("$IGHI789.txt", @"C:\Users\x\Downloads\notes.txt"); // not a jar, not a cheat: ignored

        var f = new RecycleBinModule(Sigs, [Path.Combine(root, "$Recycle.Bin")]).Run(new ScanContext([])).ToList();

        Assert.Equal(2, f.Count);
        Assert.Contains(f, x => x.Kind == "trace");
        Assert.Contains(f, x => x.Kind == "jar" && x.Evidence.Contains("mystery"));
        Assert.All(f, x => Assert.Equal(new DateTime(2026, 12, 1, 20, 0, 0), x.Time!.Value.DateTime));
    }

    [Fact]
    public void Usn_record_parser_reads_name_reason_time()
    {
        var name = System.Text.Encoding.Unicode.GetBytes("vape.exe");
        var rec = new byte[60 + name.Length];
        BitConverter.GetBytes(rec.Length).CopyTo(rec, 0); BitConverter.GetBytes((ushort)2).CopyTo(rec, 4);
        BitConverter.GetBytes(new DateTime(2026, 12, 2, 9, 0, 0).ToFileTime()).CopyTo(rec, 32);
        BitConverter.GetBytes(0x200u).CopyTo(rec, 40);
        BitConverter.GetBytes((ushort)name.Length).CopyTo(rec, 56); BitConverter.GetBytes((ushort)60).CopyTo(rec, 58);
        name.CopyTo(rec, 60);
        var buf = new byte[8].Concat(rec).ToArray();

        var r = UsnModule.ParseRecords(buf, buf.Length).Single();

        Assert.Equal(("vape.exe", 0x200u), (r.Name, r.Reason));
        Assert.Equal(new DateTime(2026, 12, 2, 9, 0, 0), r.Time.DateTime);
    }

    [Fact]
    public void Correlator_links_trace_to_nearest_connection_within_window_only()
    {
        var t0 = new DateTimeOffset(2026, 12, 1, 20, 0, 0, TimeSpan.Zero);
        var all = new List<Finding>
        {
            new("l", Severity.Info, "conn", "log", t0, "connection"),
            new("f", Severity.Medium, "Trace of Vape (BAM)", "bam", t0.AddMinutes(30), "trace"),
            new("f", Severity.Medium, "Trace of Wurst (BAM)", "bam", t0.AddDays(3), "trace"),
        };
        var r = Correlator.Run(all, TimeSpan.FromHours(4)).ToList();
        Assert.Single(r);
        Assert.Equal(Severity.Info, r[0].Severity);
        Assert.Contains("30 min", r[0].Title);
    }
}

public class ModsInventoryTests : IDisposable
{
    readonly string root = Directory.CreateTempSubdirectory("sstest").FullName;
    public void Dispose() => Directory.Delete(root, true);

    void Jar(string path, params (string Name, string Text)[] entries)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using var z = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (n, t) in entries) { using var w = new StreamWriter(z.CreateEntry(n).Open()); w.Write(t); }
    }

    [Fact]
    public void Lists_every_mod_of_every_instance_even_a_renamed_one()
    {
        var joined = Path.Combine(root, "joined"); var other = Path.Combine(root, "other");
        Directory.CreateDirectory(joined);
        File.WriteAllBytes(Path.Combine(joined, "servers.dat"), "play.elysiasmp.com"u8.ToArray());
        Jar(Path.Combine(joined, "mods", "a.jar"), ("fabric.mod.json", """{"id":"sodium","name":"Sodium","version":"1.0"}"""));
        Jar(Path.Combine(joined, "mods", "unknown-cheat.jar"), ("x/Y.class", ""));          // no metadata, unknown name
        File.WriteAllText(Path.Combine(joined, "mods", "hidden.jar.disabled"), "not a zip");
        Jar(Path.Combine(other, "mods", "b.jar"), ("fabric.mod.json", """{"id":"lithium"}"""));   // never joined: still listed
        Jar(Path.Combine(other, "mods", "home-made.jar"), ("fabric.mod.json", """{"id":"hm","name":"HM","description":"An elite packet, macro, and duping toolkit"}"""));
        Jar(Path.Combine(other, "mods", "notes.txt"), ("fabric.mod.json", """{"id":"sneaky"}"""));  // jar renamed to .txt
        var ctx = new ScanContext([new GameDir(joined, "t"), new GameDir(other, "t")]);
        var logs = new ServerLogsModule().Run(ctx).ToList();

        var f = new ModsInventoryModule(() => logs).Run(ctx).ToList();

        Assert.Contains(f, x => x.Title.Contains("3 mod(s)") && x.Title.Contains("[joined elysiasmp]"));
        Assert.Contains(f, x => x.Title.StartsWith("Mod: Sodium 1.0 [sodium] (Fabric)"));
        Assert.Contains(f, x => x.Title.Contains("without metadata: unknown-cheat.jar"));
        Assert.Contains(f, x => x.Title.Contains("[DISABLED]"));
        Assert.Contains(f, x => x.Title.Contains("[lithium]"));
        Assert.Contains(f, x => x.Severity == Severity.Medium && x.Title.StartsWith("À vérifier : description du mod HM"));
        Assert.DoesNotContain(f, x => x.Title.StartsWith("Mod describes itself") && x.Title.Contains("Sodium"));
        Assert.Contains(f, x => x.Title.Contains("[sneaky]") && x.Title.Contains("DISGUISED") && x.Severity == Severity.Medium);
    }
}

public class Phase3Tests
{
    static readonly Signatures Sigs = Signatures.LoadEmbedded();

    [Fact]
    public void Jvm_args_flag_agents_and_known_cheats()
    {
        var f = CmdLine.Flags(@"javaw -Xmx2G -javaagent:C:\x\meteor-client.jar -agentpath:C:\x\evil.dll -agentlib:jdwp=transport=dt_socket -noverify -cp a.jar net.minecraft.client.main.Main", Sigs).ToList();
        Assert.Contains(f, x => x.Sev == Severity.Medium && x.Why.Contains("Meteor"));
        Assert.Contains(f, x => x.Sev == Severity.Medium && x.Why.Contains("evil.dll"));
        Assert.DoesNotContain(f, x => x.Why.Contains("jdwp"));
        Assert.Contains(f, x => x.Why.Contains("verification"));
        Assert.Empty(CmdLine.Flags("javaw -Xmx2G -cp a.jar net.minecraft.client.main.Main", Sigs));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\kernel32.dll", true, null)]                              // trusted dir
    [InlineData(@"C:\Users\x\AppData\Local\Temp\lwjgl_x\3.3.3\x64\lwjgl.dll", true, null)]      // LWJGL natives
    [InlineData(@"C:\Users\x\.lunarclient\natives\foo.dll", true, null)]                         // launcher root
    [InlineData(@"C:\Users\x\Downloads\thing.dll", true, Severity.Medium)]
    [InlineData(@"C:\Users\x\AppData\Roaming\Microsoft\odd.dll", true, Severity.Low)]            // unsigned, nowhere expected
    [InlineData(@"C:\gone.dll", false, Severity.Medium)]                                           // deleted after loading
    public void Dll_classification(string path, bool exists, Severity? expected)
    {
        var trusted = ModuleCheck.TrustedDirs(@"C:\Java\jdk\bin\javaw.exe", [new GameDir(@"C:\Users\x\.lunarclient\profiles\1.21", "Lunar")])
            .Select(d => d.Replace(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), @"C:\Users\x")).ToList();
        trusted.Add(@"C:\Windows"); trusted.Add(@"C:\Users\x\.lunarclient");
        var r = ModuleCheck.Classify(path, exists, Sigs, trusted, _ => null);
        Assert.Equal(expected, r?.Sev);
    }

    [Fact]
    public void Launcher_root_never_trusts_downloads()
    {
        Assert.Equal(@"C:\Users\x\Downloads\CoreSMP", ModuleCheck.LauncherRoot(@"C:\Users\x\Downloads\CoreSMP", @"C:\Users\x"));
        Assert.Equal(@"C:\Users\x\AppData\Roaming\PrismLauncher", ModuleCheck.LauncherRoot(@"C:\Users\x\AppData\Roaming\PrismLauncher\instances\a\minecraft", @"C:\Users\x"));
    }

    [Fact]
    public void Pe_header_detection()
    {
        var h = new byte[0x400]; h[0] = (byte)'M'; h[1] = (byte)'Z'; h[0x3C] = 0x80; h[0x80] = (byte)'P'; h[0x81] = (byte)'E';
        Assert.True(MemoryScanner.LooksLikePe(h));
        Assert.False(MemoryScanner.LooksLikePe(new byte[0x400]));
        h[0x80] = 0; Assert.False(MemoryScanner.LooksLikePe(h));
    }

    [Fact]
    public void Memory_scan_finds_a_string_in_a_live_process_without_writing()
    {
        var marker = "zz-marker-" + Guid.NewGuid().ToString("N");
        var keep = System.Text.Encoding.UTF8.GetBytes(marker); // lives in this process's memory
        var r = MemoryScanner.Scan(Environment.ProcessId, [marker], TimeSpan.FromSeconds(60));
        Assert.Null(r.Error);
        Assert.True(r.Hits.ContainsKey(marker));
        GC.KeepAlive(keep);
    }
}

public class Phase4Tests
{
    static readonly Signatures Sigs = Signatures.LoadEmbedded();
    static readonly ReportMeta Meta = new(new DateTimeOffset(2026, 12, 1, 20, 0, 0, TimeSpan.Zero), true, 3, "Joueur123");

    static Finding F(Severity s, string title, string ev = "e", string? kind = null, DateTimeOffset? t = null) => new("m", s, title, ev, t, kind);

    [Fact]
    public void Verdict_is_counts_not_a_score_and_repeats_count_once()
    {
        Assert.Contains("Rien de notable", Scoring.Score([F(Severity.Info, "x")]).Label);
        Assert.Equal(0, Scoring.Score(Enumerable.Range(0, 200).Select(i => F(Severity.Low, $"hint{i}"))).Score);
        var days = Enumerable.Range(0, 8).Select(i => F(Severity.High, $"Cheat client x {i * 3} min from an elysiasmp connection")).ToList();
        Assert.Equal(1, Scoring.Score(days).Score);
        var dup = Scoring.Score([F(Severity.Medium, "Freecam"), F(Severity.Medium, "Freecam", "other instance")]);
        Assert.Equal((1, "1 élément(s) à vérifier"), (dup.Score, dup.Label));
        var v = Scoring.Score([F(Severity.High, "a"), F(Severity.High, "b"), F(Severity.Medium, "c")]);
        Assert.Equal((3, "2 cheat(s) connu(s), 1 élément(s) à vérifier"), (v.Score, v.Label));
    }

    [Fact]
    public void Html_report_encodes_everything_it_shows()
    {
        var html = ReportBuilder.Html([F(Severity.High, "<script>alert(1)</script>", "\"><img src=x onerror=alert(2)>")], Meta with { Note = "<b>x</b>" });
        Assert.DoesNotContain("<script>", html);
        Assert.DoesNotContain("<img", html);
        Assert.DoesNotContain("<b>x</b>", html);
        Assert.Contains("&lt;script&gt;", html);
    }

    [Theory]
    [InlineData("https://discord.com/api/webhooks/123456789/abc-DEF_123", true)]
    [InlineData("https://ptb.discord.com/api/v10/webhooks/123/abc", true)]
    [InlineData("https://evil.example/api/webhooks/123/abc", false)]
    [InlineData("https://discord.com.evil.example/api/webhooks/123/abc", false)]
    [InlineData("http://discord.com/api/webhooks/123/abc", false)]
    [InlineData("", false)]
    public void Webhook_url_must_be_a_discord_webhook(string url, bool ok) => Assert.Equal(ok, DiscordWebhook.IsValidUrl(url));

    [Fact]
    public void Discord_payload_never_pings_and_stays_within_embed_limits()
    {
        var many = Enumerable.Range(0, 300).Select(i => F(Severity.High, $"Trace of cheat {i} @everyone", new string('x', 500), "trace")).ToList();
        many.Add(F(Severity.Info, "conn", "log", "connection", Meta.At));
        var json = DiscordWebhook.BuildPayload(many, Meta);
        using var d = System.Text.Json.JsonDocument.Parse(json);
        Assert.Empty(d.RootElement.GetProperty("allowed_mentions").GetProperty("parse").EnumerateArray());
        var emb = d.RootElement.GetProperty("embeds")[0];
        Assert.True(emb.GetProperty("description").GetString()!.Length <= 4000);
        Assert.Contains("cheat(s) connu(s)", emb.GetProperty("title").GetString());
        Assert.Contains("1, dernière", emb.GetProperty("fields")[1].GetProperty("value").GetString());
    }

    [Fact]
    public async Task Send_refuses_a_non_discord_url_without_any_request()
        => Assert.Contains("invalide", await DiscordWebhook.SendAsync("https://evil.example/x", [], Meta));

    [Fact]
    public async Task Live_monitor_reports_cheat_files_created_and_deleted_after_start()
    {
        var dir = Directory.CreateTempSubdirectory("sslive").FullName;
        var got = new System.Collections.Concurrent.ConcurrentBag<Finding>();
        using (var mon = new LiveMonitor(Sigs, [], TimeSpan.FromMilliseconds(200), TimeSpan.FromHours(1)))
        {
            mon.Detected += got.Add;
            mon.Start([dir]);
            var jar = Path.Combine(dir, "meteor-client-1.21.jar");
            File.WriteAllText(jar, "x"); File.Delete(jar);
            for (int i = 0; i < 50 && got.Count(f => f.Title.Contains("Meteor")) < 2; i++) await Task.Delay(100);
        }
        Directory.Delete(dir, true);
        Assert.Contains(got, f => f.Title.StartsWith("Fichier apparu") && f.Title.Contains("Meteor") && f.Kind == "live");
        Assert.Contains(got, f => f.Title.StartsWith("Fichier supprimé") && f.Severity >= Severity.Medium);
    }
}

public class Phase5Tests : IDisposable
{
    static readonly Signatures Sigs = Signatures.LoadEmbedded();
    readonly string root = Directory.CreateTempSubdirectory("sstest").FullName;
    public void Dispose() => Directory.Delete(root, true);

    [Fact]
    public void Name_matching_is_fast_enough_for_a_usn_journal()
    {
        // Regression: the regex cache overflowed and every call cost ~180 µs, a million-record journal took minutes (looked like a hang in admin mode).
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < 100_000; i++) Sigs.MatchName($"somefile{i}");
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), $"100 000 lookups took {sw.Elapsed.TotalSeconds:0.0} s");
        Assert.NotNull(Sigs.MatchName("meteor-client-1.21"));
        Assert.Null(Sigs.MatchName("enterprise-tools"));
    }

    [Fact]
    public void Java_dash_jar_is_always_shown_and_minecraft_launch_is_not()
    {
        var dl = ProcessRules.JavaRules(@"""C:\java\bin\java.exe"" -jar ""C:\Users\x\Downloads\loader.jar""", Sigs).ToList();
        Assert.Contains(dl, r => r.Sev == Severity.Medium && r.Title.StartsWith("Java started with -jar") && r.Evidence.Contains("user folder"));
        var elsewhere = ProcessRules.JavaRules(@"java -jar C:\srv\paper.jar nogui", Sigs).ToList();
        Assert.Contains(elsewhere, r => r.Sev == Severity.Low);
        var known = ProcessRules.JavaRules(@"java -jar C:\x\meteor-client.jar", Sigs).ToList();
        Assert.Contains(known, r => r.Sev == Severity.Medium);
        Assert.Empty(ProcessRules.JavaRules(@"javaw -Xmx2G -cp libs\* net.minecraft.client.main.Main --gameDir C:\mc", Sigs));
    }

    [Fact]
    public void Unknown_jars_in_downloads_are_listed_but_not_other_files()
    {
        var dl = Path.Combine(root, "Downloads"); Directory.CreateDirectory(dl);
        using (var z = ZipFile.Open(Path.Combine(dl, "loader-x.jar"), ZipArchiveMode.Create)) z.CreateEntry("a/B.class");
        File.WriteAllText(Path.Combine(dl, "notes.txt"), "x");
        File.WriteAllText(Path.Combine(dl, "setup.exe"), "x");
        var f = new SignaturesModule(Sigs, [dl]).Run(new ScanContext([])).ToList();
        Assert.Single(f);
        Assert.Equal("jar", f[0].Kind);
        Assert.Contains("loader-x.jar", f[0].Evidence);
    }

    [Fact]
    public void Jar_deleted_during_the_scan_does_not_stop_the_module()
    {
        var dl = Path.Combine(root, "Vanish"); Directory.CreateDirectory(dl);
        foreach (var n in new[] { "a.jar", "b.jar", "c.jar" })
            using (var z = ZipFile.Open(Path.Combine(dl, n), ZipArchiveMode.Create)) z.CreateEntry("a/B.class");
        var f = new List<Finding>();
        foreach (var x in new SignaturesModule(Sigs, [dl]).Run(new ScanContext([])))
        {
            f.Add(x);
            if (f.Count == 1) File.Delete(Path.Combine(dl, "b.jar"));
        }
        Assert.Equal(3, f.Count);
        Assert.Contains("DELETED during the scan", f[1].Evidence);
    }

    [Fact]
    public async Task Live_monitor_watches_only_jars_in_jar_only_folders()
    {
        var tmp = Path.Combine(root, "Temp"); Directory.CreateDirectory(tmp);
        var got = new System.Collections.Concurrent.ConcurrentBag<Finding>();
        using (var mon = new LiveMonitor(Sigs, [], TimeSpan.FromMilliseconds(200), TimeSpan.FromHours(1)))
        {
            mon.Detected += got.Add;
            mon.Start([], [tmp]);
            File.WriteAllText(Path.Combine(tmp, "setup.exe"), "x");
            File.WriteAllText(Path.Combine(tmp, "loader.jar"), "x");
            for (int i = 0; i < 50 && !got.Any(f => f.Evidence.Contains("loader.jar")); i++) await Task.Delay(100);
            await Task.Delay(300);
        }
        Assert.Contains(got, f => f.Evidence.Contains("loader.jar"));
        Assert.DoesNotContain(got, f => f.Evidence.Contains("setup.exe"));
    }

    [DllImport("kernel32.dll")] static extern IntPtr VirtualAlloc(IntPtr a, nuint size, uint type, uint prot);
    [DllImport("kernel32.dll")] static extern IntPtr CreateThread(IntPtr attr, nuint stack, IntPtr start, IntPtr param, uint flags, out uint tid);
    [DllImport("kernel32.dll")] static extern bool TerminateThread(IntPtr h, uint code);

    [Fact]
    public void Thread_started_in_allocated_memory_is_detected()
    {
        var mem = VirtualAlloc(IntPtr.Zero, 4096, 0x3000, 0x40);      // RWX private memory, like a loader's shellcode
        Marshal.WriteByte(mem, 0xEB); Marshal.WriteByte(mem + 1, 0xFE); // jmp $ : spins forever, harmless
        var h = CreateThread(IntPtr.Zero, 0, mem, IntPtr.Zero, 0, out var tid);
        try
        {
            Thread.Sleep(300);
            var r = MemoryScanner.SuspiciousThreads(Environment.ProcessId);
            Assert.Contains(r, t => t.Tid == (int)tid && t.Region.StartsWith("private"));
        }
        finally { TerminateThread(h, 0); }
    }

    [Fact]
    public void Jar_analyzer_proposes_a_signature_and_flags_agents_and_natives()
    {
        var jar = Path.Combine(root, "DoomLike-1.0.jar");
        using (var z = ZipFile.Open(jar, ZipArchiveMode.Create))
        {
            for (int i = 0; i < 6; i++) z.CreateEntry($"com/evilclient/core/Module{i}.class");
            z.CreateEntry("org/objectweb/asm/ClassWriter.class");
            z.CreateEntry("natives/inject.dll");
            using var w = new StreamWriter(z.CreateEntry("META-INF/MANIFEST.MF").Open());
            w.Write("Manifest-Version: 1.0\nPremain-Class: com.evilclient.Agent\nCan-Redefine-Classes: true\n");
        }
        var r = JarAnalyzer.Analyze(jar);
        Assert.Equal("com/evilclient/core", r.Packages[0].Package);
        Assert.DoesNotContain(r.Packages, p => p.Package.StartsWith("org/objectweb"));
        Assert.Contains(r.Notes, n => n.Contains("Java agent"));
        Assert.Contains(r.Notes, n => n.Contains("native"));
        Assert.Contains(r.Sha256!, r.SuggestedJson);
        Assert.Contains("com/evilclient/core", r.SuggestedJson);
        Assert.False(r.Obfuscated);
    }

    [Fact]
    public void Jar_analyzer_says_when_names_are_obfuscated_and_drops_packages()
    {
        var jar = Path.Combine(root, "x.jar");
        using (var z = ZipFile.Open(jar, ZipArchiveMode.Create))
            for (int i = 0; i < 20; i++) z.CreateEntry($"a/b/c/{(char)('a' + i % 26)}.class");
        var r = JarAnalyzer.Analyze(jar);
        Assert.True(r.Obfuscated);
        Assert.Contains("\"packages\": []", r.SuggestedJson);
    }
}

public class RenameLogTests
{
    static byte[] Rec(long frn, long parent, uint reason, string name, DateTime t)
    {
        var nb = System.Text.Encoding.Unicode.GetBytes(name);
        var b = new byte[60 + nb.Length];
        BitConverter.GetBytes(b.Length).CopyTo(b, 0); BitConverter.GetBytes((ushort)2).CopyTo(b, 4);
        BitConverter.GetBytes(frn).CopyTo(b, 8); BitConverter.GetBytes(parent).CopyTo(b, 16);
        BitConverter.GetBytes(t.ToFileTimeUtc()).CopyTo(b, 32); BitConverter.GetBytes(reason).CopyTo(b, 40);
        BitConverter.GetBytes((ushort)nb.Length).CopyTo(b, 56); BitConverter.GetBytes((ushort)60).CopyTo(b, 58);
        nb.CopyTo(b, 60); return b;
    }

    [Fact]
    public void Pairs_old_and_new_names_of_the_same_file()
    {
        var t = DateTime.UtcNow;
        var buf = new byte[8].Concat(Rec(7, 99, 0x1000, "meteor-client.jar", t)).Concat(Rec(7, 99, 0x2000, "sodium-extra.jar", t))
            .Concat(Rec(8, 99, 0x1000, "other.txt", t)).ToArray();   // old name without a new one: ignored
        var pending = new Dictionary<long, (string, long)>(); var renames = new List<(string Old, string New, long Parent, DateTimeOffset Time)>(); DateTimeOffset? first = null;
        RenameLogModule.Collect(buf, buf.Length, pending, renames, ref first);
        var r = Assert.Single(renames);
        Assert.Equal(("meteor-client.jar", "sodium-extra.jar", 99L), (r.Old, r.New, r.Parent));
        Assert.NotNull(first);
    }
}

public class CheatContentTests : IDisposable
{
    readonly string dir = Directory.CreateTempSubdirectory("ss-content").FullName;
    public void Dispose() => Directory.Delete(dir, true);

    string Jar(string name, params (string Entry, string Text)[] entries)
    {
        var p = Path.Combine(dir, name);
        using var z = System.IO.Compression.ZipFile.Open(p, System.IO.Compression.ZipArchiveMode.Create);
        foreach (var (e, t) in entries) { using var w = new StreamWriter(z.CreateEntry(e).Open()); w.Write(t); }
        return p;
    }
    static (Severity Sev, string Why)? Judge(string p) => JarInspector.Judge(JarInspector.Read(p)!);
    const string Menu = "\u0001KillAura\u0001Trigger Bot\u0001AimAssist\u0001AutoCrystal\u0001AnchorAura\u0001hover_totem\u0001";

    [Fact]
    public void Obfuscated_cheat_renamed_as_a_known_mod_is_seen_by_its_strings() =>
        Assert.Equal(Severity.Medium, Judge(Jar("sodium.jar", ("fabric.mod.json", "{\"id\":\"sodium\"}"), ("a/b.class", Menu)))!.Value.Sev);

    [Fact]
    public void Cheat_hidden_in_a_nested_jar_or_behind_a_fake_folder_entry_is_seen()
    {
        var inner = File.ReadAllBytes(Jar("inner.jar", ("a/b.class", Menu)));
        var p = Path.Combine(dir, "outer.jar");
        using (var z = System.IO.Compression.ZipFile.Open(p, System.IO.Compression.ZipArchiveMode.Create)) { using var s = z.CreateEntry("META-INF/jars/lib.jar").Open(); s.Write(inner); }
        Assert.Equal(Severity.Medium, Judge(p)!.Value.Sev);
        Assert.Equal(Severity.Medium, Judge(Jar("trick.jar", ("a/b.class/", Menu)))!.Value.Sev);
    }

    [Fact]
    public void Normal_mods_and_server_anticheats_are_not_flagged()
    {
        Assert.Null(Judge(Jar("hud.jar", ("fabric.mod.json", "{}"), ("x/ReachDisplay.class", "Reach"), ("x/ToggleSprint.class", "sprint"))));
        Assert.Null(Judge(Jar("anticheat.jar", ("plugin.yml", "name: AC"), ("ac/KillAura.class", Menu))));
        Assert.Null(Judge(Jar("via.jar", [("fabric.mod.json", "{}"), .. Enumerable.Range(0, 20).Select(i => ($"v/features/movement/Setting{i}.class", "x"))])));
    }

    [Fact]
    public void Hash_list_domains_and_download_origin()
    {
        Assert.True(KnownCheats.Count > 300);
        Assert.Equal("anubis", KnownCheats.Find("e60968d360d57e8cfcd68bb127f6f56c7801ddebcff331827102596a209b15f1")!.Value.Name);
        Assert.Null(KnownCheats.Find(new string('0', 64)));
        Assert.Equal("vape.gg", KnownCheats.Domain("www.vape.gg")); Assert.Null(KnownCheats.Domain("myvape.gg"));
        Assert.Equal(["cdn.example.com"], Origin.Parse("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://cdn.example.com/f.jar?token=secret\r\n"));
    }

    [Fact]
    public void Command_line_jars_and_extra_mod_folders() =>
        Assert.Equal(["C:\\a b\\x.jar", "D:\\y.jar", "C:\\m1", "C:\\m2"], CheatContentModule.JarsIn("java \"-javaagent:C:\\a b\\x.jar=opt\" -Dfabric.addMods=C:\\m1;C:\\m2 -jar D:\\y.jar"));

    [Theory]
    [InlineData("a.jar", "a.txt", true)]
    [InlineData("a.txt", "a.jar", true)]
    [InlineData("a", "a.exe", true)]
    [InlineData("a.crdownload", "a.jar", false)]
    [InlineData("a.jar", "a.jar.disabled", false)]
    [InlineData("a.jar", "b.jar", false)]
    public void Disguise_by_extension(string o, string n, bool yes) => Assert.Equal(yes, RenameLogModule.Disguised(o, n));

    [Theory]
    [InlineData(@"C:\Users\x\AppData\Local\Temp\.tmpwoCnab\theseus.jar", true)]
    [InlineData(@"C:\Users\x\AppData\Roaming\ModrinthApp\meta\launcher-files\theseus-096b185fa8c11ec9d3cd177c06a36de02acd5275.jar", true)]
    [InlineData("theseus.jar", true)]
    [InlineData(@"C:\Users\x\Downloads\theseus.jar", false)]
    [InlineData(@"C:\Users\x\AppData\Local\Temp\.tmpwoCnab\nottheseus.jar", false)]
    public void Modrinth_app_agent_is_not_reported(string path, bool own)
    {
        Assert.Equal(own, ModrinthApp.Owns(path));
        if (path.Contains('\\')) Assert.Equal(own, !CmdLine.Flags($"java \"-javaagent:{path}\" x -javaagent:{path} y", Signatures.LoadEmbedded()).Any());
    }

    [Fact]
    public void Doomsday_loader_is_recognised_by_structure_and_unknown_encrypted_loaders_are_to_check()
    {
        var f = JarInspector.Read(Jar("4k22a.jar", ("META-INF/MANIFEST.MF", "Premain-Class: net.java.f\r\n"), ("fabric.mod.json", "{}"), ("net/java/f.class", "defineClass"), ("net/java/a", "x"), ("net/java/b", "x"), ("net/java/c", "x")))!;
        Assert.Equal("Doomsday", f.Known);
        var other = JarInspector.Read(Jar("other.jar", ("fabric.mod.json", "{}"), ("q/f.class", "defineClass"), ("q/data", new string('x', 200_000))))!;
        Assert.Null(other.Known); Assert.Equal(Severity.Medium, JarInspector.Judge(other)!.Value.Sev);
    }

    [Fact]
    public void Merge_keeps_one_line_per_file_and_per_mod()
    {
        static Finding C(string p, Severity s, string m = "File content analysis") => new(m, s, "t", p + " — why", DateTimeOffset.Now, "trace");
        var r = Scanner.Merge([C(@"C:\m\wurst.jar", Severity.High, "Cheat signatures"), C(@"C:\m\wurst.jar", Severity.Medium), C(@"C:\m\foo-1.0.jar", Severity.Medium), C(@"C:\m\foo-1.1.jar", Severity.Medium), C(@"C:\m\bar.jar", Severity.Medium)]);
        Assert.Equal(1, r.Count(f => f.Severity == Severity.High)); Assert.Equal(2, r.Count(f => f.Severity == Severity.Medium));
        Assert.Contains(r, f => f.Evidence.Contains("foo-1.0.jar") && f.Evidence.Contains("foo-1.1.jar"));
    }

    [Fact]
    public void Memory_names_need_several_clues()
    {
        Assert.Null(MinecraftProcessModule.JudgeMemory(1, 0)); Assert.Null(MinecraftProcessModule.JudgeMemory(0, 2));
        Assert.Equal(Severity.Medium, MinecraftProcessModule.JudgeMemory(3, 1)); Assert.Equal(Severity.Medium, MinecraftProcessModule.JudgeMemory(6, 0));
    }

    [System.Runtime.InteropServices.DllImport("ntdll.dll")] static extern int RtlGetCompressionWorkSpaceSize(ushort f, out uint a, out uint b);
    [System.Runtime.InteropServices.DllImport("ntdll.dll")] static extern int RtlCompressBuffer(ushort f, byte[] s, int sl, byte[] d, int dl, int chunk, out int n, byte[] ws);

    [Fact]
    public void Reads_the_jars_java_ran_from_a_compressed_prefetch()
    {
        var plain = System.Text.Encoding.Unicode.GetBytes("\0\0\\VOLUME{01d}\\USERS\\X\\DOWNLOADS\\LOADER.JAR\0\\VOLUME{01d}\\WINDOWS\\A.DLL\0" + new string('z', 3000));
        RtlGetCompressionWorkSpaceSize(4, out var ws, out _); var d = new byte[plain.Length + 1024];
        Assert.Equal(0, RtlCompressBuffer(4, plain, plain.Length, d, d.Length, 4096, out var n, new byte[ws]));
        byte[] file = [(byte)'M', (byte)'A', (byte)'M', 4, .. BitConverter.GetBytes(plain.Length), .. d[..n]];
        Assert.Equal(["\\VOLUME{01d}\\USERS\\X\\DOWNLOADS\\LOADER.JAR"], SystemTracesModule.JarsIn(SystemTracesModule.Unpack(file)!));
    }
}
