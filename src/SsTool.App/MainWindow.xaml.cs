using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using SsTool.Core;

namespace SsTool.App;

public sealed record FindingRow(Finding F, DateTimeOffset Seen)
{
    static Brush B(string hex) { var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!; b.Freeze(); return b; }
    static readonly Brush High = B("#FF5C57"), Medium = B("#FFA23A"), Low = B("#C8B87A"), Info = B("#6C7380");
    public string Time => F.Time?.ToString("yyyy-MM-dd HH:mm") ?? "";
    public string SeenText => Seen.ToString("HH:mm:ss");
    public string Sev => F.Severity switch { Severity.High => "Élevée", Severity.Medium => "Moyenne", Severity.Low => "Faible", _ => "Info" };
    public Brush SevBrush => F.Severity switch { Severity.High => High, Severity.Medium => Medium, Severity.Low => Low, _ => Info };
    public string Module => F.Module;
    public string Title => F.Title;
    public string Evidence => F.Evidence;
}

public partial class MainWindow : Window
{
    readonly Signatures sigs = Signatures.LoadEmbedded();
    readonly ObservableCollection<FindingRow> rows = [], history = [], live = [];
    readonly ICollectionView view;
    ScanResult? result;
    LiveMonitor? monitor;
    readonly string? screenshotPath;
    readonly bool autoSend;

    public MainWindow()
    {
        InitializeComponent();
        view = CollectionViewSource.GetDefaultView(rows);
        view.Filter = o => o is FindingRow r && Visible(r);
        ResultsGrid.ItemsSource = view;
        LiveGrid.ItemsSource = live;
        HistoryGrid.ItemsSource = history;

        var admin = Forensics.IsAdmin();
        AdminText.Text = admin ? "Mode administrateur : analyse complète." : "Sans droits administrateur : Prefetch, journal USN et BAM seront ignorés.";
        AdminBtn.Visibility = admin ? Visibility.Collapsed : Visibility.Visible;

        // The webhook is never in the source. Order: webhook.txt next to the exe, else the one baked in at build time, else the staff pastes it.
        var file = Path.Combine(AppContext.BaseDirectory, "webhook.txt");
        var url = File.Exists(file) ? File.ReadAllText(file).Trim() : EmbeddedWebhook();
        if (DiscordWebhook.IsValidUrl(url))
        {
            WebhookBox.Password = url!;
            WebhookPanel.Visibility = Visibility.Collapsed; WebhookFixed.Visibility = Visibility.Visible; // the player never sees the URL
            autoSend = true; // a baked-in staff webhook means the report goes out by itself at the end of the scan (the consent screen says so)
        }

        var args = Environment.GetCommandLineArgs();
        var i = Array.IndexOf(args, "--screenshot");
        if (i >= 0 && i + 1 < args.Length) { screenshotPath = args[i + 1]; Loaded += async (_, _) => await ScreenshotMode(); }
    }

    static string? EmbeddedWebhook()
    {
        using var s = typeof(MainWindow).Assembly.GetManifestResourceStream("webhook.txt");
        if (s is null) return null;
        using var r = new StreamReader(s);
        return r.ReadToEnd().Trim();
    }

    bool Visible(FindingRow r)
    {
        var ok = r.F.Severity switch { Severity.High => ChipHigh.IsChecked == true, Severity.Medium => ChipMed.IsChecked == true, Severity.Low => ChipLow.IsChecked == true, _ => ChipInfo.IsChecked == true };
        var q = SearchBox.Text.Trim();
        return ok && (q.Length == 0 || r.Title.Contains(q, StringComparison.OrdinalIgnoreCase) || r.Evidence.Contains(q, StringComparison.OrdinalIgnoreCase) || r.Module.Contains(q, StringComparison.OrdinalIgnoreCase));
    }

    // --- navigation / consent ---
    void Nav_Checked(object s, RoutedEventArgs e)
    {
        if (PanelResults is null) return;
        PanelResults.Visibility = NavResults.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PanelInstances.Visibility = NavInstances.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PanelLive.Visibility = NavLive.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PanelHistory.Visibility = NavHistory.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PanelLog.Visibility = NavLog.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PanelSend.Visibility = NavSend.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (NavSend.IsChecked == true) RefreshPreview();
    }

    void ConsentCheck_Click(object s, RoutedEventArgs e) => ConsentBtn.IsEnabled = ConsentCheck.IsChecked == true;
    void Consent_Click(object s, RoutedEventArgs e) => Consent.Visibility = Visibility.Collapsed;

    void Admin_Click(object s, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" }); Application.Current.Shutdown(); }
        catch { StatusText.Text = "Élévation refusée : le scan continue sans droits administrateur."; }
    }

    // --- scan ---
    async void Scan_Click(object s, RoutedEventArgs e) => await RunScan();

    async Task RunScan()
    {
        ScanBtn.IsEnabled = CopyBtn.IsEnabled = ExportBtn.IsEnabled = false;
        Busy.Visibility = Visibility.Visible;
        VerdictText.Text = "Scan en cours…"; ScoreText.Text = "…";
        try
        {
            var progress = new Progress<string>(m => StatusText.Text = m); // created here so it posts to the UI thread
            result = await Task.Run(() => Scanner.Run(sigs, progress));
            rows.Clear();
            foreach (var f in result.Findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Time)) rows.Add(new FindingRow(f, result.At));
            foreach (var f in result.Findings.Where(f => f.Severity > Severity.Info).OrderByDescending(f => f.Severity)) history.Insert(0, new FindingRow(f, result.At));
            InstancesGrid.ItemsSource = result.GameDirs;
            LogBox.Text = string.Join("\n", result.Log);
            ShowVerdict();
            StatusText.Text = $"Scan terminé à {result.At:HH:mm:ss} : {result.GameDirs.Count} instance(s), {result.Findings.Count} constat(s).";
            CopyBtn.IsEnabled = ExportBtn.IsEnabled = true;
            if (autoSend && screenshotPath is null) await AutoSend();
        }
        catch (Exception ex)
        {
            VerdictText.Text = "Le scan a échoué"; StatusText.Text = ex.Message; ScoreText.Text = "!";
            LogBox.Text = ex.ToString();
            MessageBox.Show(ex.ToString(), "Elysia SS : le scan a échoué (Ctrl+C pour copier)", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { ScanBtn.IsEnabled = true; Busy.Visibility = Visibility.Hidden; }
    }

    void ShowVerdict()
    {
        var v = Scoring.Score(result!.Findings);
        ScoreText.Text = v.Score.ToString(); // number of strong + medium findings, not a score
        ScoreText.Foreground = (Brush)FindResource(v.High > 0 ? "High" : v.Medium > 0 ? "Medium" : v.Low > 0 ? "Low" : "Accent");
        VerdictText.Text = v.Label;
        SummaryText.Text = $"{v.High} élevée(s), {v.Medium} moyenne(s), {v.Low} faible(s). Il n'y a pas de verdict automatique : regarde la liste complète des mods et les preuves.";
        var conns = result.Findings.Where(f => f.Kind == "connection" && f.Time is not null).OrderBy(f => f.Time).ToList();
        ElysiaText.Text = conns.Count == 0
            ? "Aucune connexion à elysiasmp trouvée dans les logs de ce PC."
            : $"{conns.Count} connexion(s) à elysiasmp dans les logs, la dernière le {conns[^1].Time:dd/MM/yyyy à HH:mm}.";
    }

    void Filter_Changed(object s, RoutedEventArgs e) => view?.Refresh();

    void Results_SelectionChanged(object s, SelectionChangedEventArgs e) =>
        DetailBox.Text = ResultsGrid.SelectedItem is FindingRow r ? $"{r.Module} · {r.Sev}{(r.F.Time is { } t ? $" · {t:yyyy-MM-dd HH:mm:ss}" : "")}\n{r.Evidence}" : "";

    void CopyLog_Click(object s, RoutedEventArgs e) { if (LogBox.Text.Length > 0) Clipboard.SetText(LogBox.Text); }

    void CopyEvidence_Click(object s, RoutedEventArgs e) { if (DetailBox.Text.Length > 0) Clipboard.SetText(DetailBox.Text); }

    ReportMeta Meta() => new(result!.At, result.Admin, result.GameDirs.Count, string.IsNullOrWhiteSpace(NoteBox.Text) ? null : NoteBox.Text.Trim());

    void Copy_Click(object s, RoutedEventArgs e)
    {
        Clipboard.SetText(ReportBuilder.Text(result!.Findings, Meta()));
        StatusText.Text = "Résultats copiés dans le presse-papiers.";
    }

    void Export_Click(object s, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.SaveFileDialog { Filter = "Rapport HTML|*.html|JSON|*.json|Texte|*.txt", FileName = $"rapport-ss-{DateTime.Now:yyyyMMdd-HHmm}" };
        if (dlg.ShowDialog() != true) return;
        var m = Meta();
        File.WriteAllText(dlg.FileName, Path.GetExtension(dlg.FileName).ToLowerInvariant() switch
        {
            ".json" => ReportBuilder.Json(result!.Findings, m),
            ".txt" => ReportBuilder.Text(result!.Findings, m),
            _ => ReportBuilder.Html(result!.Findings, m),
        });
        StatusText.Text = $"Rapport écrit dans {dlg.FileName}";
    }

    // --- live ---
    void Live_Click(object s, RoutedEventArgs e)
    {
        if (monitor is not null) { monitor.Dispose(); monitor = null; LiveBtn.Content = "Démarrer la surveillance"; LiveStatus.Text = "Arrêtée."; return; }
        if (result is null) { LiveStatus.Text = "Lance d'abord un scan : la surveillance a besoin de la liste des instances."; return; }
        monitor = new LiveMonitor(sigs, result.GameDirs);
        monitor.Detected += f => Dispatcher.BeginInvoke(() =>
        {
            var r = new FindingRow(f, DateTimeOffset.Now);
            live.Insert(0, r);
            if (f.Severity > Severity.Info) history.Insert(0, r);
            LiveStatus.Text = $"Active · dernier événement {r.SeenText}";
        });
        monitor.Start(Scanner.ExtraDirs(), Scanner.TempDirs());
        LiveBtn.Content = "Arrêter la surveillance"; LiveStatus.Text = "Active.";
    }

    protected override void OnClosed(EventArgs e) { monitor?.Dispose(); base.OnClosed(e); }

    // --- Discord ---
    async Task AutoSend()
    {
        StatusText.Text = "Envoi automatique du rapport au staff…";
        var err = await DiscordWebhook.SendAsync(WebhookBox.Password, result!.Findings, Meta());
        StatusText.Text = err is null ? "Scan terminé : rapport envoyé automatiquement au staff." : $"Scan terminé, mais l'envoi au staff a échoué : {err}";
    }

    void Note_Changed(object s, TextChangedEventArgs e) { if (IsLoaded && NavSend.IsChecked == true) RefreshPreview(); }

    void RefreshPreview()
    {
        PreviewBox.Text = result is null
            ? "Lance d'abord un scan."
            : $"Rapport SS : {Scoring.Score(result.Findings).Label}\n{(string.IsNullOrWhiteSpace(NoteBox.Text) ? "" : "Note : " + NoteBox.Text.Trim() + "\n")}\n{DiscordWebhook.Summary(result.Findings)}\n+ fichier joint : rapport-ss-{result.At:yyyyMMdd-HHmm}.html (rapport complet)";
        UpdateSendEnabled();
    }

    void SendConsent_Click(object s, RoutedEventArgs e) => UpdateSendEnabled();
    void UpdateSendEnabled() => SendBtn.IsEnabled = result is not null && SendConsent.IsChecked == true;

    async void Send_Click(object s, RoutedEventArgs e)
    {
        SendBtn.IsEnabled = false; SendStatus.Foreground = (Brush)FindResource("Muted"); SendStatus.Text = "Envoi…";
        var err = await DiscordWebhook.SendAsync(WebhookBox.Password, result!.Findings, Meta());
        SendStatus.Foreground = (Brush)FindResource(err is null ? "Accent" : "High");
        SendStatus.Text = err ?? "Rapport envoyé.";
        UpdateSendEnabled();
    }

    // --- dev check: renders the window to a PNG (used to verify the layout without a screen) ---
    async Task ScreenshotMode()
    {
        var args = Environment.GetCommandLineArgs();
        if (!args.Contains("--consent"))
        {
            Consent.Visibility = Visibility.Collapsed;
            await RunScan();
            (args.Contains("--send") ? NavSend : NavResults).IsChecked = true;
        }
        await Task.Delay(400);
        UpdateLayout();
        var rtb = new RenderTargetBitmap((int)ActualWidth, (int)ActualHeight, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(this);
        var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(rtb));
        using (var fs = File.Create(screenshotPath!)) enc.Save(fs);
        Application.Current.Shutdown();
    }
}
