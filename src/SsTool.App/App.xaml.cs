namespace SsTool.App;

public partial class App : System.Windows.Application
{
    public App()
    {
        // No log file on the player's disk: an error is shown in a box whose text can be copied (Ctrl+C) and sent to the staff.
        DispatcherUnhandledException += (_, e) => { Show(e.Exception); e.Handled = true; };
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Show(e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) => { Show(e.Exception); e.SetObserved(); };
    }

    static void Show(Exception? ex) =>
        System.Windows.MessageBox.Show(ex?.ToString() ?? "erreur inconnue", "Elysia SS : erreur (Ctrl+C pour copier)", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
}
