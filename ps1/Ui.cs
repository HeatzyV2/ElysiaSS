// Replaces what the WPF build normally generates: loads the window from its XAML text. The code behind is src/SsTool.App/MainWindow.xaml.cs, unchanged.
using System.Diagnostics;
using System.Windows;

namespace SsTool.App
{
    public partial class MainWindow
    {
        void InitializeComponent()
        {
            Window w;
            using (var s = typeof(MainWindow).Assembly.GetManifestResourceStream("ui.xaml")) w = (Window)System.Windows.Markup.XamlReader.Load(s);
            Resources = w.Resources;
            var props = w.GetLocalValueEnumerator();
            var content = w.Content; w.Content = null;
            while (props.MoveNext())
                if (!props.Current.Property.ReadOnly && props.Current.Property != ContentProperty && props.Current.Property != NameScope.NameScopeProperty) SetValue(props.Current.Property, props.Current.Value);
            WindowStartupLocation = w.WindowStartupLocation;
            Content = content;
            Wire(NameScope.GetNameScope(w));
        }
    }

    /// <summary>"Relancer en administrateur" restarts powershell.exe: it needs the script's path as argument.</summary>
    static class Process
    {
        public static string Arguments = "";
        public static void Start(ProcessStartInfo i) { i.Arguments = Arguments; System.Diagnostics.Process.Start(i); }
    }

    public static class Launcher
    {
        public static void Run(string folder, string restartArguments)
        {
            AppContext.BaseDirectory = folder; Process.Arguments = restartArguments;
            System.Net.ServicePointManager.SecurityProtocol |= System.Net.SecurityProtocolType.Tls12;
            new App().Run(new MainWindow());
        }
    }
}
