global using System.Net.Http;
global using System.Text.Json;
global using System.Windows;
global using System.Windows.Controls;
global using System.Windows.Media;

using System.Runtime.InteropServices;

namespace FinancialAdmin;

/// <summary>Запускает рабочую станцию администратора.</summary>
public partial class App : Application
{
    internal const string ApplicationId = Sidecar.ApplicationId;

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string applicationId);

    /// <summary>Создаёт единственное основное окно с локальным API.</summary>
    protected override void OnStartup(StartupEventArgs e)
    {
        _ = SetCurrentProcessExplicitAppUserModelID(ApplicationId);
        base.OnStartup(e);
        MainWindow = new MainWindow();
        MainWindow.Show();
    }
}
