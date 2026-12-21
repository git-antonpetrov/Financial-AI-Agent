global using System.Text.Json;

using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;

namespace FinancialAdmin.Desktop;

/// <summary>Создаёт единственную оболочку рабочего стола и подключает системную тему.</summary>
public sealed partial class App : Application
{
    /// <summary>Запускает оконный цикл на основном потоке.</summary>
    [STAThread]
    public static int Main(string[] args) =>
        AppBuilder.Configure<App>().UsePlatformDetect().StartWithClassicDesktopLifetime(args);

    /// <summary>Загружает ресурсы для светлой и тёмной тем.</summary>
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    /// <summary>Связывает время жизни приложения с главным окном.</summary>
    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.MainWindow = new Shell();
        base.OnFrameworkInitializationCompleted();
    }
}
