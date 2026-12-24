using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Выполняет однократную инициализацию Avalonia Headless на выделенном UI-потоке сборки.</summary>
internal static class AvaloniaHeadlessFixture
{
    private static readonly object Sync = new();
    private static bool initialized;

    /// <summary>Гарантирует однократный запуск среды Avalonia Headless без повторного создания диспетчера.</summary>
    internal static void EnsureInitialized()
    {
        if (initialized || Application.Current != null)
        {
            initialized = true;
            return;
        }
        lock (Sync)
        {
            if (initialized || Application.Current != null)
            {
                initialized = true;
                return;
            }
            Exception? startupError = null;
            using var ready = new ManualResetEventSlim();
            var thread = new Thread(() =>
            {
                try
                {
                    AppBuilder.Configure<App>()
                        .UseSkia()
                        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false })
                        .SetupWithoutStarting();
                }
                catch (Exception ex)
                {
                    startupError = ex;
                    ready.Set();
                    return;
                }
                ready.Set();
                Dispatcher.UIThread.MainLoop(CancellationToken.None);
            })
            {
                IsBackground = true,
                Name = "AvaloniaHeadlessUI"
            };
            if (OperatingSystem.IsWindows()) thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            ready.Wait();
            if (startupError != null) throw new InvalidOperationException("Не удалось инициализировать Avalonia Headless.", startupError);
            initialized = true;
        }
    }

    /// <summary>Выполняет синхронное действие на UI-потоке Avalonia.</summary>
    internal static void Run(Action action)
    {
        EnsureInitialized();
        if (Dispatcher.UIThread.CheckAccess())
        {
            action();
            return;
        }
        Dispatcher.UIThread.InvokeAsync(action).GetAwaiter().GetResult();
    }

    /// <summary>Выполняет асинхронное действие на UI-потоке Avalonia с сохранением контекста диспетчера.</summary>
    internal static async Task RunAsync(Func<Task> action)
    {
        EnsureInitialized();
        if (Dispatcher.UIThread.CheckAccess())
        {
            await action();
            return;
        }
        await Dispatcher.UIThread.InvokeAsync(action);
    }

    /// <summary>Имитирует нажатие кнопки по её имени в дереве контрола.</summary>
    internal static void Click(Control owner, string name) =>
        owner.FindControl<Button>(name)!.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

    /// <summary>Ожидает завершения фоновой операции оболочки с ограничением времени.</summary>
    internal static async Task WaitIdleAsync(Shell shell, int timeoutMs = 10_000)
    {
        var stopwatch = Stopwatch.StartNew();
        while (shell.Busy)
        {
            if (stopwatch.ElapsedMilliseconds > timeoutMs)
                throw new TimeoutException($"Оболочка Shell не завершила фоновую операцию за {timeoutMs} мс.");
            await Task.Delay(5);
        }
    }

    /// <summary>Ожидает целевую прозрачность элемента, пока анимация тоста не завершится или не истечёт срок.</summary>
    internal static async Task WaitOpacityAsync(Control target, double expected, int timeoutMs = 2_000)
    {
        var stopwatch = Stopwatch.StartNew();
        while (Math.Abs(target.Opacity - expected) > 0.005)
        {
            if (stopwatch.ElapsedMilliseconds > timeoutMs)
                throw new TimeoutException(
                    $"Прозрачность не достигла {expected} за {timeoutMs} мс, текущее значение {target.Opacity}.");
            await Task.Delay(5);
        }
    }

    /// <summary>Изолирует переменные профиля пользователя на время синхронной проверки настроек.</summary>
    internal static void WithIsolatedProfile(Action action)
    {
        WithIsolatedProfileAsync(() =>
        {
            action();
            return Task.CompletedTask;
        }).GetAwaiter().GetResult();
    }

    /// <summary>Изолирует переменные профиля пользователя на время асинхронной проверки настроек.</summary>
    internal static async Task WithIsolatedProfileAsync(Func<Task> action)
    {
        string[] names = ["APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "FAA_WORKSTATION_ROOT"];
        var saved = names.ToDictionary(name => name, Environment.GetEnvironmentVariable);
        var profile = Directory.CreateTempSubdirectory("desktop-test-profile-");
        try
        {
            foreach (string name in names)
            {
                string value = name == "FAA_WORKSTATION_ROOT"
                    ? Path.Combine(profile.FullName, "station")
                    : profile.FullName;
                Environment.SetEnvironmentVariable(name, value);
            }
            await action();
        }
        finally
        {
            foreach (var (name, value) in saved) Environment.SetEnvironmentVariable(name, value);
            try { profile.Delete(recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
