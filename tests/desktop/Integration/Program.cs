using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Interactivity;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Запускает интеграционные CLI-режимы (--backend, --isolated, --window) и автономный прогон.</summary>
internal static class Program
{
    /// <summary>Изолирует профиль запуска и передаёт управление выбранному режиму проверки.</summary>
    [STAThread]
    public static void Main(string[] args)
    {
        var profile = Directory.CreateTempSubdirectory("desktop-check-");
        string directory = Environment.CurrentDirectory;
        try
        {
            foreach (string name in new[] { "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR", "XDG_CONFIG_HOME" })
                Environment.SetEnvironmentVariable(name, profile.FullName);
            Environment.SetEnvironmentVariable("FAA_WORKSTATION_ROOT", Path.Combine(profile.FullName, "station"));
            Run(args);
        }
        finally
        {
            Environment.CurrentDirectory = directory;
            try { profile.Delete(recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    /// <summary>Выбирает режим проверки, ограничивая время работы оконного диспетчера.</summary>
    private static void Run(string[] args)
    {
        if (args.Length == 0)
        {
            RunHeadlessSuiteAsync().GetAwaiter().GetResult();
            return;
        }
        if (args is not ["--backend" or "--isolated" or "--window"])
            throw new ArgumentException("Expected --backend, --isolated or --window.");

        var start = Stopwatch.StartNew();
        var builder = AppBuilder.Configure<App>();
        if (args is ["--window"]) builder.UsePlatformDetect();
        else builder.UseSkia().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
        builder.SetupWithoutStarting();

        using var done = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        Task test = CheckSessionAsync(start, args[0]);
        _ = test.ContinueWith(_ => done.Cancel(), TaskScheduler.Default);
        Dispatcher.UIThread.MainLoop(done.Token);
        if (!test.IsCompleted) throw new TimeoutException();
        test.GetAwaiter().GetResult();
    }

    /// <summary>Прогоняет все headless-сценарии при запуске исполняемого файла без аргументов.</summary>
    private static async Task RunHeadlessSuiteAsync()
    {
        var transport = new TransportTests();
        await transport.SendsLocalSecretHeaderToLoopbackServer();
        await transport.RejectsWrongSecretWith401And403(401);
        await transport.DisablesAutoRedirectAndDoesNotLeakSecret();
        await transport.ReportsFailureAndUnreachableWhenPortClosedOrSidecarStopped();
        await transport.StreamsMultipartUploadToLoopbackServer();
        await transport.ReadsSseProgressStreamAndReconnectsAfterDrop();
        await transport.DownloadsOriginalFileStreamAndPropagatesErrors();

        var access = new AccessTests();
        access.LanguagePreferenceRoundTrip();
        await access.SignInOtpValidationAndPairingLifecycle();
        await access.SignInOtpErrorCodesLanguageToggleAndReopen();
        await access.SignInAndSignOutClearProtectedFieldsAndSession();
        await access.SessionResetOnExpiredEventsStopsBatch();
        await access.BatchApprovalLocksNavigationAndNested401RevokesAccess();
        await access.EnrollmentWorkflowAndValidation();
        await access.EnrollmentFailuresShowExplicitStateWithoutSoftwareFallback(false, "Недоступен TPM.");
        await access.EnrollmentFailuresShowExplicitStateWithoutSoftwareFallback(true, "Срок действия сертификата истёк.");
        await access.WorkstationSettingsCancelsModelInstallation();

        var network = new NetworkTests();
        network.TopologyNodesRoutesPanZoomKeyboardAndBounds(false);
        network.TopologyNodesRoutesPanZoomKeyboardAndBounds(true);
        await network.NetworkViewHasNoOuterScrollViewer();

        var documents = new DocumentTests();
        await documents.CatalogSearchAndRegistryFilters();
        await documents.CatalogStatusFiltersSearchResetAndRevisionCard();
        await documents.RegistryEachFilterChangesRequestAndSelection();
        await documents.RevisionCardDetailsOriginsPaginationAndDownload();
        await documents.AgentRequestsTranslationPartialApprovalAndSelection();
        await documents.RequestsCountVisibilityAndAlignment(960);
        await documents.ManualUploadOriginQueueCancelAndRepeat();
        await documents.AuditVerificationAndStaleVerificationClear();

        var monitoring = new MonitoringTests();
        await monitoring.OverviewConnectionStatusAndHealthLegend(false);
        await monitoring.OverviewConnectionStatusAndHealthLegend(true);
        await monitoring.MonitoringSectionsFiltersChartsAndAccessDenial(false);
        await monitoring.MonitoringSectionsFiltersChartsAndAccessDenial(true);

        Console.WriteLine("Desktop headless checks OK");
    }

    /// <summary>Ожидает завершения запроса и отрисовки без блокировки диспетчера.</summary>
    private static async Task WaitAsync(Shell window)
    {
        do { await Task.Delay(20); } while (window.Busy);
        window.UpdateLayout();
    }

    /// <summary>Выполняет команду через обработчик кнопки.</summary>
    private static void Click(Control owner, string name) =>
        owner.FindControl<Button>(name)!.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

    /// <summary>Получает снимок и проверяет карту только при явном запуске с учебным процессом.</summary>
    private static async Task CheckSessionAsync(Stopwatch start, string mode)
    {
        var shell = new Shell();
        try
        {
            shell.Show();
            Console.WriteLine($"window_ms={start.ElapsedMilliseconds} working_set_bytes={Environment.WorkingSet}");
            await WaitAsync(shell);
            if (!shell.Connected || shell.SignedIn) throw new InvalidOperationException("Initial state");
            Console.WriteLine($"ipc_ms={start.ElapsedMilliseconds} idle_working_set_bytes={Environment.WorkingSet}");
            if (mode == "--backend") return;
            var page = shell.FindControl<ContentControl>("Page")!;
            if (page.Content is ProcessingSettingsView settings)
            {
                var remote = settings.GetVisualDescendants().OfType<RadioButton>()
                    .Single(button => button.Content as string == ((ProcessingSettingsViewModel)settings.DataContext!).Text.Remote);
                remote.IsChecked = true;
                Click(settings, "Save");
                await WaitAsync(shell);
                if (page.Content is not SignInView) throw new InvalidOperationException("First launch");
            }
            var view = (SignInView)page.Content!;
            if (view.FindControl<TextBox>("ServerUrl") != null || view.FindControl<TextBox>("Username") != null)
                throw new InvalidOperationException("Editable login destination");
            view.FindControl<TextBox>("Password")!.Text = Guid.NewGuid().ToString();
            view.FindControl<SecondFactorView>("Factor")!.Code.Text = "123456";
            Click(view, "SignIn");
            await WaitAsync(shell);
            if (!shell.SignedIn) throw new InvalidOperationException("Login");
            if (view.FindControl<TextBox>("Password")!.Text is { Length: > 0 }
                || view.FindControl<SecondFactorView>("Factor")!.Code.Text is { Length: > 0 })
                throw new InvalidOperationException("Credentials retained");
            shell.Navigate(Route.Network);
            await WaitAsync(shell);
            var network = (NetworkView)page.Content!;
            if (network.NodeCount < 2 || network.RouteCount < 1 || !network.IsEffectivelyVisible)
                throw new InvalidOperationException("Topology");
            foreach (int percent in new[] { 100, 125, 150, 200 })
            {
                double scale = percent / 100d;
                using var image = new RenderTargetBitmap(PixelSize.FromSize(network.Bounds.Size, scale),
                    new Vector(96 * scale, 96 * scale));
                image.Render(network);
                Console.WriteLine($"map_scale={percent} pixels={image.PixelSize} nodes={network.NodeCount} routes={network.RouteCount}");
            }
            Click(shell, "ThemeButton");
            Click(shell, "Language");
            await WaitAsync(shell);
            network = (NetworkView)page.Content!;
            Click(shell, "Reload");
            await WaitAsync(shell);
            if (network.RouteCount == 0) throw new InvalidOperationException("Refresh");
            if (mode == "--isolated")
            {
                using var child = Process.GetProcessById(shell.BackendProcessId!.Value);
                child.Kill(entireProcessTree: true);
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(50));
                while (shell.BackendProcessId != null) await Task.Delay(50, deadline.Token);
                if (shell.SignedIn || page.Content != null || network.NodeCount != 0)
                    throw new InvalidOperationException("Stale data after backend exit");
                Click(shell, "Reload");
                await WaitAsync(shell);
                if (!shell.Connected || shell.SignedIn) throw new InvalidOperationException("Backend restart");
                Console.WriteLine("IPC loss and restart OK");
                return;
            }
            Click(shell, "Logout");
            await WaitAsync(shell);
            if (shell.SignedIn || network.NodeCount != 0) throw new InvalidOperationException("Logout");
        }
        finally
        {
            shell.Close();
        }
    }
}
