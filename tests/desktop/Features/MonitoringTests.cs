using System.Net;
using System.Text;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.VisualTree;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет обзор состояния соединения, легенду индикаторов и все разделы мониторинга.</summary>
public sealed class MonitoringTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    /// <summary>Отображает состояние подключения, сводку очереди и видимую легенду индикаторов на выбранном языке.</summary>
    public Task OverviewConnectionStatusAndHealthLegend(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var overview = new OverviewViewModel(english, api);
        var view = new OverviewView { DataContext = overview };
        var window = new Window { Width = 760, Height = 540, Content = view };
        try
        {
            window.Show();
            var state = new ApplicationState(
                "local",
                "session-1",
                1,
                DateTimeOffset.UtcNow,
                true,
                "admin",
                "superadmin",
                true,
                null,
                null,
                [new("j1", "processing"), new("j2", "done"), new("j3", "error")],
                new ApplicationState.ConnectionInfo("connected", LastSuccessAt: DateTimeOffset.UtcNow),
                new ApplicationState.RenewalInfo("current"));
            overview.UpdateState(state);
            await overview.RefreshAsync();
            window.UpdateLayout();

            Assert.Empty(view.GetVisualDescendants().OfType<ConnectionStatusView>());
            var buttons = view.GetVisualDescendants().OfType<Button>()
                .Where(b => b.GetType() == typeof(Button) && b.IsVisible).ToArray();
            var refreshButton = Assert.Single(buttons);
            Assert.Equal(overview.Text.Reload, refreshButton.Content);
            var statusLabel = view.GetVisualDescendants().OfType<TextBlock>()
                .Single(block => block.IsVisible && block.Text == overview.Status);
            Assert.Contains("connected", statusLabel.Classes);
            Assert.DoesNotContain(view.GetVisualDescendants().OfType<TextBlock>(),
                block => block.Text is { } text && (text.Contains(overview.Monitor.Text.Stale) || text.Contains(overview.Monitor.Text.Snapshot)));
            Assert.Contains(overview.Text.Active, overview.Connection);
            Assert.Equal($"{overview.Text.Queue} · 1", overview.Queue);
            Assert.DoesNotContain(overview.Text.Unknown, overview.LastSuccess);
        }
        finally
        {
            window.Close();
        }
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    /// <summary>Проверяет ядро, ресурсы, службы, журналы с фильтрами, проверки, сертификаты, анклав и отказ 403.</summary>
    public Task MonitoringSectionsFiltersChartsAndAccessDenial(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        var view = new MonitoringView { DataContext = model };
        var window = new Window { Width = 540, Height = 430, Content = view };
        try
        {
            window.Show();
            await model.RefreshAsync();
            window.UpdateLayout();
            var runtime = Assert.IsType<RuntimeOverviewViewModel>(model.Report);
            Assert.Contains(runtime.Rows, row => row.Title == "RAG");

            var picker = view.FindControl<ComboBox>("SectionPicker")!;
            picker.SelectedIndex = 1;
            window.UpdateLayout();
            var resources = Assert.IsType<ResourceChartsViewModel>(model.Report);
            Assert.Equal(4, resources.Charts.Count);
            Assert.Equal(1024, resources.Charts[2].Maximum);
            Assert.Equal(512, Assert.Single(resources.Charts[2].Samples));
            Assert.Equal(120, resources.Meters[0].Segments);
            Assert.True(resources.Meters[0].High);
            Assert.True(resources.Meters[1].Missing);
            var traffic = resources.Groups[0];
            Assert.True(traffic.HasSamples);
            Assert.Contains("→", traffic.Caption);
            Assert.Contains("↓", traffic.Counters);
            Assert.Contains("↑", traffic.Counters);
            Assert.Equal(30, traffic.Columns);
            Assert.False(resources.Groups[1].HasSamples);
            Assert.Equal(model.Text.NoSamples, resources.Groups[1].Caption);
            Assert.NotEmpty(view.GetVisualDescendants().OfType<ResourcePlot>());

            picker.SelectedIndex = 2;
            var services = Assert.IsType<ServicesViewModel>(model.Report);
            Assert.True(services.IsEmpty);
            Assert.DoesNotContain(view.GetVisualDescendants().OfType<TextBlock>(),
                block => block.Text is { } text && (text.Contains(model.Text.Stale) || text.Contains(model.Text.Snapshot)));

            picker.SelectedIndex = 3;
            window.UpdateLayout();
            Assert.Null(view.FindControl<ComboBox>("ServiceFilter"));
            view.FindControl<ComboBox>("LevelFilter")!.SelectedIndex = 3;
            view.FindControl<Button>("ApplyFilters")!.Command!.Execute(null);
            Assert.Contains("level=error", handler.Query);
            Assert.DoesNotContain("service=", handler.Query);
            var logs = Assert.IsType<LogsViewModel>(model.Report);
            Assert.Equal(model.Text.NoText, Assert.Single(logs.Rows).Details);

            window.UpdateLayout();
            Assert.Single(view.GetVisualDescendants().OfType<Expander>()).IsExpanded = true;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.True(Assert.Single(view.GetVisualDescendants().OfType<Expander>()).IsExpanded);

            handler.Deny = true;
            await model.RefreshAsync();
            Assert.Null(model.Report);
            Assert.NotEmpty(model.Message);
            Assert.DoesNotContain("PRIVATE", model.Message, StringComparison.Ordinal);

            handler.Deny = false;
            await model.RefreshAsync();
            Assert.Contains("level=error", handler.Query);
            Assert.DoesNotContain("service=", handler.Query);
            Assert.IsType<LogsViewModel>(model.Report);

            picker.SelectedIndex = 4;
            var checks = Assert.IsType<ChecksViewModel>(model.Report);
            Assert.Equal(model.Text.Access, checks.Rows[0].Title);
            Assert.Equal("PostgreSQL · TLS", checks.Rows[1].Title);
            Assert.Equal(model.Text.IssuesDetected, model.ChecksSummary);
            Assert.True(model.ChecksHaveIssues);
            Assert.False(model.ChecksHealthy);

            picker.SelectedIndex = 3;
            Assert.Equal(model.Text.AllLevels, model.SelectedLevel);
            Assert.DoesNotContain("level=", handler.Query);

            picker.SelectedIndex = 5;
            var certificates = Assert.IsType<CertificatesViewModel>(model.Report);
            Assert.Equal(english ? "Renewal CA" : "CA продления", Assert.Single(certificates.Rows).Title);
            Assert.True(Assert.Single(certificates.Rows).Warning);

            picker.SelectedIndex = 6;
            var enclave = Assert.IsType<EnclaveViewModel>(model.Report);
            Assert.DoesNotContain(enclave.Rows, item => item.Title == model.Text.Allowed);

            int calls = handler.Calls;
            model.Dispose();
            await model.RefreshAsync();
            Assert.Null(model.Report);
            Assert.Equal(calls, handler.Calls);
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет сводный статус проверок для исправного состояния, проблем и отсутствия данных.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ChecksSummaryReflectsHealthyIssuesAndEmptyStates(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        model.InitializeSection(4);
        var view = new MonitoringView { DataContext = model };
        var window = new Window { Width = 900, Height = 540, Content = view };
        try
        {
            window.Show();
            var summary = view.FindControl<TextBlock>("ChecksSummary")!;

            handler.ChecksPayload = """
                "checks":[{"name":"PostgreSQL · TLS (pg_stat_ssl)","status":"ok"}],
                "certificates":[{"name":"CA продления","status":"valid"}]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.True(model.ChecksHealthy);
            Assert.False(model.ChecksHaveIssues);
            Assert.Equal(model.Text.AllChecksPassed, model.ChecksSummary);
            Assert.Contains("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
            var checks = Assert.IsType<ChecksViewModel>(model.Report);
            Assert.Equal("PostgreSQL · TLS", Assert.Single(checks.Rows).Title);
            Assert.Equal(english ? "Renewal CA" : "CA продления", Assert.Single(checks.Certificates.Rows).Title);

            handler.ChecksPayload = """
                "checks":[{"name":"PostgreSQL · TLS (pg_stat_ssl)","status":"violation"}],
                "certificates":[{"name":"CA продления","status":"valid"}]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ChecksHealthy);
            Assert.True(model.ChecksHaveIssues);
            Assert.Equal(model.Text.IssuesDetected, model.ChecksSummary);
            Assert.Contains("issue", summary.Classes);

            handler.ChecksPayload = """
                "checks":[],
                "certificates":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ChecksHealthy);
            Assert.False(model.ChecksHaveIssues);
            Assert.Equal(model.Text.Missing, model.ChecksSummary);
            Assert.DoesNotContain("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет строку Gramine Direct без дублирования флага и состояния манифеста.</summary>
    [Theory]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [InlineData(false, null)]
    [InlineData(true, true)]
    public void RuntimeOverviewGramineRowOmitsDuplicateFlag(bool english, bool? manifestVerified)
    {
        var text = new MonitoringText(english);
        var report = new MonitoringReports.HomeReport(
            "ok",
            false,
            null,
            Summary: new MonitoringReports.SummaryReport("ok", false, null, true, null, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, true),
            Enclave: new MonitoringReports.EnclaveReport("ok", false, null, true, true,
                new MonitoringReports.Isolation("gramine-direct", true, false, true, true, true, manifestVerified), [], true, []));

        var model = new RuntimeOverviewViewModel(text, report);
        var row = Assert.Single(model.Summary, item => item.Title == "Gramine Direct");
        string expectedDetails = manifestVerified switch
        {
            true => text.Manifest,
            false => text.ManifestMismatch,
            null => text.UnknownManifest
        };
        Assert.Equal(text.Flag(true), row.Value);
        Assert.Equal(expectedDetails, row.Details);
        Assert.DoesNotContain($"· {text.Flag(true)}", row.Details);
    }

    /// <summary>Проверяет русификацию байтовых единиц, подпись «Отправлено» и сводный статус ресурсов.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ResourcesSummaryUnitsAndSentLabel(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        model.InitializeSection(1);
        var view = new MonitoringView { DataContext = model };
        var window = new Window { Width = 900, Height = 540, Content = view };
        try
        {
            window.Show();
            var summary = view.FindControl<TextBlock>("ResourcesSummary")!;

            // 85% включительно считается нормой.
            handler.ResourcesPayload = """
                "available":true,
                "host":{"cpu_percent":85,"memory_percent":40,"memory_used":2048,"memory_total":4096,"disk_percent":50,"disk_used":1048576,"disk_total":2097152,"rx_bytes":512,"tx_bytes":2048,"rx_bps":1024,"tx_bps":2048,"peak_rx_tx_bps":4096},
                "units":{"memory":"bytes","disk":"bytes","network_bytes":"bytes","network_rate":"bytes_per_second"},
                "history":[{"rx_bps":1024,"tx_bps":2048}]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            var resources = Assert.IsType<ResourceChartsViewModel>(model.Report);
            Assert.True(model.ResourcesNormal);
            Assert.False(model.ResourcesHighLoad);
            Assert.Equal("●  " + model.Text.AllNormal, model.ResourcesSummary);
            Assert.Contains("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
            Assert.Equal(english ? "Sent" : "Отправлено", model.Text.Send);
            Assert.Contains(english ? "KiB" : "КБ", resources.Meters[1].Details);
            Assert.Contains(english ? "MiB" : "МБ", resources.Meters[2].Details);
            Assert.Contains(english ? "KiB/s" : "КБ/с", resources.Charts[2].Title);
            Assert.Contains(english ? "Sent" : "Отправлено", resources.Charts[3].Title);
            Assert.Contains(english ? "KiB/s" : "КБ/с", resources.Charts[3].Title);

            // > 85% переводит статус в высокую нагрузку.
            handler.ResourcesPayload = """
                "available":true,
                "host":{"cpu_percent":40,"memory_percent":85.5,"disk_percent":20,"peak_rx_tx_bps":1024},
                "history":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ResourcesNormal);
            Assert.True(model.ResourcesHighLoad);
            Assert.Equal("●  " + model.Text.HighLoad, model.ResourcesSummary);
            Assert.Contains("issue", summary.Classes);

            // Недоступные данные хоста показывают «Нет данных» / Unavailable.
            handler.ResourcesPayload = """
                "available":false,
                "host":null,
                "history":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ResourcesNormal);
            Assert.False(model.ResourcesHighLoad);
            Assert.Equal("●  " + model.Text.Missing, model.ResourcesSummary);
            Assert.DoesNotContain("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);

            // Если host доступен, но все три метрики нагрузки отсутствуют (null), статус также «Нет данных» / Unavailable.
            handler.ResourcesPayload = """
                "available":true,
                "host":{"cpu_percent":null,"memory_percent":null,"disk_percent":null,"peak_rx_tx_bps":1024},
                "history":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ResourcesNormal);
            Assert.False(model.ResourcesHighLoad);
            Assert.Equal("●  " + model.Text.Missing, model.ResourcesSummary);
            Assert.DoesNotContain("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет локализацию фильтров уровней журнала и передачу канонического level в локальный API.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task LogLevelFiltersLocalizeLabelsAndSendCanonicalQuery(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        model.InitializeSection(3);

        string[] expected = english
            ? ["All levels", "Info", "Warning", "Error"]
            : ["Все уровни", "Информация", "Предупреждение", "Ошибка"];
        Assert.Equal(expected, model.Levels);

        await model.RefreshAsync();
        Assert.DoesNotContain("level=", handler.Query);

        foreach (var (label, canonical) in new[] { (expected[1], "info"), (expected[2], "warning"), (expected[3], "error") })
        {
            model.SelectedLevel = label;
            model.ApplyFilters();
            for (int i = 0; i < 100 && (model.Busy || !handler.Query.Contains($"level={canonical}")); i++)
                await Task.Delay(10);
            Assert.Contains($"level={canonical}", handler.Query);
            Assert.Contains(model.LevelChoices, option => option.Label == label && option.Selected);
        }

        model.SelectedLevel = expected[0];
        model.ApplyFilters();
        for (int i = 0; i < 100 && (model.Busy || handler.Query.Contains("level=")); i++)
            await Task.Delay(10);
        Assert.DoesNotContain("level=", handler.Query);
    });

    /// <summary>Проверяет сводный статус анклава и оформление полей SHA-256 и разрешённых соединений.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task EnclaveSummaryAndManifestFieldsFormatting(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        model.InitializeSection(6);
        var view = new MonitoringView { DataContext = model };
        var window = new Window { Width = 1000, Height = 600, Content = view };
        try
        {
            window.Show();
            var summary = view.FindControl<TextBlock>("EnclaveSummary")!;
            string sha = new('a', 64);

            handler.EnclavePayload = $$"""
                "available":true,
                "active":true,
                "isolation":{"mode":"gramine-direct","read_only":true,"privileged":false,"no_new_privileges":true,"cap_drop_all":true,"seccomp":true,"manifest_verified":true,"manifest_sha256":"{{sha}}","allowed_connections":["rag-api:8443","vertex:443"]},
                "runtimes":[],
                "logs_available":true,
                "events":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.True(model.EnclaveHealthy);
            Assert.False(model.EnclaveHaveIssues);
            Assert.Equal("●  " + model.Text.AllChecksPassed, model.EnclaveSummary);
            Assert.Contains("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
            var enclave = Assert.IsType<EnclaveViewModel>(model.Report);
            var shaRow = Assert.Single(enclave.Rows, row => row.Title == "SHA-256");
            Assert.True(shaRow.SingleLine);
            Assert.False(shaRow.Standard);
            var allowedRow = Assert.Single(enclave.Rows, row => row.Title == model.Text.Allowed);
            Assert.True(allowedRow.Framed);
            Assert.False(allowedRow.Standard);
            var allowedText = view.GetVisualDescendants().OfType<SelectableTextBlock>()
                .Single(block => block.IsEffectivelyVisible && block.Text is { } text && text.Contains("rag-api:8443"));
            Assert.Equal(TextAlignment.Right, allowedText.TextAlignment);
            var allowedBorder = Assert.IsType<Border>(allowedText.Parent);
            Assert.Equal(HorizontalAlignment.Right, allowedBorder.HorizontalAlignment);

            // Проблема в одном из флагов изоляции переводит статус в «Есть проблемы» / Issues detected.
            handler.EnclavePayload = """
                "available":true,
                "active":true,
                "isolation":{"mode":"gramine-direct","read_only":true,"privileged":true,"no_new_privileges":true,"cap_drop_all":true,"seccomp":true,"manifest_verified":true},
                "runtimes":[],
                "logs_available":true,
                "events":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.EnclaveHealthy);
            Assert.True(model.EnclaveHaveIssues);
            Assert.Equal("●  " + model.Text.IssuesDetected, model.EnclaveSummary);
            Assert.Contains("issue", summary.Classes);

            // Недоступные данные анклава.
            handler.EnclavePayload = """
                "available":false,
                "active":false,
                "isolation":null,
                "runtimes":[],
                "logs_available":false,
                "events":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.EnclaveHealthy);
            Assert.False(model.EnclaveHaveIssues);
            Assert.Equal("●  " + model.Text.Missing, model.EnclaveSummary);
            Assert.DoesNotContain("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет сводный статус контейнеров слева от кнопки «Обновить» и отсутствие дублирующего Hint.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task ServicesSummaryReflectsRunningFaultsUnavailableAndOmitsHint(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        model.InitializeSection(2);
        var view = new MonitoringView { DataContext = model };
        var window = new Window { Width = 900, Height = 540, Content = view };
        try
        {
            window.Show();
            var summary = view.FindControl<TextBlock>("ServicesSummary")!;

            handler.ServicesPayload = """
                "available":true,
                "running_count":13,
                "total_count":15,
                "fault_count":0,
                "items":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            var services = Assert.IsType<ServicesViewModel>(model.Report);
            Assert.True(string.IsNullOrEmpty(services.Hint));
            Assert.True(model.ShowServicesSummary);
            Assert.True(model.ServicesHealthy);
            Assert.False(model.ServicesHaveIssues);
            Assert.Equal($"●  {model.Text.Running} 13 / 15 · {model.Text.Faults} 0", model.ServicesSummary);
            Assert.Contains("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);

            handler.ServicesPayload = """
                "available":true,
                "running_count":12,
                "total_count":15,
                "fault_count":2,
                "items":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ServicesHealthy);
            Assert.True(model.ServicesHaveIssues);
            Assert.Equal($"●  {model.Text.Running} 12 / 15 · {model.Text.Faults} 2", model.ServicesSummary);
            Assert.Contains("issue", summary.Classes);
            Assert.DoesNotContain("ok", summary.Classes);

            handler.ServicesPayload = """
                "available":false,
                "running_count":0,
                "total_count":0,
                "fault_count":0,
                "items":[]
                """;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.False(model.ServicesHealthy);
            Assert.False(model.ServicesHaveIssues);
            Assert.Equal("●  " + model.Text.Missing, model.ServicesSummary);
            Assert.DoesNotContain("ok", summary.Classes);
            Assert.DoesNotContain("issue", summary.Classes);
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет, что фоновое обновление не переводит Busy в true и блокирует повторный параллельный вход.</summary>
    [Fact]
    public Task BackgroundRefreshDoesNotSetBusyAndPreventsReentry() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new BlockingMonitoringHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var monitor = new MonitoringViewModel(false, api);
        bool busyChanged = false;
        monitor.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(PageViewModel.Busy)) busyChanged = true;
        };

        Task first = monitor.RefreshBackgroundAsync();
        await handler.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(monitor.Busy);
        Assert.False(busyChanged);

        // Повторный параллельный вызов должен быть проигнорирован, пока первый не завершился.
        Task second = monitor.RefreshBackgroundAsync();
        await second;
        Assert.Equal(1, handler.Calls);

        handler.Release.TrySetResult();
        await first;
        Assert.False(monitor.Busy);
        Assert.False(busyChanged);
        Assert.NotNull(monitor.Report);
    });

    /// <summary>Проверяет приоритет переключения раздела, применения фильтра и ручного обновления над фоновым тиком.</summary>
    [Fact]
    public Task BackgroundRefreshYieldsToUserSectionFilterAndManualRefresh() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new RaceMonitoringHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var monitor = new MonitoringViewModel(false, api);

        // 1. Фоновый тик в разделе 0, пользователь переключается на раздел 4 (Checks).
        handler.HoldNextMatching("/api/local/monitoring?");
        Task bgHome = monitor.RefreshBackgroundAsync();
        await handler.HeldEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(monitor.Busy);

        monitor.Section = 4;
        await bgHome.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(handler.HeldWasCancelled);
        // Ждём завершения асинхронного ReadAsync, запущенного сеттером Section.
        for (int i = 0; i < 100 && (monitor.Busy || monitor.Report is not ChecksViewModel); i++)
            await Task.Delay(10);
        Assert.IsType<ChecksViewModel>(monitor.Report);
        Assert.Empty(monitor.Message);

        // 2. Фоновый тик в разделе 3 (Logs), пользователь применяет фильтр уровня.
        monitor.Section = 3;
        for (int i = 0; i < 100 && (monitor.Busy || monitor.Report is not LogsViewModel); i++)
            await Task.Delay(10);
        handler.HoldNextMatching("/api/local/monitoring/logs?limit=100&refresh=false");
        Task bgLogs = monitor.RefreshBackgroundAsync();
        await handler.HeldEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        monitor.SelectedLevel = "error";
        monitor.ApplyFilters();
        await bgLogs.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(handler.HeldWasCancelled);
        for (int i = 0; i < 100 && (monitor.Busy || !handler.LastQuery.Contains("level=error")); i++)
            await Task.Delay(10);
        Assert.Contains("level=error", handler.LastQuery);
        Assert.IsType<LogsViewModel>(monitor.Report);

        // 3. Фоновый тик в разделе 2 (Services), пользователь запускает ручное обновление.
        monitor.Section = 2;
        for (int i = 0; i < 100 && (monitor.Busy || monitor.Report is not ServicesViewModel); i++)
            await Task.Delay(10);
        handler.HoldNextMatching("/api/local/monitoring/services?refresh=false");
        Task bgServices = monitor.RefreshBackgroundAsync();
        await handler.HeldEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        await monitor.RefreshAsync();
        await bgServices.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(handler.HeldWasCancelled);
        Assert.Contains("refresh=true", handler.LastQuery);
        Assert.IsType<ServicesViewModel>(monitor.Report);
    });

    /// <summary>Проверяет очистку устаревшей ошибки и обработку 401/Expired при фоновом обновлении.</summary>
    [Fact]
    public Task BackgroundRefreshClearsStaleErrorAndHandles401() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new RaceMonitoringHandler { ForceStatus = HttpStatusCode.Forbidden };
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var monitor = new MonitoringViewModel(false, api);

        await monitor.RefreshAsync();
        Assert.True(monitor.IsError);
        Assert.NotEmpty(monitor.Message);

        handler.ForceStatus = null;
        await monitor.RefreshBackgroundAsync();
        Assert.False(monitor.Busy);
        Assert.False(monitor.IsError);
        Assert.Empty(monitor.Message);
        Assert.IsType<RuntimeOverviewViewModel>(monitor.Report);

        bool expired = false;
        monitor.Expired += () => expired = true;
        handler.ForceStatus = HttpStatusCode.Unauthorized;
        await monitor.RefreshBackgroundAsync();
        Assert.True(expired);
        Assert.Equal(DesktopText.For(false).SessionDenied, monitor.Message);
    });

    /// <summary>Проверяет фоновое обновление OverviewViewModel без Busy и приоритет ручного обновления.</summary>
    [Fact]
    public Task OverviewBackgroundRefreshDoesNotSetBusyAndYieldsToManualRefresh() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new RaceMonitoringHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var overview = new OverviewViewModel(false, api);
        bool busyChanged = false;
        overview.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(PageViewModel.Busy)) busyChanged = true;
        };

        handler.HoldNextMatching("/api/local/agent-requests");
        Task bg = overview.RefreshListsBackgroundAsync();
        await handler.HeldEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(overview.Busy);
        Assert.False(busyChanged);

        // Ручное обновление должно отменить фоновый запрос и загрузить актуальные данные.
        await overview.RefreshAsync();
        await bg.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(handler.HeldWasCancelled);
        Assert.NotEmpty(overview.Pending);
        Assert.NotEmpty(overview.Recent);
    });

    /// <summary>Имитирует управляемые задержки и коды ответа для проверки гонок фонового и пользовательского обновления.</summary>
    private sealed class RaceMonitoringHandler : HttpMessageHandler
    {
        private string? holdPrefix;
        internal TaskCompletionSource HeldEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool HeldWasCancelled;
        internal string LastQuery = "";
        internal HttpStatusCode? ForceStatus;

        internal void HoldNextMatching(string prefix)
        {
            holdPrefix = prefix;
            HeldWasCancelled = false;
            HeldEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string pathAndQuery = request.RequestUri!.PathAndQuery;
            string path = request.RequestUri.AbsolutePath;
            if (holdPrefix != null && pathAndQuery.StartsWith(holdPrefix, StringComparison.Ordinal))
            {
                holdPrefix = null;
                HeldEntered.TrySetResult();
                try { await Task.Delay(Timeout.Infinite, cancellationToken); }
                catch (OperationCanceledException)
                {
                    HeldWasCancelled = true;
                    throw;
                }
            }
            LastQuery = request.RequestUri.Query;
            if (ForceStatus is { } status)
                return new HttpResponseMessage(status) { Content = new StringContent("""{"detail":"error"}""", Encoding.UTF8, "application/json") };

            if (path == "/api/local/agent-requests")
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""[{"id":1,"status":"pending","agent_name":"bank","document_name_ru":"Док","document_name_en":"Doc"}]""", Encoding.UTF8, "application/json")
                };
            if (path == "/api/local/audit/logs")
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"items":[{"action":"login","actor":"admin","timestamp":"2026-12-01T00:00:00Z"}]}""", Encoding.UTF8, "application/json")
                };

            string data = path switch
            {
                "/api/local/monitoring" => "\"core\":{\"healthy\":true,\"subgraphs\":[]}",
                "/api/local/monitoring/services" => "\"items\":[]",
                "/api/local/monitoring/logs" => "\"available_services\":[],\"items\":[]",
                "/api/local/monitoring/checks" => "\"checks\":[{\"name\":\"RAG\",\"status\":\"ok\"}],\"certificates\":[{\"name\":\"CA продления\",\"status\":\"valid\"}]",
                _ => "\"items\":[]"
            };
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"captured_at":null,"available":true,"stale":false,"status":"ok",""" + data + "}", Encoding.UTF8, "application/json")
            };
        }
    }

    /// <summary>Имитирует зависший запрос мониторинга для проверки фонового выполнения и защиты от повторного входа.</summary>
    private sealed class BlockingMonitoringHandler : HttpMessageHandler
    {
        internal readonly TaskCompletionSource Entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Calls;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Calls);
            Entered.TrySetResult();
            await Release.Task.WaitAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"captured_at":null,"available":true,"stale":false,"status":"ok","core":{"healthy":true,"subgraphs":[]}}""", Encoding.UTF8, "application/json")
            };
        }
    }

    /// <summary>Имитирует ответы маршрутов мониторинга и вспомогательных списков обзора.</summary>
    private sealed class ReportsHandler : HttpMessageHandler
    {
        internal string Query = "";
        internal int Calls;
        internal bool Deny;
        internal string? ChecksPayload;
        internal string? ResourcesPayload;
        internal string? ServicesPayload;
        internal string? EnclavePayload;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Query = request.RequestUri!.Query;
            string path = request.RequestUri.AbsolutePath;
            if (path == "/api/local/agent-requests")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("[]", Encoding.UTF8, "application/json")
                });
            if (path == "/api/local/audit/logs")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"items":[]}""", Encoding.UTF8, "application/json")
                });

            string data = path switch
            {
                "/api/local/monitoring" => """
                    "core":{"healthy":true,"subgraphs":[{"name":"rag"}]}
                    """,
                "/api/local/monitoring/resources" => ResourcesPayload ?? """
                    "available":true,
                    "host":{"cpu_percent":85,"disk_used":null,"disk_total":null,"peak_rx_tx_bps":1024},
                    "units":{"network_rate":"bytes_per_second"},"history":[{"rx_bps":512}]
                    """,
                "/api/local/monitoring/services" => ServicesPayload ?? """
                    "items":[]
                    """,
                "/api/local/monitoring/logs" => """
                    "available_services":["api&x"],"items":[{"service":"api&x","level":"error","message":null}]
                    """,
                "/api/local/monitoring/checks" => ChecksPayload ?? """
                    "checks":[{"name":"RAG","status":"ok"},{"name":"PostgreSQL · TLS (pg_stat_ssl)","status":"ok"}],"certificates":[{"name":"CA продления","status":"expiring"}]
                    """,
                "/api/local/monitoring/enclave" => EnclavePayload ?? """
                    "available":true,
                    "isolation":{"manifest_verified":false,"allowed_connections":["a"]},"runtimes":[]
                    """,
                _ => throw new InvalidOperationException($"Unexpected route: {path}")
            };
            bool hasAvailable = data.Contains("\"available\":", StringComparison.Ordinal);
            string prefix = hasAvailable
                ? """{"captured_at":null,"stale":true,"status":"stale","""
                : """{"captured_at":null,"available":true,"stale":true,"status":"stale",""";
            string body = Deny ? """{"detail":"PRIVATE"}""" : prefix + data + "}";
            return Task.FromResult(new HttpResponseMessage(Deny ? HttpStatusCode.Forbidden : HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }
}
