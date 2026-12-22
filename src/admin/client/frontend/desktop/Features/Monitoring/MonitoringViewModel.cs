using Avalonia.Threading;
using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Загружает один видимый отчёт. Фильтры журнала передаются в локальный API.</summary>
internal sealed class MonitoringViewModel : PageViewModel
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private static readonly string[] Routes = ["", "/resources", "/services", "/logs", "/checks", "/checks", "/enclave"];
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(30) };
    private int section;
    private string? level;

    public MonitoringText Text { get; }
    public FilterOption[] LevelChoices => Levels.Select(name => new FilterOption(name, name == LevelLabel(level))).ToArray();
    public string[] Levels { get; }
    public string? SelectedLevel { get; set; }
    public Action? OpenEnrollment { get; init; }
    public bool ShowResourcesSummary => Section == 1;
    public bool ResourcesNormal => Report is ResourceChartsViewModel { Normal: true };
    public bool ResourcesHighLoad => Report is ResourceChartsViewModel { HighLoad: true };
    public string ResourcesSummary => "●  " + (Report is ResourceChartsViewModel resources
        ? resources.HighLoad ? Text.HighLoad : resources.Normal ? Text.AllNormal : Text.Missing
        : Text.Missing);
    public bool ShowServicesSummary => Section == 2;
    public bool ServicesHealthy => Report is ServicesViewModel { Healthy: true };
    public bool ServicesHaveIssues => Report is ServicesViewModel { HasIssues: true };
    public string ServicesSummary => "●  " + (Report is ServicesViewModel services ? services.Summary : Text.Missing);
    public bool ShowFilters => Section == 3;
    public bool ShowChecksSummary => Section == 4;
    public bool ChecksHealthy => Report is ChecksViewModel { AllPassed: true };
    public bool ChecksHaveIssues => Report is ChecksViewModel { HasIssues: true };
    public string ChecksSummary => Report is ChecksViewModel checks
        ? checks.HasIssues ? Text.IssuesDetected : checks.AllPassed ? Text.AllChecksPassed : Text.Missing
        : Text.Missing;
    public bool ShowEnclaveSummary => Section == 6;
    public bool EnclaveHealthy => Report is EnclaveViewModel { AllPassed: true };
    public bool EnclaveHaveIssues => Report is EnclaveViewModel { HasIssues: true };
    public string EnclaveSummary => "●  " + (Report is EnclaveViewModel enclave
        ? enclave.HasIssues ? Text.IssuesDetected : enclave.AllPassed ? Text.AllChecksPassed : Text.Missing
        : Text.Missing);
    public object? Report { get; private set; }

    public string Heading => Text.Sections[Section];
    public string Subtitle => Text.Hints[Section];

    internal void InitializeSection(int index)
    {
        if (index < 0 || index >= Routes.Length || Busy) return;
        section = index;
        Changed(null);
    }

    public int Section
    {
        get => section;
        set
        {
            if (value == section || value < 0 || value >= Routes.Length || Busy) return;
            if (ShowFilters) ClearLogFilters();
            section = value;
            Changed();
            Changed(nameof(Heading));
            Changed(nameof(Subtitle));
            Changed(nameof(ShowResourcesSummary));
            Changed(nameof(ShowServicesSummary));
            Changed(nameof(ShowFilters));
            Changed(nameof(ShowChecksSummary));
            Changed(nameof(ShowEnclaveSummary));
            SetReport(null);
            _ = ReadAsync(false);
        }
    }

    public MonitoringViewModel(bool english, LocalApi api) : base(english, api)
    {
        Text = new(english);
        Levels = [Text.AllLevels, Text.LevelInfo, Text.LevelWarning, Text.LevelError];
        SelectedLevel = Levels[0];
        timer.Tick += Tick;
    }

    /// <summary>Преобразует локализованное или каноническое название уровня в значение параметра API.</summary>
    private string? CanonicalLevel(string? value)
    {
        if (value == Text.LevelInfo || string.Equals(value, "info", StringComparison.OrdinalIgnoreCase)) return "info";
        if (value == Text.LevelWarning || string.Equals(value, "warning", StringComparison.OrdinalIgnoreCase)) return "warning";
        if (value == Text.LevelError || string.Equals(value, "error", StringComparison.OrdinalIgnoreCase)) return "error";
        return null;
    }

    /// <summary>Возвращает локализованную подпись для канонического уровня журнала.</summary>
    private string LevelLabel(string? canonical) => canonical switch
    {
        "info" => Text.LevelInfo,
        "warning" => Text.LevelWarning,
        "error" => Text.LevelError,
        _ => Text.AllLevels
    };

    /// <summary>Сбрасывает выбор при выходе из журнала, сохраняя его при обновлении снимка.</summary>
    private void ClearLogFilters()
    {
        level = null;
        SelectedLevel = Text.AllLevels;
        Changed(nameof(SelectedLevel));
        Changed(nameof(LevelChoices));
    }

    public void ApplyFilters()
    {
        if (!ShowFilters || Busy) return;
        level = CanonicalLevel(SelectedLevel);
        Changed(nameof(LevelChoices));
        _ = ReadAsync(false);
    }

    private void Tick(object? sender, EventArgs args) => _ = ReadAsync(false, background: true);

    /// <summary>Выполняет фоновое обновление текущего отчёта без перевода экрана в Busy.</summary>
    internal Task RefreshBackgroundAsync() => ReadAsync(false, background: true);

    public override Task RefreshAsync() => ReadAsync(true);

    private static string Path(int targetSection, string? targetLevel)
    {
        string path = "/api/local/monitoring" + Routes[targetSection];
        if (targetSection == 0) return path + "?include_logs=false&";
        if (targetSection != 3) return path + "?";
        path += "?limit=100&";
        if (targetLevel != null) path += $"level={Uri.EscapeDataString(targetLevel)}&";
        return path;
    }

    /// <summary>Запускает чтение отчёта в пользовательском или фоновом режиме с защитой от гонок.</summary>
    private Task ReadAsync(bool force, bool background = false) => background
        ? RunBackgroundAsync(ct => ReadCoreAsync(force, ct))
        : RunAsync(() => ReadCoreAsync(force, Token));

    /// <summary>Загружает отчёт для зафиксированных раздела и фильтра, отбрасывая устаревшие ответы.</summary>
    private async Task ReadCoreAsync(bool force, CancellationToken cancellationToken)
    {
        int requestedSection = Section;
        string? requestedLevel = level;
        string path = Path(requestedSection, requestedLevel) + (force ? "refresh=true" : "refresh=false");
        timer.Stop();
        try
        {
            var json = await Api.GetAsync(path, cancellationToken);
            if (cancellationToken.IsCancellationRequested || requestedSection != Section || requestedLevel != level) return;
            object report = requestedSection switch
            {
                0 => new RuntimeOverviewViewModel(Text, Read<HomeReport>(json)),
                1 => new ResourceChartsViewModel(Text, Read<ResourcesReport>(json)),
                2 => new ServicesViewModel(Text, Read<ServicesReport>(json)),
                3 => Logs(Read<LogsReport>(json)),
                4 => new ChecksViewModel(Text, Read<ChecksReport>(json), OpenEnrollment),
                5 => new CertificatesViewModel(Text, Read<ChecksReport>(json), OpenEnrollment),
                _ => new EnclaveViewModel(Text, Read<EnclaveReport>(json))
            };
            SetReport(report);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            if (!cancellationToken.IsCancellationRequested && requestedSection == Section && requestedLevel == level)
                SetReport(null);
            throw;
        }
        finally
        {
            if (!Token.IsCancellationRequested && !cancellationToken.IsCancellationRequested) timer.Start();
        }
    }

    private static T Read<T>(JsonElement data) where T : class =>
        data.Deserialize<T>(Options) ?? throw new JsonException();

    private LogsViewModel Logs(LogsReport data)
    {
        var updated = new LogsViewModel(Text, data);
        if (Report is LogsViewModel previous)
        {
            var expanded = previous.Rows.Where(row => row.Expanded)
                .Select(row => (row.Title, row.Value, row.Details)).ToHashSet();
            foreach (var row in updated.Rows)
                row.Expanded = expanded.Contains((row.Title, row.Value, row.Details));
        }
        return updated;
    }

    private void SetReport(object? report)
    {
        Report = report;
        Changed(nameof(Report));
        Changed(nameof(ResourcesSummary));
        Changed(nameof(ResourcesNormal));
        Changed(nameof(ResourcesHighLoad));
        Changed(nameof(ServicesSummary));
        Changed(nameof(ServicesHealthy));
        Changed(nameof(ServicesHaveIssues));
        Changed(nameof(ChecksSummary));
        Changed(nameof(ChecksHealthy));
        Changed(nameof(ChecksHaveIssues));
        Changed(nameof(EnclaveSummary));
        Changed(nameof(EnclaveHealthy));
        Changed(nameof(EnclaveHaveIssues));
    }

    public override void Dispose()
    {
        timer.Stop();
        timer.Tick -= Tick;
        base.Dispose();
        SetReport(null);
    }
}

internal sealed record FilterOption(string Label, bool Selected);
