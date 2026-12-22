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
    private string? service;
    private string? level;

    public MonitoringText Text { get; }
    public FilterOption[] ServiceChoices => Services.Select(name => new FilterOption(name, name == (service ?? Text.AllServices))).ToArray();
    public FilterOption[] LevelChoices => Levels.Select(name => new FilterOption(name, name == (level ?? Text.AllLevels))).ToArray();
    public string[] Levels { get; }
    public string[] Services { get; private set; }
    public string? SelectedService { get; set; }
    public string? SelectedLevel { get; set; }
    public Action? OpenEnrollment { get; init; }
    public bool ShowFilters => Section == 3;
    public string Stamp { get; private set; } = "";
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
            Changed(nameof(ShowFilters));
            SetReport(null, "");
            _ = ReadAsync(false);
        }
    }

    public MonitoringViewModel(bool english, LocalApi api) : base(english, api)
    {
        Text = new(english);
        Levels = [Text.AllLevels, "info", "warning", "error"];
        Services = [Text.AllServices];
        SelectedLevel = Levels[0];
        SelectedService = Services[0];
        timer.Tick += Tick;
    }

    /// <summary>Сбрасывает выбор при выходе из журнала, сохраняя его при обновлении снимка.</summary>
    private void ClearLogFilters()
    {
        service = level = null;
        SelectedService = Text.AllServices;
        SelectedLevel = Text.AllLevels;
        Changed(nameof(SelectedService));
        Changed(nameof(SelectedLevel));
        Changed(nameof(ServiceChoices));
        Changed(nameof(LevelChoices));
    }

    public void ApplyFilters()
    {
        if (!ShowFilters || Busy) return;
        service = SelectedService == Text.AllServices ? null : SelectedService;
        level = SelectedLevel == Text.AllLevels ? null : SelectedLevel;
        Changed(nameof(ServiceChoices));
        Changed(nameof(LevelChoices));
        _ = ReadAsync(false);
    }

    private void Tick(object? sender, EventArgs args) => _ = ReadAsync(false);

    public override Task RefreshAsync() => ReadAsync(true);

    private string Path()
    {
        string path = "/api/local/monitoring" + Routes[Section];
        if (Section == 0) return path + "?include_logs=false&";
        if (!ShowFilters) return path + "?";
        path += "?limit=100&";
        if (service != null) path += $"service={Uri.EscapeDataString(service)}&";
        if (level != null) path += $"level={Uri.EscapeDataString(level)}&";
        return path;
    }

    private Task ReadAsync(bool force) => RunAsync(async () =>
    {
        timer.Stop();
        try
        {
            var json = await Api.GetAsync(Path() + (force ? "refresh=true" : "refresh=false"));
            if (Token.IsCancellationRequested) return;
            string stamp = json.GetProperty("stale").GetBoolean() ? Text.Stale : Text.Snapshot;
            string? at = json.GetProperty("captured_at").GetString();
            object report = Section switch
            {
                0 => new RuntimeOverviewViewModel(Text, Read<HomeReport>(json)),
                1 => new ResourceChartsViewModel(Text, Read<ResourcesReport>(json)),
                2 => new ServicesViewModel(Text, Read<ServicesReport>(json)),
                3 => Logs(Read<LogsReport>(json)),
                4 => new ChecksViewModel(Text, Read<ChecksReport>(json), OpenEnrollment),
                5 => new CertificatesViewModel(Text, Read<ChecksReport>(json), OpenEnrollment),
                _ => new EnclaveViewModel(Text, Read<EnclaveReport>(json))
            };
            SetReport(report, $"{stamp} · {ReportRows.Date(at)}");
        }
        catch
        {
            SetReport(null, "");
            throw;
        }
        finally
        {
            if (!Token.IsCancellationRequested) timer.Start();
        }
    });

    private static T Read<T>(JsonElement data) where T : class =>
        data.Deserialize<T>(Options) ?? throw new JsonException();

    private LogsViewModel Logs(LogsReport data)
    {
        string? selected = SelectedService;
        string[] choices = [Text.AllServices, .. data.AvailableServices ?? [], .. new[] { selected, service }
            .OfType<string>().Where(x => x != Text.AllServices)];
        choices = choices.Distinct().ToArray();
        if (!Services.SequenceEqual(choices))
        {
            Services = choices;
            Changed(nameof(Services));
            Changed(nameof(ServiceChoices));
            SelectedService = selected;
            Changed(nameof(SelectedService));
        }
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

    private void SetReport(object? report, string stamp)
    {
        Report = report;
        Stamp = stamp;
        Changed(nameof(Report));
        Changed(nameof(Stamp));
    }

    public override void Dispose()
    {
        timer.Stop();
        timer.Tick -= Tick;
        base.Dispose();
        SetReport(null, "");
    }
}

internal sealed record FilterOption(string Label, bool Selected);
