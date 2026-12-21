namespace FinancialAdmin.Desktop;

/// <summary>Обновляет сводку по подписке. Активная проверка запускается только пользователем.</summary>
internal sealed class OverviewViewModel : PageViewModel
{
    public MonitoringViewModel Monitor { get; }

    internal OverviewViewModel(bool english, LocalApi api) : base(english, api)
    {
        Monitor = new(english, api);
        Monitor.Expired += NotifyExpired;
    }

    private readonly Avalonia.Threading.DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(30) };
    public Action<Route>? Navigate { get; init; }
    public string Pending { get; private set; } = "";
    public string Recent { get; private set; } = "";
    public DesktopText Text => DesktopText.For(English);
    public string Account { get; private set; } = "";
    public string Connection { get; private set; } = "";
    public string LastSuccess { get; private set; } = "";
    public string Renewal { get; private set; } = "";
    public string Queue { get; private set; } = "";

    public override void UpdateState(ApplicationState state)
    {
        Account = string.Join(" · ", new[] { state.Username, state.Role }.Where(s => !string.IsNullOrWhiteSpace(s)));
        var check = state.Connection;
        string verified = state.MtlsVerified switch { true => Text.Active, false => Text.Unavailable, _ => Text.Unknown };
        Connection = $"{Text.Verify} · {verified} · {Text.State(check?.State)}";
        if (check?.Checking == true) Connection += " · " + Text.Checking;
        if (check?.Stale == true) Connection += " · " + Text.Stale;
        LastSuccess = $"{Text.Last} · {check?.LastSuccessAt?.ToLocalTime().ToString("g") ?? Text.Unknown}";
        Renewal = $"{Text.Enrollment} · {Text.State(state.Renewal?.State)}";
        if (state.Renewal?.Warning is { } warning) Renewal += " · " + Text.State(warning);
        Queue = $"{Text.Queue} · {state.Jobs?.Count(job => job.Status is not ("done" or "completed" or "cancelled" or "error" or "skipped" or "unknown")) ?? 0}";
        Changed(null);
    }

    public override Task RefreshAsync() => Task.WhenAll(RefreshListsAsync(), Monitor.RefreshAsync());

    private Task RefreshListsAsync() => RunAsync(async () =>
    {
        timer.Stop();
        timer.Tick -= Tick;
        await Task.WhenAll(LoadAsync(true), LoadAsync(false));
        if (Token.IsCancellationRequested) return;
        timer.Tick += Tick;
        timer.Start();
    });

    private async void Tick(object? sender, EventArgs args) => await RefreshListsAsync();

    private async Task LoadAsync(bool requests)
    {
        string result;
        try
        {
            var data = await Api.GetAsync(requests ? "/api/local/agent-requests" : "/api/local/audit/logs?limit=5");
            var rows = requests
                ? data.EnumerateArray().Where(item => item.GetProperty("status").GetString() == "pending")
                    .Take(3).Select(item => $"{item.GetProperty("agent_name")} · {item.GetProperty(English ? "document_name_en" : "document_name_ru")}")
                : data.GetProperty("items").EnumerateArray().Take(5)
                    .Select(item => $"{ReportRows.Date(item.GetProperty("timestamp").GetString())} · {item.GetProperty("actor")} · {item.GetProperty("action")}");
            result = string.Join(Environment.NewLine, rows.DefaultIfEmpty(Text.Empty));
        }
        catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException
            or JsonException or KeyNotFoundException or InvalidOperationException or ApiException { Status: not 401 })
        {
            result = Text.Unavailable;
        }
        if (Token.IsCancellationRequested) return;
        if (requests) Pending = result;
        else Recent = result;
        Changed(requests ? nameof(Pending) : nameof(Recent));
    }

    public override void Dispose()
    {
        timer.Stop();
        timer.Tick -= Tick;
        Monitor.Expired -= NotifyExpired;
        Monitor.Dispose();
        base.Dispose();
    }

    internal Task ProbeAsync() => RunAsync(async () =>
    {
        await Api.PostAsync(LocalApi.ProbeRoute, null, Token);
        UpdateState(await Api.SnapshotAsync(Token));
    });
}
