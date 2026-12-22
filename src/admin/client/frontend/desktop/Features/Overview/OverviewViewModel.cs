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
    public string Heading => English ? "Overview" : "Обзор";
    public string Hint => English ? "System status and recent activity." : "Состояние системы и последние события.";
    public string ActivityLabel => English ? "Recent activity" : "Последние события";
    public string Status { get; private set; } = "";
    public bool Connected { get; private set; }
    public ActivityRow[] Pending { get; private set; } = [];
    public ActivityRow[] Recent { get; private set; } = [];
    public string Tooltip { get; private set; } = "";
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
        Connected = check is { State: "connected", Stale: false };
        Status = "●  " + (Connected ? English ? "Connected" : "Подключено"
            : check?.Stale == true ? Text.Stale : Text.State(check?.State));
        string verified = state.MtlsVerified switch { true => Text.Active, false => Text.Unavailable, _ => Text.Unknown };
        Connection = $"{Text.Verify} · {verified} · {Text.State(check?.State)}";
        if (check?.Checking == true) Connection += " · " + Text.Checking;
        if (check?.Stale == true) Connection += " · " + Text.Stale;
        LastSuccess = $"{Text.Last} · {check?.LastSuccessAt?.ToLocalTime().ToString("g") ?? Text.Unknown}";
        string? reason = check?.Reason switch
        {
            "network_error" => English ? "Network error" : "Ошибка сети",
            "wake_detected" => English ? "System wake detected" : "Обнаружен выход системы из сна",
            "clock_jump" => English ? "System clock jump detected" : "Обнаружен скачок системного времени",
            "stale_timeout" => English ? "Last check freshness window expired" : "Истёк срок свежести последней проверки",
            "mtls_rejected" or "session_expired" or "enrollment_required" => Text.State(check.Reason),
            _ => null
        };
        Tooltip = Connected || reason is null ? LastSuccess : $"{LastSuccess}\n{reason}";
        Renewal = $"{Text.Enrollment} · {Text.State(state.Renewal?.State)}";
        if (state.Renewal?.Warning is { } warning) Renewal += " · " + Text.State(warning);
        Queue = $"{Text.Queue} · {state.Jobs?.Count(job => !LocalApi.IsUploadTerminal(job.Status)) ?? 0}";
        Changed(null);
    }

    public override Task RefreshAsync() => Task.WhenAll(RefreshListsAsync(background: false), Monitor.RefreshAsync());

    /// <summary>Обновляет списки заявок и событий в фоне без отключения кнопок.</summary>
    internal Task RefreshListsBackgroundAsync() => RefreshListsAsync(background: true);

    private Task RefreshListsAsync(bool background) => background
        ? RunBackgroundAsync(RefreshListsCoreAsync)
        : RunAsync(() => RefreshListsCoreAsync(Token));

    /// <summary>Загружает списки заявок и последних событий с поддержкой отмены фонового запроса.</summary>
    private async Task RefreshListsCoreAsync(CancellationToken cancellationToken)
    {
        timer.Stop();
        timer.Tick -= Tick;
        await Task.WhenAll(LoadAsync(true, cancellationToken), LoadAsync(false, cancellationToken));
        if (Token.IsCancellationRequested || cancellationToken.IsCancellationRequested) return;
        timer.Tick += Tick;
        timer.Start();
    }

    private async void Tick(object? sender, EventArgs args) => await RefreshListsAsync(background: true);

    private async Task LoadAsync(bool requests, CancellationToken cancellationToken)
    {
        ActivityRow[] result;
        try
        {
            var data = await Api.GetAsync(requests ? "/api/local/agent-requests" : "/api/local/audit/logs?limit=5", cancellationToken);
            var rows = requests
                ? data.EnumerateArray().Where(item => item.GetProperty("status").GetString() == "pending")
                    .Take(3).Select(item => new ActivityRow(
                        item.GetProperty(English ? "document_name_en" : "document_name_ru").GetString() ?? "—",
                        item.GetProperty("agent_name").GetString() ?? "—"))
                : data.GetProperty("items").EnumerateArray().Take(5)
                    .Select(item => new ActivityRow($"{item.GetProperty("action")}   ·   {item.GetProperty("actor")}",
                        ReportRows.Date(item.GetProperty("timestamp").GetString())));
            string empty = requests
                ? English ? "No pending requests in latest 50" : "Среди последних 50 заявок нет ожидающих"
                : English ? "No recent events" : "Событий пока нет";
            result = rows.DefaultIfEmpty(new ActivityRow(empty, "")).ToArray();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException
            or JsonException or KeyNotFoundException or InvalidOperationException or ApiException { Status: not 401 })
        {
            result = [new ActivityRow(Text.Unavailable, "")];
        }
        if (Token.IsCancellationRequested || cancellationToken.IsCancellationRequested) return;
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

internal sealed record ActivityRow(string Title, string Detail);
