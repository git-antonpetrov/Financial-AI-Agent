using System.Windows.Threading;

namespace FinancialAdmin;

/// <summary>Управляет обновлением диагностических страниц в границах открытого сеанса.</summary>
public sealed partial class MainWindow
{
    /// <summary>Объединяет предвычисленные представления главной страницы без журналов событий.</summary>
    private sealed record HomeReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        SummaryReport? Summary = null,
        ServicesReport? Services = null,
        ResourcesReport? Resources = null,
        MapTopology? Topology = null,
        EnclaveReport? Enclave = null,
        CoreMetrics? Core = null);

    /// <summary>Содержит сводные счётчики служб, проверок и сертификатов.</summary>
    private sealed record SummaryReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool SnapshotAvailable,
        CoreMetrics? Core,
        int ServicesRunning,
        int ServicesTotal,
        int ServicesFaults,
        int ChecksOk,
        int ChecksViolations,
        int ChecksTotal,
        int CertificatesValid,
        int CertificatesExpiring,
        int CertificatesExpired,
        int CertificatesTotal,
        bool EnclaveActive,
        int UnexpectedTcpConnections = 0);

    /// <summary>Содержит показатели ресурсов хоста и историю замеров.</summary>
    private sealed record ResourcesReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        HostMetrics? Host,
        Measurement[] History,
        Dictionary<string, string>? Units = null);

    /// <summary>Содержит отсортированный список контейнеров и агрегированные счётчики.</summary>
    private sealed record ServicesReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        int RunningCount,
        int TotalCount,
        int FaultCount,
        ContainerInfo[] Items);

    /// <summary>Содержит отфильтрованные события журналов и список служб без логов.</summary>
    private sealed record LogsReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        string? ServiceFilter,
        string? LevelFilter,
        int Limit,
        int TotalMatched,
        string[] AvailableServices,
        string[] LogsUnavailableServices,
        LogEvent[] Items);

    /// <summary>Содержит результаты проверок соединений API и сроки сертификатов.</summary>
    private sealed record ChecksReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        ConnectionCheck[] Checks,
        Certificate[] Certificates);

    /// <summary>Содержит параметры изоляции контейнера ядра и его последние события.</summary>
    private sealed record EnclaveReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        bool Active,
        Isolation? Isolation,
        ContainerInfo[] Runtimes,
        bool LogsAvailable,
        LogEvent[] Events);

    private sealed record CoreMetrics(string CheckedAt, bool Healthy, bool AuthorizedApi, string StartedAt,
        int ActiveDialogs, int Running, int Queued, long Processed, long Errors, double? AverageMs, Subgraph[] Subgraphs);
    private sealed record Subgraph(string Name, long Processed, long Errors, double? AverageMs);

    /// <summary>Описывает занятое пространство, предвычисленные проценты и скорости трафика.</summary>
    private sealed record HostMetrics(
        double? CpuPercent,
        int? CpuCount,
        long? MemoryUsed,
        long? MemoryTotal,
        double? MemoryPercent,
        long DiskUsed,
        long DiskTotal,
        double? DiskPercent,
        long? RxBytes,
        long? TxBytes,
        double? RxBps,
        double? TxBps,
        double? PeakRxTxBps,
        long? UptimeSeconds);

    /// <summary>Хранит одну точку временного ряда с предвычисленным процентом памяти.</summary>
    private sealed record Measurement(
        string At,
        double? CpuPercent,
        long? MemoryUsed,
        double? MemoryPercent,
        double? RxBps,
        double? TxBps);

    /// <summary>Описывает экземпляр контейнера и его вычисленный статус неисправности.</summary>
    private sealed record ContainerInfo(
        string Service,
        string Container,
        string State,
        string Health,
        int Restarts,
        string[] Networks,
        bool LogsAvailable,
        int? ExitCode = null,
        bool Fault = false,
        string StatusKind = "neutral");

    /// <summary>Содержит категорию события, исключая исходный текст.</summary>
    private sealed record LogEvent(string At, string Service, string Level, string Category, string? Message = null);

    /// <summary>Описывает наблюдаемые настройки контейнера ядра.</summary>
    private sealed record Isolation(string Mode, bool ReadOnly, bool Privileged, bool NoNewPrivileges,
        bool CapDropAll, bool Seccomp, bool? ManifestVerified = null, string? ManifestSha256 = null,
        string[]? AllowedConnections = null);

    /// <summary>Хранит результат проверки срока сертификата.</summary>
    private sealed record Certificate(string Name, string Status, string? ExpiresAt);

    /// <summary>Различает исходящую проверку API и наблюдение подписанного запроса от ядра.</summary>
    private sealed record ConnectionCheck(string Name, string Status, double? LatencyMs, string? CheckedAt, bool IsRag = false);

    /// <summary>Уточняет источник и границы показателей на выбранной странице.</summary>
    private string MonitoringHint(Section item) => item switch
    {
        Section.Resources => T("Загрузка хоста и трафик по последним замерам.", "Host load and traffic over recent samples."),
        Section.Services => T("Состояние контейнеров проекта по данным Docker.", "Project container states reported by Docker."),
        Section.Network => T("Карта контейнеров Docker: сети, состояние и связи.", "Docker map: networks, container status and links."),
        Section.Logs => T("Уровни и категории определены приблизительно по ключевым словам. Исходные строки остаются на хосте.",
            "Levels and categories are estimated from keywords. Raw log lines stay on the host."),
        Section.Checks => T("Соединения административного сервера и сроки действия сертификатов.", "Admin server connections and certificate lifetimes."),
        _ => T("Режим запуска и ограничения контейнера ядра.", "Runtime mode and container restrictions.")
    };

    /// <summary>Опрашивает целевой маршрут мониторинга только на видимой странице.</summary>
    private FrameworkElement MonitoringPanel(Section item, bool initialForceRefresh = false)
    {
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        var notice = LabelText("", 13, "Muted");
        var stamp = LabelText("", 13, "Muted");
        var body = new Border();
        var controls = new Border();
        var panel = Stack(DashboardRow(stamp, controls), notice, body);
        var session = SessionId;
        bool reading = false;
        string? service = null;
        string? level = null;
        var map = new MapViewState();
        controls.Child = item == Section.Home
            ? Btn(T("К ресурсам", "View resources"), () => NavigateAsync(Section.Resources))
            : Btn(T("Обновить", "Refresh"), () => Refresh(forceRefresh: true));
        panel.Loaded += async (_, _) =>
        {
            timer.Start();
            await Refresh(forceRefresh: initialForceRefresh);
        };
        panel.Unloaded += (_, _) => timer.Stop();
        timer.Tick += async (_, _) => await Refresh(forceRefresh: false);
        return panel;

        // Запрашивает только нужное представление и сбрасывает экран при недоступности API.
        async Task Refresh(bool forceRefresh)
        {
            if (reading || !panel.IsLoaded || session != SessionId || !Authenticated) return;
            reading = true;
            string refreshQuery = forceRefresh ? "?refresh=true" : "";
            bool ok = await RunDashboardAsync(notice, T("Нет данных мониторинга", "Monitoring unavailable"), async () =>
            {
                switch (item)
                {
                    case Section.Home:
                    {
                        string route = "/api/local/monitoring?include_logs=false" + (forceRefresh ? "&refresh=true" : "");
                        var report = await ReadDashboardAsync<HomeReport>(route);
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = CoreView(report);
                        break;
                    }
                    case Section.Resources:
                    {
                        var report = await ReadDashboardAsync<ResourcesReport>("/api/local/monitoring/resources" + refreshQuery);
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = report.Available ? ResourceView(report) : null;
                        break;
                    }
                    case Section.Services:
                    {
                        var report = await ReadDashboardAsync<ServicesReport>("/api/local/monitoring/services" + refreshQuery);
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = report.Available ? ServicesView(report) : null;
                        break;
                    }
                    case Section.Network:
                    {
                        var report = await ReadDashboardAsync<MapTopology>("/api/local/monitoring/topology" + refreshQuery);
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = NetworkView(report, map);
                        break;
                    }
                    case Section.Logs:
                    {
                        var query = new List<string> { "limit=100" };
                        if (!string.IsNullOrEmpty(service)) query.Add("service=" + Uri.EscapeDataString(service));
                        if (!string.IsNullOrEmpty(level)) query.Add("level=" + Uri.EscapeDataString(level));
                        if (forceRefresh) query.Add("refresh=true");
                        var report = await ReadDashboardAsync<LogsReport>("/api/local/monitoring/logs?" + string.Join("&", query));
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = report.Available ? LogsView(report, SelectLogFilter) : null;
                        break;
                    }
                    case Section.Checks:
                    {
                        var report = await ReadDashboardAsync<ChecksReport>("/api/local/monitoring/checks" + refreshQuery);
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = ChecksView(report);
                        break;
                    }
                    case Section.Enclave:
                    {
                        var report = await ReadDashboardAsync<EnclaveReport>("/api/local/monitoring/enclave" + refreshQuery);
                        if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                        SetStamp(report.Stale, report.CapturedAt);
                        body.Child = EnclaveView(report);
                        break;
                    }
                }
            });
            if (!ok)
            {
                stamp.Text = "";
                body.Child = null;
            }
            reading = false;
        }

        // Обновляет фильтры журнала и запрашивает отфильтрованные события у локального сервиса.
        void SelectLogFilter(string? name, string? severity)
        {
            if (session != SessionId || !panel.IsLoaded) return;
            (service, level) = (name, severity);
            _ = Refresh(forceRefresh: false);
        }

        // Отображает время снятия снимка или признак устаревших данных.
        void SetStamp(bool stale, string? capturedAt)
        {
            stamp.Foreground = Ink(stale ? "Error" : "Muted");
            stamp.Text = stale ? T("Данные устарели", "Stale data")
                : capturedAt == null ? T("Снимок хоста недоступен", "Host snapshot unavailable")
                : T("Снимок хоста", "Host snapshot") + "   ·   " + DashboardDate(capturedAt);
        }
    }
}
