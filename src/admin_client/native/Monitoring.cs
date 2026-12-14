using System.Windows.Threading;

namespace FinancialAdmin;

/// <summary>Управляет обновлением диагностических страниц в границах открытого сеанса.</summary>
public sealed partial class MainWindow
{
    /// <summary>Разделяет снимок хоста и проверки, выполненные API при чтении.</summary>
    private sealed record Report(string Status, Snapshot? Snapshot, Certificate[] Certificates, ConnectionCheck[] Checks);
    /// <summary>Описывает срез состояния платформы.</summary>
    private sealed record Snapshot(int Version, string CapturedAt, HostMetrics Host, ContainerInfo[] Services,
        Network[] Networks, string TcpStatus, int? UnattributedTcp, Link[] Links, LogEvent[] Events,
        Isolation? Enclave, Measurement[] History);
    /// <summary>Описывает занятое пространство в байтах и скорости за секунду.</summary>
    private sealed record HostMetrics(double? CpuPercent, int? CpuCount, long? MemoryUsed, long? MemoryTotal,
        long DiskUsed, long DiskTotal, long? RxBytes, long? TxBytes, double? RxBps, double? TxBps, long? UptimeSeconds);
    /// <summary>Хранит одну точку временного ряда.</summary>
    private sealed record Measurement(string At, double? CpuPercent, long? MemoryUsed, double? RxBps, double? TxBps);
    /// <summary>Описывает экземпляр контейнера и его фактические сети.</summary>
    private sealed record ContainerInfo(string Service, string Container, string State, string Health, int Restarts,
        string[] Networks, bool LogsAvailable, int? ExitCode = null);
    /// <summary>Описывает изоляцию сети согласно Docker.</summary>
    private sealed record Network(string Name, bool Internal, string[] Subnets);
    /// <summary>Описывает установленные TCP-соединения между службами в момент замера.</summary>
    private sealed record Link(string Source, string Target, int Port, int Connections, bool Expected);
    /// <summary>Содержит категорию события, исключая исходный текст.</summary>
    private sealed record LogEvent(string At, string Service, string Level, string Category);
    /// <summary>Описывает наблюдаемые настройки контейнера ядра.</summary>
    private sealed record Isolation(string Mode, bool ReadOnly, bool Privileged, bool NoNewPrivileges,
        bool CapDropAll, bool Seccomp);
    /// <summary>Хранит результат проверки срока сертификата.</summary>
    private sealed record Certificate(string Name, string Status, string? ExpiresAt);
    /// <summary>Различает исходящую проверку API и наблюдение подписанного запроса от ядра.</summary>
    private sealed record ConnectionCheck(string Name, string Status, double? LatencyMs, string? CheckedAt)
    {
        public bool IsRag => Name == "RAG · mTLS + signature";
    }

    /// <summary>Уточняет источник и границы показателей на выбранной странице.</summary>
    private string MonitoringHint(Section item) => item switch
    {
        Section.Resources => T("Загрузка хоста и трафик по последним замерам.", "Host load and traffic over recent samples."),
        Section.Services => T("Состояние контейнеров проекта по данным Docker.", "Project container states reported by Docker."),
        Section.Network => T("Соединения между сервисами проекта, проверки API и подсети Docker.",
            "Connections between project services, API probes and Docker networks."),
        Section.Logs => T("Уровни и категории определены приблизительно по ключевым словам. Исходные строки остаются на хосте.",
            "Levels and categories are estimated from keywords. Raw log lines stay on the host."),
        Section.Checks => T("Соединения административного сервера и сроки действия сертификатов.", "Admin server connections and certificate lifetimes."),
        _ => T("Режим запуска и ограничения контейнера ядра. Это не аппаратная аттестация.", "Runtime mode and container restrictions. No hardware attestation.")
    };

    /// <summary>Опрашивает API только на видимой странице, исключая наложение запросов и ответы после выхода.</summary>
    private FrameworkElement MonitoringPanel(Section item)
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
        Snapshot? current = null;
        controls.Child = item == Section.Home
            ? Btn(T("К ресурсам", "View resources"), () => NavigateAsync(Section.Resources))
            : Btn(T("Обновить", "Refresh"), Refresh);
        panel.Loaded += async (_, _) =>
        {
            timer.Start();
            await Refresh();
        };
        panel.Unloaded += (_, _) => timer.Stop();
        timer.Tick += async (_, _) => await Refresh();
        return panel;

        // Не оставляет на экране предыдущий результат при недоступности API.
        async Task Refresh()
        {
            if (reading || !panel.IsLoaded || session != SessionId || !Authenticated) return;
            reading = true;
            bool ok = await RunDashboardAsync(notice, T("Нет данных мониторинга", "Monitoring unavailable"), async () =>
            {
                var report = await ReadDashboardAsync<Report>("/api/local/monitoring");
                if (!panel.IsLoaded || session != SessionId || !Authenticated) return;
                ValidateReport(report);
                current = report.Snapshot;
                bool stale = report.Status == "stale";
                stamp.Foreground = Ink(stale ? "Error" : "Muted");
                stamp.Text = stale ? T("Данные устарели", "Stale data")
                    : current == null ? T("Снимок хоста недоступен", "Host snapshot unavailable")
                    : T("Снимок хоста", "Host snapshot") + "   ·   " + DashboardDate(current.CapturedAt);
                body.Child = item switch
                {
                    Section.Checks => ChecksView(report),
                    Section.Network => NetworkView(report),
                    Section.Enclave => EnclaveView(report),
                    _ when current == null => null,
                    Section.Home => SummaryView(current, report),
                    Section.Resources => ResourceView(current),
                    Section.Services => ServicesView(current),
                    Section.Logs => FilteredLogs(),
                    _ => null
                };
            });
            if (!ok)
            {
                stamp.Text = "";
                current = null;
                body.Child = null;
            }
            reading = false;
        }

        // Сохраняет фильтры журнала при обновлении снимка.
        FrameworkElement FilteredLogs() => LogsView(current!, service, level, (name, severity) =>
        {
            if (current == null || session != SessionId) return;
            (service, level) = (name, severity);
            body.Child = FilteredLogs();
        });
    }

    /// <summary>Отбрасывает несовместимую версию, пустые элементы и противоречивый статус.</summary>
    private static void ValidateReport(Report report)
    {
        if (report.Certificates.Any(x => x == null || x.Status != "unavailable" && !DateTimeOffset.TryParse(x.ExpiresAt, out _))
            || report.Checks.Any(x => x == null || x.Status is not ("ok" or "unavailable" or "violation")
                || (x.IsRag && x.Status == "unavailable"
                    ? x.CheckedAt != null : !DateTimeOffset.TryParse(x.CheckedAt, out _)))) throw new JsonException();
        if (report.Status is "unavailable" or "stale" && report.Snapshot == null) return;
        if (report.Status != "ok" || report.Snapshot is not { Version: 2 } s
            || !DateTimeOffset.TryParse(s.CapturedAt, out _)
            || s.TcpStatus is not ("ok" or "partial" or "unavailable")
            || (s.TcpStatus == "unavailable" ? s.Links.Length != 0 || s.UnattributedTcp != null
                : s.UnattributedTcp is null or < 0)
            || s.Services.Any(x => x == null) || s.Networks.Any(x => x == null)
            || s.Events.Any(x => x == null) || s.History.Any(x => x == null)) throw new JsonException();
        var running = s.Services.Where(service => service.State == "running").Select(x => x.Service).ToHashSet();
        if (s.Links.Any(link => link == null || link.Port is < 1 or > 65535 || link.Connections is < 1 or > 65535
                || !running.Contains(link.Source) || !running.Contains(link.Target))
            || s.Enclave?.Mode == "gramine-direct" && !running.Contains("agent-runtime")) throw new JsonException();
    }
}
