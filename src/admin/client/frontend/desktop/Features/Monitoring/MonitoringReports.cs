namespace FinancialAdmin.Desktop;

/// <summary>Представления локального API после проверки отчёта на стороне Python.</summary>
internal static class MonitoringReports
{
    internal sealed record Coverage(bool Available, bool PartialTcp, string? TcpStatus, int UnexpectedLinksCount);

    /// <summary>Объединяет предвычисленные представления главной страницы без журналов событий.</summary>
    internal sealed record HomeReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        SummaryReport? Summary = null,
        ServicesReport? Services = null,
        ResourcesReport? Resources = null,
        Coverage? Topology = null,
        EnclaveReport? Enclave = null,
        CoreMetrics? Core = null);

    /// <summary>Содержит сводные счётчики служб, проверок и сертификатов.</summary>
    internal sealed record SummaryReport(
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
    internal sealed record ResourcesReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        HostMetrics? Host,
        Measurement[] History,
        Dictionary<string, string>? Units = null);

    /// <summary>Содержит отсортированный список контейнеров и агрегированные счётчики.</summary>
    internal sealed record ServicesReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        int RunningCount,
        int TotalCount,
        int FaultCount,
        ContainerInfo[] Items);

    /// <summary>Содержит отфильтрованные события журналов и список служб без логов.</summary>
    internal sealed record LogsReport(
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
    internal sealed record ChecksReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        ConnectionCheck[] Checks,
        Certificate[] Certificates, Dictionary<string, string>? Units = null);

    /// <summary>Содержит параметры изоляции контейнера ядра и его последние события.</summary>
    internal sealed record EnclaveReport(
        string Status,
        bool Stale,
        string? CapturedAt,
        bool Available,
        bool Active,
        Isolation? Isolation,
        ContainerInfo[] Runtimes,
        bool LogsAvailable,
        LogEvent[] Events);

    internal sealed record CoreMetrics(string CheckedAt, bool Healthy, bool AuthorizedApi, string StartedAt,
        int ActiveDialogs, int Running, int Queued, long Processed, long Errors, double? AverageMs, Subgraph[] Subgraphs);
    internal sealed record Subgraph(string Name, long Processed, long Errors, double? AverageMs);

    /// <summary>Описывает занятое пространство, предвычисленные проценты и скорости трафика.</summary>
    internal sealed record HostMetrics(
        double? CpuPercent,
        int? CpuCount,
        long? MemoryUsed,
        long? MemoryTotal,
        double? MemoryPercent,
        long? DiskUsed,
        long? DiskTotal,
        double? DiskPercent,
        long? RxBytes,
        long? TxBytes,
        double? RxBps,
        double? TxBps,
        double? PeakRxTxBps,
        long? UptimeSeconds);

    /// <summary>Хранит одну точку временного ряда с предвычисленным процентом памяти.</summary>
    internal sealed record Measurement(
        string At,
        double? CpuPercent,
        long? MemoryUsed,
        double? MemoryPercent,
        double? RxBps,
        double? TxBps);

    /// <summary>Описывает экземпляр контейнера и его вычисленный статус неисправности.</summary>
    internal sealed record ContainerInfo(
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
    internal sealed record LogEvent(string At, string Service, string Level, string Category, string? Message = null);

    /// <summary>Описывает наблюдаемые настройки контейнера ядра.</summary>
    internal sealed record Isolation(string Mode, bool ReadOnly, bool Privileged, bool NoNewPrivileges,
        bool CapDropAll, bool Seccomp, bool? ManifestVerified = null, string? ManifestSha256 = null,
        string[]? AllowedConnections = null);

    /// <summary>Хранит результат проверки срока сертификата.</summary>
    internal sealed record Certificate(string Name, string Status, string? ExpiresAt);

    /// <summary>Различает исходящую проверку API и наблюдение подписанного запроса от ядра.</summary>
    internal sealed record ConnectionCheck(string Name, string Status, double? LatencyMs, string? CheckedAt, bool IsRag = false);
}
