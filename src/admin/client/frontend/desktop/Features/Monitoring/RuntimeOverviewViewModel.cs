using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт HomeReport для экрана.</summary>
internal sealed class RuntimeOverviewViewModel : ReportRows
{
    public List<UsageMeter> Gauges { get; } = [];
    public List<DiagnosticRow> Metrics { get; } = [];
    public List<DiagnosticRow> Graphs { get; } = [];
    public List<DiagnosticRow> Summary { get; } = [];
    public bool HasGraphs => Graphs.Count > 0;
    public bool HasSummary => Summary.Count > 0;
    public string GraphHeading { get; }
    public string Isolation { get; }
    public string Manifest { get; }
    public string Runtime { get; }
    public bool Healthy { get; }
    public bool Isolated { get; }
    public string Dates { get; } = "";

    public RuntimeOverviewViewModel(MonitoringText text, HomeReport data) : base(text)
    {
        string Duration(double? ms) => ms == null ? "—" : $"{ms:0.##} {text.Unit("milliseconds")}";
        string Count(long count, long errors, double? average) =>
            $"{text.Processed} {count} · {text.Errors} {errors} · {text.Average} {Duration(average)}";
        GraphHeading = text.Subgraphs;
        Isolated = data.Summary?.EnclaveActive == true || data.Enclave?.Active == true;
        Isolation = Isolated ? "Gramine Direct" : text.Unconfirmed;
        Manifest = data.Enclave?.Isolation?.ManifestVerified switch
        {
            true => text.Manifest,
            false => text.ManifestMismatch,
            null => text.UnknownManifest
        };
        Runtime = text.Runtime + " · " + text.Missing;
        if ((data.Core ?? data.Summary?.Core) is { } core)
        {
            Healthy = core.Healthy;
            Runtime = text.Runtime + " " + text.Status(core.Healthy ? "healthy" : "unhealthy").ToLowerInvariant();
            Dates = $"{text.Started}   {Date(core.StartedAt)}     ·     {text.Section}   {Date(core.CheckedAt)}     ·     {text.Api(core.AuthorizedApi)}";
            Metrics.Add(new(text.ActiveDialogs, core.ActiveDialogs.ToString()));
            Metrics.Add(new(text.Running, core.Running.ToString()));
            Metrics.Add(new(text.Queued, core.Queued.ToString()));
            Metrics.Add(new(text.SinceStart, core.Processed.ToString()));
            Metrics.Add(new(text.Errors, core.Errors.ToString()));
            Metrics.Add(new(text.Average, Duration(core.AverageMs)));
            Rows.Add(new(text.Status(core.Healthy ? "healthy" : "unhealthy"), $"API · {text.Flag(core.AuthorizedApi)}",
                $"{text.Started} · {Date(core.StartedAt)}\n{text.Section} · {Date(core.CheckedAt)}", !core.Healthy));
            Rows.Add(new($"{text.ActiveDialogs} · {core.ActiveDialogs}", $"{text.Running} {core.Running} · {text.Queued} {core.Queued}",
                Count(core.Processed, core.Errors, core.AverageMs), core.Errors > 0));
            foreach (var graph in core.Subgraphs ?? [])
                Graphs.Add(new(graph.Name == "rag" ? "RAG" : System.Globalization.CultureInfo.InvariantCulture.TextInfo.ToTitleCase(graph.Name),
                    $"{text.Processed}   {graph.Processed}", $"{text.Errors}   {graph.Errors}", graph.Errors > 0,
                    Aside: $"{text.Average}   {Duration(graph.AverageMs)}"));
            Rows.AddRange(Graphs);
        }

        if (data.Summary is not { SnapshotAvailable: true } summary) return;
        var firstSummary = Rows.Count;
        Rows.Add(new("Gramine Direct", text.Flag(summary.EnclaveActive),
            $"{text.Manifest} · {text.Flag(data.Enclave?.Isolation?.ManifestVerified)}"));
        Rows.Add(new(text.Sections[2], $"{summary.ServicesRunning} / {summary.ServicesTotal}",
            $"{text.Faults} {summary.ServicesFaults}", summary.ServicesFaults > 0));
        Rows.Add(new(text.Sections[4], $"{summary.ChecksOk} / {summary.ChecksTotal}", Warning: summary.ChecksViolations > 0));
        Rows.Add(new(text.Sections[5], $"{summary.CertificatesValid} / {summary.CertificatesTotal}",
            Warning: summary.CertificatesTotal > summary.CertificatesValid));
        int issues = summary.ChecksTotal - summary.ChecksOk + summary.CertificatesTotal - summary.CertificatesValid;
        Rows.Add(new(text.CheckIssues, summary.ChecksTotal == 0 || summary.CertificatesTotal == 0 ? "—" : issues.ToString(), Warning: issues > 0));
        Gauges.Add(new("CPU", data.Resources?.Host?.CpuPercent, ""));
        Gauges.Add(new(text.Memory, data.Resources?.Host?.MemoryPercent, ""));
        Gauges.Add(new(text.Disk, data.Resources?.Host?.DiskPercent, ""));
        if (data.Topology is { Available: true } map)
        {
            if (map.PartialTcp || map.TcpStatus is not (null or "ok"))
                Rows.Add(new("TCP", map.PartialTcp ? text.Partial : text.Missing, Warning: true));
        }
        int unexpected = Math.Max(summary.UnexpectedTcpConnections, data.Topology?.UnexpectedLinksCount ?? 0);
        if (unexpected > 0)
            Rows.Add(new(text.Unexpected, unexpected.ToString(), Warning: true));
        if (data.Enclave?.Runtimes?.Any(s => s.State == "running") != true &&
            data.Services?.Items?.Any(s => s.Service == "agent-runtime" && s.State == "running") != true)
            Rows.Add(new("agent-runtime", text.Absent, Warning: true));

        Summary.AddRange(Rows.Skip(firstSummary));
    }
}
