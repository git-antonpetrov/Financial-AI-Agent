using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт HomeReport для экрана.</summary>
internal sealed class RuntimeOverviewViewModel : ReportRows
{
    public RuntimeOverviewViewModel(MonitoringText text, HomeReport data) : base(text)
    {
        string Duration(double? ms) => ms == null ? "—" : $"{ms:0.##} {text.Unit("milliseconds")}";
        string Count(long count, long errors, double? average) =>
            $"{text.Processed} {count} · {text.Errors} {errors} · {text.Average} {Duration(average)}";
        Hint = text.Sections[0];
        if ((data.Core ?? data.Summary?.Core) is { } core)
        {
            Rows.Add(new(text.Status(core.Healthy ? "healthy" : "unhealthy"), $"API · {text.Flag(core.AuthorizedApi)}",
                $"{text.Started} · {Date(core.StartedAt)}\n{text.Section} · {Date(core.CheckedAt)}", !core.Healthy));
            Rows.Add(new($"{text.ActiveDialogs} · {core.ActiveDialogs}", $"{text.Running} {core.Running} · {text.Queued} {core.Queued}",
                Count(core.Processed, core.Errors, core.AverageMs), core.Errors > 0));
            foreach (var graph in core.Subgraphs ?? [])
                Rows.Add(new(graph.Name == "rag" ? "RAG" : graph.Name,
                    Count(graph.Processed, graph.Errors, graph.AverageMs), Warning: graph.Errors > 0));
        }
        else Hint += " · " + text.Missing;

        if (data.Summary is not { SnapshotAvailable: true } summary) return;
        Rows.Add(new("Gramine Direct", text.Flag(summary.EnclaveActive),
            $"{text.Manifest} · {text.Flag(data.Enclave?.Isolation?.ManifestVerified)}"));
        Rows.Add(new(text.Sections[2], $"{summary.ServicesRunning} / {summary.ServicesTotal}",
            $"{text.Faults} {summary.ServicesFaults}", summary.ServicesFaults > 0));
        Rows.Add(new(text.Sections[4], $"{summary.ChecksOk} / {summary.ChecksTotal}", Warning: summary.ChecksViolations > 0));
        Rows.Add(new(text.Sections[5], $"{summary.CertificatesValid} / {summary.CertificatesTotal}",
            Warning: summary.CertificatesTotal > summary.CertificatesValid));
        if (data.Resources?.Host is { } h)
            Rows.Add(new(text.Sections[1], $"CPU {Percent(h.CpuPercent)} · {text.Memory} {Percent(h.MemoryPercent)} · {text.Disk} {Percent(h.DiskPercent)}"));
        if (data.Topology is { Available: true } map)
        {
            if (map.PartialTcp || map.TcpStatus is not (null or "ok"))
                Rows.Add(new("TCP", map.PartialTcp ? text.Partial : text.Missing, Warning: true));
        }
        if (summary.UnexpectedTcpConnections > 0)
            Rows.Add(new(text.Unexpected, summary.UnexpectedTcpConnections.ToString(), Warning: true));
        if (data.Services?.Items?.Any(s => s.Service == "agent-runtime" && s.State == "running") == false)
            Rows.Add(new("agent-runtime", text.Absent, Warning: true));

        static string Percent(double? value) => value.HasValue ? $"{value:0.#}%" : "—";
    }
}
