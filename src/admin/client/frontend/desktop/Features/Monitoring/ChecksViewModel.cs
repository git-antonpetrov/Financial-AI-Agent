using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт ChecksReport для экрана.</summary>
internal sealed class ChecksViewModel : ReportRows
{
    public CertificatesViewModel Certificates { get; }
    public string ProbeTitle { get; }
    public string CertificateTitle { get; }
    public bool AllPassed { get; }
    public bool HasIssues { get; }

    public ChecksViewModel(MonitoringText text, ChecksReport data, Action? openEnrollment = null) : base(text)
    {
        Certificates = new(text, data, openEnrollment);
        ProbeTitle = text.ProbeTitle;
        CertificateTitle = text.Sections[5];
        Hint = text.ProbesHint;
        var checks = data.Checks ?? [];
        var certificates = data.Certificates ?? [];
        HasIssues = checks.Any(check => check.Status != "ok")
            || certificates.Any(cert => cert.Status != "valid");
        AllPassed = !HasIssues && checks.Length > 0 && certificates.Length > 0;
        string unit = text.Unit(data.Units?.GetValueOrDefault("latency") ?? "milliseconds");
        foreach (var check in checks)
        {
            string duration = check.LatencyMs is double ms ? $"{ms:0.#} {unit}" : "—";
            Rows.Add(new(FormatName(text, check),
                text.Status(check.Status), Date(check.CheckedAt), check.Status == "violation", check.Status == "ok", duration));
        }
    }

    /// <summary>Форматирует название проверки, убирая технический суффикс pg_stat_ssl.</summary>
    private static string FormatName(MonitoringText text, ConnectionCheck check)
    {
        if (check.IsRag || check.Name == "RAG") return text.Access;
        const string suffix = " (pg_stat_ssl)";
        return check.Name.EndsWith(suffix, StringComparison.Ordinal)
            ? check.Name[..^suffix.Length]
            : check.Name;
    }
}
