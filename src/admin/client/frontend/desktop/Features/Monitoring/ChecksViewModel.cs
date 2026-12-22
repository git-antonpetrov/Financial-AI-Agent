using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт ChecksReport для экрана.</summary>
internal sealed class ChecksViewModel : ReportRows
{
    public CertificatesViewModel Certificates { get; }
    public string ProbeTitle { get; }
    public string CertificateTitle { get; }

    public ChecksViewModel(MonitoringText text, ChecksReport data, Action? openEnrollment = null) : base(text)
    {
        Certificates = new(text, data, openEnrollment);
        ProbeTitle = text.ProbeTitle;
        CertificateTitle = text.Sections[5];
        Hint = text.ProbesHint;
        string unit = text.Unit(data.Units?.GetValueOrDefault("latency") ?? "milliseconds");
        foreach (var check in data.Checks ?? [])
        {
            string duration = check.LatencyMs is double ms ? $"{ms:0.#} {unit}" : "—";
            Rows.Add(new(check.IsRag || check.Name == "RAG" ? text.Access : check.Name,
                text.Status(check.Status), Date(check.CheckedAt), check.Status == "violation", check.Status == "ok", duration));
        }
    }
}
