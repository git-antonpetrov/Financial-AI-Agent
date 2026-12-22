using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт ChecksReport для экрана.</summary>
internal sealed class CertificatesViewModel : ReportRows
{
    public string Label { get; }
    private readonly Action? open;
    public void Enroll() => open?.Invoke();

    public CertificatesViewModel(MonitoringText text, ChecksReport data, Action? openEnrollment) : base(text)
    {
        open = openEnrollment;
        Label = text.Enrollment;
        Hint = text.CertificatesHint;
        foreach (var cert in data.Certificates ?? [])
            Rows.Add(new(FormatName(text, cert.Name), text.Status(cert.Status), Warning: cert.Status != "valid",
                Good: cert.Status == "valid", Aside: Date(cert.ExpiresAt)));
    }

    /// <summary>Переводит локализованное имя CA продления для английского интерфейса.</summary>
    private static string FormatName(MonitoringText text, string name) =>
        text.English && string.Equals(name, "CA продления", StringComparison.Ordinal) ? "Renewal CA" : name;
}
