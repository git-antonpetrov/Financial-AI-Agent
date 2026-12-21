using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт ChecksReport для экрана.</summary>
internal sealed class ChecksViewModel : ReportRows
{
    public ChecksViewModel(MonitoringText text, ChecksReport data) : base(text)
    {
        Hint = text.ProbesHint;
        string unit = text.Unit(data.Units?.GetValueOrDefault("latency"));
        foreach (var check in data.Checks ?? [])
        {
            string duration = check.LatencyMs is double ms ? $"{ms:0.#} {unit}" : "—";
            Rows.Add(new(check.IsRag || check.Name == "RAG" ? text.Access : check.Name,
                text.Status(check.Status), $"{Date(check.CheckedAt)} · {duration}", check.Status == "violation"));
        }
    }
}
