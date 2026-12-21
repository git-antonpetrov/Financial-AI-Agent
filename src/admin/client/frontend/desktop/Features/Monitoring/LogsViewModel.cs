using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт LogsReport для экрана.</summary>
internal sealed class LogsViewModel : ReportRows
{
    public LogsViewModel(MonitoringText text, LogsReport data) : base(text)
    {
        Hint = text.LogsHint + "\n" + (data.Available ? $"{text.Matches} {data.TotalMatched}" : text.LogsUnavailable);
        if (data.LogsUnavailableServices?.Length > 0)
            Hint += $"\n{text.LogsUnavailable} · {string.Join(", ", data.LogsUnavailableServices)}";
        if (data.Available) Events(data.Items);
    }
}
