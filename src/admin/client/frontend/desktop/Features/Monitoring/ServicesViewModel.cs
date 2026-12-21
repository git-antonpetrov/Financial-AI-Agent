using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт ServicesReport для экрана.</summary>
internal sealed class ServicesViewModel : ReportRows
{
    public ServicesViewModel(MonitoringText text, ServicesReport data) : base(text)
    {
        Hint = data.Available
            ? $"{text.Running} {data.RunningCount} / {data.TotalCount} · {text.Faults} {data.FaultCount}"
            : text.Missing;
        if (data.Available) Services(data.Items);
    }
}
