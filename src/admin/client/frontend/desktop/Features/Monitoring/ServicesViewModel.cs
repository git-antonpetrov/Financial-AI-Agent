using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт ServicesReport для экрана.</summary>
internal sealed class ServicesViewModel : ReportRows
{
    public bool Available { get; }
    public int FaultCount { get; }
    public string Summary { get; }
    public bool Healthy => Available && FaultCount == 0;
    public bool HasIssues => Available && FaultCount > 0;

    public ServicesViewModel(MonitoringText text, ServicesReport data) : base(text)
    {
        Available = data.Available;
        FaultCount = data.FaultCount;
        Summary = data.Available
            ? $"{text.Running} {data.RunningCount} / {data.TotalCount} · {text.Faults} {data.FaultCount}"
            : text.Missing;
        if (data.Available) Services(data.Items);
    }
}
