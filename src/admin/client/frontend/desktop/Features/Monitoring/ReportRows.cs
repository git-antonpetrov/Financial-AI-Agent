using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Отделяет название, состояние и подробности для переноса длинных строк.</summary>
internal sealed record DiagnosticRow(string Title, string Value, string Details = "", bool Warning = false)
{
    public bool Expanded { get; set; }
}

/// <summary>Общие форматы времени, состояния контейнера и безопасной части события.</summary>
internal abstract class ReportRows(MonitoringText text)
{
    public List<DiagnosticRow> Rows { get; } = [];
    public string Empty => text.NoRecords;
    public bool IsEmpty => Rows.Count == 0;
    public string Hint { get; protected set; } = "";

    internal static string Date(string? at) => DateTimeOffset.TryParse(at, out var date)
        ? date.ToLocalTime().ToString("G") : "—";

    protected void Services(ContainerInfo[]? containers)
    {
        foreach (var item in containers ?? [])
        {
            string exit = item.ExitCode is int code ? $" ({code})" : "";
            string networks = item.Networks?.Length > 0 ? string.Join(" · ", item.Networks) : text.NoNetwork;
            Rows.Add(new(item.Service, $"{item.State}{exit} · {item.Health}",
                $"{item.Container} · {text.Restarts} {item.Restarts}\n{networks}", item.Fault));
        }
    }

    protected void Events(LogEvent[]? events)
    {
        foreach (var item in events ?? [])
            Rows.Add(new($"{Date(item.At)} · {item.Service}", $"{item.Level} · {item.Category}",
                item.Message ?? text.NoText, item.Level == "error"));
    }
}
