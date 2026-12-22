using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Отделяет название, состояние и подробности для переноса длинных строк.</summary>
internal sealed record DiagnosticRow(string Title, string Value, string Details = "", bool Warning = false,
    bool Good = false, string Aside = "", string Networks = "", bool SingleLine = false, bool Framed = false)
{
    public bool Expanded { get; set; }
    public bool Standard => !SingleLine && !Framed;
}

/// <summary>Общие форматы времени, состояния контейнера и безопасной части события.</summary>
internal abstract class ReportRows(MonitoringText text)
{
    public List<DiagnosticRow> Containers { get; } = [];
    public List<DiagnosticRow> Details => Rows.Skip(Containers.Count).ToList();
    public bool HasDetails => Rows.Count > Containers.Count;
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
            string health = item.Health is null or "none" or "" ? "" : $" · {item.Health}";
            string note = item.State == "exited" ? (item.ExitCode == 0 ? text.Completed : text.Fault)
                : item.Health == "none" ? text.NoCheck : "";
            if (note.Length > 0) note = "   ·   " + note;
            var row = new DiagnosticRow(item.Service, $"{item.State}{exit}{health}",
                $"{item.Container}   ·   {text.Restarts}   {item.Restarts}{note}", item.Fault,
                item.Health == "healthy" && !item.Fault, Networks: networks);
            Rows.Add(row);
            Containers.Add(row);
        }
    }

    protected void Events(LogEvent[]? events)
    {
        foreach (var item in events ?? [])
            Rows.Add(new($"{Date(item.At)} · {item.Service}", $"{item.Level} · {item.Category}",
                item.Message ?? text.NoText, item.Level == "error"));
    }
}
