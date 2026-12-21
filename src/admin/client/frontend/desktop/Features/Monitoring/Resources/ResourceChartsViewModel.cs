using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Масштабирует ряды по переданным сервером единицам и пику скорости.</summary>
internal sealed class ResourceChartsViewModel : ReportRows
{
    public List<ResourceSeries> Charts { get; } = [];

    public ResourceChartsViewModel(MonitoringText text, ResourcesReport data) : base(text)
    {
        if (!data.Available || data.Host is not { } host)
        {
            Hint = text.Missing;
            return;
        }

        string Format(double? number, string key)
        {
            if (!number.HasValue) return "—";
            string? unit = data.Units?.GetValueOrDefault(key);
            string[] prefixes = ["", "Ki", "Mi", "Gi", "Ti"];
            int i = 0;
            if (unit is "bytes" or "bytes_per_second")
            {
                while (number >= 1024 && i < prefixes.Length - 1)
                {
                    number /= 1024;
                    i++;
                }
            }
            return $"{number:0.##} {prefixes[i]}{text.Unit(unit)}";
        }

        string Usage(long? used, long? total, string key) => $"{Format(used, key)} / {Format(total, key)}";
        var samples = data.History ?? [];
        Hint = $"{Format(host.CpuCount, "cpu_count")} · {text.Uptime} {Format(host.UptimeSeconds, "uptime")}";
        Rows.Add(new(text.Disk, Format(host.DiskPercent, "disk_percent"), Usage(host.DiskUsed, host.DiskTotal, "disk")));
        if (samples.Length > 0)
            Hint += $"\n{Date(samples.First().At)} – {Date(samples.Last().At)}";
        else Hint += "\n" + text.NoRecords;
        double peak = host.PeakRxTxBps ?? 0;
        Add("CPU", Format(host.CpuPercent, "cpu"), "", 100, x => x.CpuPercent);
        Add(text.Memory, Format(host.MemoryPercent, "memory_percent"), Usage(host.MemoryUsed, host.MemoryTotal, "memory"), 100, x => x.MemoryPercent);
        Add(text.Receive, Format(host.RxBps, "network_rate"), Format(host.RxBytes, "network_bytes"), peak, x => x.RxBps);
        Add(text.Send, Format(host.TxBps, "network_rate"), Format(host.TxBytes, "network_bytes"), peak, x => x.TxBps);

        void Add(string title, string value, string details, double maximum, Func<Measurement, double?> select)
        {
            var values = samples.Select(select).ToArray();
            string scale = Format(maximum, title == "CPU" || title == text.Memory ? "cpu" : "network_rate");
            Charts.Add(new($"{title} · {value}", details, scale, maximum, values));
        }
    }
}

internal sealed record ResourceSeries(string Title, string Details, string Scale, double Maximum, double?[] Samples)
{
    public bool HasSamples => Samples.Any(value => value.HasValue);
}
