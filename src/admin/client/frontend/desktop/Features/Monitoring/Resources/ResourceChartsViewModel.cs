using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Масштабирует ряды по переданным сервером единицам и пику скорости.</summary>
internal sealed class ResourceChartsViewModel : ReportRows
{
    public List<UsageMeter> Meters { get; } = [];
    public List<ChartPair> Groups { get; } = [];
    public string Traffic { get; }
    public List<ResourceSeries> Charts { get; } = [];
    public bool Normal { get; }
    public bool HighLoad { get; }

    /// <summary>Формирует шкалы и независимые подписи двух пар измерений.</summary>
    public ResourceChartsViewModel(MonitoringText text, ResourcesReport data) : base(text)
    {
        Traffic = text.Traffic;
        if (!data.Available || data.Host is not { } host)
        {
            Hint = text.Missing;
            return;
        }

        bool hasMetrics = host.CpuPercent.HasValue || host.MemoryPercent.HasValue || host.DiskPercent.HasValue;
        HighLoad = host.CpuPercent > 85 || host.MemoryPercent > 85 || host.DiskPercent > 85;
        Normal = hasMetrics && !HighLoad;

        string Format(double? number, string key)
        {
            if (!number.HasValue) return "—";
            string unit = data.Units?.GetValueOrDefault(key) ?? key switch
            {
                "cpu_count" => "cores",
                "memory" or "disk" or "network_bytes" => "bytes",
                "network_rate" => "bytes_per_second",
                _ => "percent"
            };
            string[] prefixes = text.English ? ["", "Ki", "Mi", "Gi", "Ti"] : ["", "К", "М", "Г", "Т"];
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
        Hint = $"{Format(host.CpuCount, "cpu_count")} · {text.Uptime} {text.Duration(host.UptimeSeconds)}";
        Meters.Add(new(text.Cpu, host.CpuPercent, Hint));
        Meters.Add(new(text.SystemMemory, host.MemoryPercent, Usage(host.MemoryUsed, host.MemoryTotal, "memory")));
        Meters.Add(new(text.Disk, host.DiskPercent, Usage(host.DiskUsed, host.DiskTotal, "disk")));
        Rows.Add(new(text.Disk, Format(host.DiskPercent, "disk_percent"), Usage(host.DiskUsed, host.DiskTotal, "disk")));
        string range = samples.Length == 0 ? "" : $"{Date(samples[0].At)}   →   {Date(samples[^1].At)}";
        Hint = "";
        double peak = host.PeakRxTxBps ?? 0;
        Add("CPU", Format(host.CpuPercent, "cpu"), "", 100, x => x.CpuPercent);
        Add(text.Memory, Format(host.MemoryPercent, "memory_percent"), Usage(host.MemoryUsed, host.MemoryTotal, "memory"), 100, x => x.MemoryPercent);
        Add(text.Receive, Format(host.RxBps, "network_rate"), Format(host.RxBytes, "network_bytes"), peak, x => x.RxBps);
        Add(text.Send, Format(host.TxBps, "network_rate"), Format(host.TxBytes, "network_bytes"), peak, x => x.TxBps);

        string counters = $"{text.Counters}   ↓  {Charts[2].Details}     ↑  {Charts[3].Details}";
        Groups.Add(new(Traffic, Charts[2], Charts[3], range, text.NoSamples, counters, samples.Select(s =>
            $"{Date(s.At)}\n↓   {Format(s.RxBps, "network_rate")}\n↑   {Format(s.TxBps, "network_rate")}").ToArray()));
        Groups.Add(new("", Charts[0], Charts[1], range, text.NoSamples, "", samples.Select(s =>
            $"{Date(s.At)}\nCPU   {Format(s.CpuPercent, "cpu")}\n{text.Memory}   {Format(s.MemoryPercent, "memory_percent")}").ToArray()));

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

/// <summary>Определяет плотность сегментов и порог предупреждения для шкалы.</summary>
internal sealed record UsageMeter(string Title, double? Percent, string Details)
{
    public int Segments => Details.Length == 0 ? 40 : 120;
    public bool Missing => Percent is null;
    public string Label => Percent.HasValue ? $"{Percent:0.#}%" : "—";
    public bool High => Percent >= 85;
}

/// <summary>Сохраняет пропуски в рядах и выравнивает последние измерения по правому краю.</summary>
internal sealed record ChartPair(string Title, ResourceSeries First, ResourceSeries Second,
    string Range, string NoSamples, string Counters, string[] Hints)
{
    public string Description => $"{First.Title} · {Second.Title}";
    public string Caption => HasSamples ? Range : NoSamples;
    public bool HasSamples => First.HasSamples || Second.HasSamples;
    public int Columns => Math.Max(30, Hints.Length);
}
