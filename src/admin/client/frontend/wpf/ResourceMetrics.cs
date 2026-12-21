using System.Windows.Controls.Primitives;

namespace FinancialAdmin;

/// <summary>Отображает текущее потребление ресурсов и измеренную динамику без интерполяции.</summary>
public sealed partial class MainWindow
{
    /// <summary>Переводит байты в двоичные единицы с сохранением отличия нуля от пропуска.</summary>
    private static string Bytes(double? bytes)
    {
        if (!bytes.HasValue) return "—";
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
        double value = bytes.Value;
        int i = 0;
        while (value >= 1024 && i < units.Length - 1) { value /= 1024; i++; }
        return $"{value:0.##} {units[i]}";
    }

    /// <summary>Форматирует скорость передачи в секунду.</summary>
    private string Rate(double? value) => value.HasValue ? Bytes(value) + T("/с", "/s") : "—";

    /// <summary>Выделяет недоступные сервисы и проблемные проверки отдельно от загрузки ресурсов.</summary>
    private Border SummaryView(SummaryReport summary, HomeReport report)
    {
        var host = report.Resources?.Host;
        int issues = (summary.ChecksTotal - summary.ChecksOk) + (summary.CertificatesTotal - summary.CertificatesValid);
        var issueCount = summary.ChecksTotal == 0 || summary.CertificatesTotal == 0 ? "—" : issues.ToString();
        var metrics = new UniformGrid { Columns = 3, Rows = 1, Margin = new Thickness(-8, 0, -8, 0) };
        metrics.Children.Add(Gauge("CPU", host?.CpuPercent));
        metrics.Children.Add(Gauge(T("Память", "Memory"), host?.MemoryPercent));
        metrics.Children.Add(Gauge(T("Диск", "Disk"), host?.DiskPercent));
        var title = T($"Запущено контейнеров   {summary.ServicesRunning} / {summary.ServicesTotal}",
            $"Running containers   {summary.ServicesRunning} / {summary.ServicesTotal}");
        var content = Stack(DashboardRow(LabelText(title, 16, bold: true),
            Row(Badge(T($"Сбои   {summary.ServicesFaults}", $"Faults   {summary.ServicesFaults}"),
                    summary.ServicesFaults > 0 ? "Error" : "Muted"),
                Badge(T($"Замечания проверок   {issueCount}", $"Check issues   {issueCount}"),
                    issues > 0 ? "Error" : "Muted"))),
            metrics);
        if (report.Topology is { Available: true } topology
            && (topology.PartialTcp || topology.TcpStatus is not null and not "ok"))
            content.Children.Add(LabelText(topology.PartialTcp
                ? T("Получены неполные данные TCP", "Partial TCP coverage")
                : T("Наблюдение TCP недоступно", "TCP observation unavailable"), 14, "Muted"));
        int unexpected = Math.Max(summary.UnexpectedTcpConnections, report.Topology?.UnexpectedLinksCount ?? 0);
        if (unexpected > 0)
            content.Children.Add(LabelText(T($"Соединений TCP вне схемы   {unexpected}",
                $"Unexpected TCP connections   {unexpected}"), 14, "Error", true));
        bool runtimeRunning = report.Enclave?.Runtimes.Any(s => s.State == "running") == true
            || report.Services?.Items.Any(s => s.Service == "agent-runtime" && s.State == "running") == true;
        if (!runtimeRunning)
            content.Children.Add(LabelText(T("Ядро не найдено среди запущенных контейнеров",
                "Runtime not found among running containers"), 14, "Error", true));
        return Card(content);
    }

    /// <summary>Рисует сегментную шкалу с текстовой подписью и предупреждением при 85%.</summary>
    private static StackPanel Gauge(string title, double? value, string? detail = null)
    {
        int count = detail == null ? 40 : 120;
        var bars = new UniformGrid { Rows = 1, Columns = count, Height = 15 };
        var color = value >= 85 ? "Error" : "Accent";
        var label = value == null ? "—" : $"{value:0.#}%";
        for (int i = 0; i < count; i++)
            bars.Children.Add(new Border
            {
                Background = Ink(i < value * count / 100 ? color : "Line"),
                Margin = new Thickness(1, 0, 1, 0)
            });
        var header = DashboardRow(LabelText(title, 15), LabelText(label, 15, value == null ? "Muted" : color, true));
        var panel = Stack(header, bars);
        if (detail != null)
        {
            var extra = LabelText(detail, 13, "Muted");
            extra.Margin = new Thickness(0, 8, 0, 0);
            panel.Children.Add(extra);
        }
        else panel.Margin = new Thickness(8, 0, 8, 0);
        return panel;
    }

    /// <summary>Формирует сводку хоста с независимыми шкалами для процентов и сетевого трафика.</summary>
    private FrameworkElement ResourceView(ResourcesReport data)
    {
        if (data.Host is not { } h) return new Border();
        var samples = data.History;
        string uptime = h.UptimeSeconds is long seconds
            ? T($"{seconds / 86400} д {seconds / 3600 % 24} ч {seconds / 60 % 60} мин",
                $"{seconds / 86400} d {seconds / 3600 % 24} h {seconds / 60 % 60} min")
            : "—";
        return Stack(
            Card(Gauge(T("Процессор", "Processor"), h.CpuPercent, (h.CpuCount?.ToString() ?? "—")
                + " vCPU   ·   " + T("Время работы   ", "Uptime   ") + uptime)),
            Card(Gauge(T("Оперативная память", "Memory"), h.MemoryPercent,
                $"{Bytes(h.MemoryUsed)} / {Bytes(h.MemoryTotal)}")),
            Card(Gauge(T("Диск", "Disk"), h.DiskPercent, $"{Bytes(h.DiskUsed)} / {Bytes(h.DiskTotal)}")),
            Card(Stack(DashboardRow(LabelText(T("Сетевой трафик", "Network traffic"), 17, bold: true),
                Row(LabelText("↓  " + Rate(h.RxBps), 14, "Accent"), LabelText("↑  " + Rate(h.TxBps), 14, "Error"))),
                Graph(samples, x => x.RxBps, x => x.TxBps, false, h.PeakRxTxBps),
                LabelText(T("Счётчики интерфейсов   ", "Interface counters   ") + $"↓  {Bytes(h.RxBytes)}     ↑  {Bytes(h.TxBytes)}", 13, "Muted"))),
            Card(Stack(Row(LabelText("CPU", 15, "Accent", true), LabelText(T("Память", "Memory"), 15, "Error", true)),
                Graph(samples, x => x.CpuPercent, x => x.MemoryPercent, true, 100))));
    }

    /// <summary>Ставит рядом два столбца на замер, используя предвычисленный максимум шкалы.</summary>
    private FrameworkElement Graph(Measurement[] samples, Func<Measurement, double?> first,
        Func<Measurement, double?> second, bool percent, double? peakValue)
    {
        var points = samples.Select(x => (x.At, A: first(x), B: second(x))).ToArray();
        if (!points.Any(x => x.A.HasValue || x.B.HasValue)) return LabelText(T("Нет замеров", "No samples"), 14, "Muted");
        double peak = percent ? 100 : peakValue ?? 0;
        var graph = new UniformGrid { Rows = 1, Columns = Math.Max(points.Length, 30), Height = 86 };
        for (int i = points.Length; i < graph.Columns; i++) graph.Children.Add(new Border());
        foreach (var (at, a, b) in points)
        {
            var pair = new UniformGrid
            {
                Rows = 1, Columns = 2, Margin = new Thickness(1, 0, 1, 0),
                ToolTip = DashboardDate(at) + "\n" + (percent ? "CPU   " : "↓   ") + Format(a)
                    + "\n" + (percent ? T("Память   ", "Memory   ") : "↑   ") + Format(b)
            };
            pair.Children.Add(Bar(a, "Accent"));
            pair.Children.Add(Bar(b, "Error"));
            graph.Children.Add(pair);
        }
        var range = DashboardDate(points[0].At) + "   →   " + DashboardDate(points[^1].At);
        return Stack(graph, DashboardRow(LabelText(range, 12, "Muted"), LabelText("0 – " + Format(peak), 12, "Muted")));

        // Сопоставляет значения с единицами выбранного графика.
        string Format(double? value) => value == null ? "—" : percent ? $"{value:0.#}%" : Rate(value);

        // Показывает нулевой замер короткой чертой и пропуск пустым местом.
        Border Bar(double? value, string color) => new()
        {
            Height = value == null ? 0 : Math.Clamp(86 * value.Value / Math.Max(1, peak), 1, 86),
            Background = Ink(value == 0 ? "Line" : color), VerticalAlignment = VerticalAlignment.Bottom
        };
    }
}
