using System.Windows.Shapes;

namespace FinancialAdmin;

public sealed partial class MainWindow
{
    /// <summary>Размещает контейнеры внутри сетей Docker. Каждая точка принадлежит паре сеть и экземпляр.</summary>
    private FrameworkElement NetworkView(Report report)
    {
        if (report.Snapshot is not { } data) return new Border();
        var panel = Stack();
        var edges = data.Links.Where(l => l.SourceNetwork != null && l.SourceContainer != null
            && l.TargetNetwork != null && l.TargetContainer != null)
            .Select(l => (From: (l.SourceNetwork!, l.SourceContainer!), To: (l.TargetNetwork!, l.TargetContainer!)))
            .Distinct().OrderBy(e => e.From).ThenBy(e => e.To).ToArray();
        if (data.TcpStatus == "unavailable")
            panel.Children.Add(LabelText(T("Наблюдение TCP недоступно", "TCP observation unavailable"), 14, "Muted"));
        else if (data.TcpStatus == "partial" || data.Links.Any(l => l.SourceNetwork == null))
            panel.Children.Add(LabelText(T("Получены неполные данные TCP", "Partial TCP coverage"), 14, "Muted"));
        else if (edges.Length == 0)
            panel.Children.Add(LabelText(T("В этом замере внутренних связей не обнаружено", "No internal links observed"), 14, "Muted"));
        if (data.Networks.Length == 0) return Stack(panel, LabelText(T("Нет сетей", "No networks")));

        var canvas = new Canvas { Width = 692 };
        var ports = new Dictionary<(string, string), Point>();
        var destinations = edges.Select(e => e.To).ToHashSet();
        double y = 0;
        foreach (var network in data.Networks.OrderBy(n => n.Name))
        {
            var group = new Border { Background = Ink("Panel"), CornerRadius = new CornerRadius(10),
                Width = canvas.Width, BorderBrush = Ink("Line"), BorderThickness = new Thickness(1) };
            Place(group, 0, y);
            var title = Caption(network.Name, 216, 15, true);
            Place(title, 18, y + 12);
            Place(Caption(string.Join("   ·   ", network.Subnets), 216, 12, false), 18, y + 35);
            if (network.Internal) Place(Badge(T("Внутренняя", "Internal")), 472, y + 14);
            int left = 0, right = 0;
            foreach (var service in data.Services.Where(s => s.State == "running" && s.Networks.Contains(network.Name))
                .OrderBy(s => s.Container))
            {
                var key = (network.Name, service.Container);
                bool target = destinations.Contains(key);
                double top = y + 65 + (target ? right++ : left++) * 54;
                var node = new Border { Width = 216, Height = 42, CornerRadius = new CornerRadius(7),
                    Background = Ink("Surface"), BorderBrush = Ink("Line"), BorderThickness = new Thickness(1),
                    Child = Caption(service.Container, 196, 14, true) };
                Place(node, target ? 458 : 18, top);
                ports[key] = new Point(target ? 458 : 234, top + 21);
            }
            if (left + right == 0) Place(LabelText(T("Нет запущенных контейнеров", "No running containers"), 13, "Muted"), 18, y + 65);
            group.Height = 76 + Math.Max(1, Math.Max(left, right)) * 54;
            y += group.Height + 14;
        }
        canvas.Height = y;
        int index = 0;
        foreach (var edge in edges)
        {
            if (!ports.TryGetValue(edge.From, out var a) || !ports.TryGetValue(edge.To, out var b)) continue;
            double lane = 270 + 14 * (index++ % 11);
            if (a.X == b.X) a.Y -= 9;
            var line = new PathFigure { StartPoint = a, IsClosed = false };
            line.Segments.Add(new BezierSegment(new Point(lane, a.Y), new Point(lane, b.Y), new Point(b.X - 8, b.Y), true));
            var arrow = new System.Windows.Shapes.Path { Stroke = Ink("Accent"), StrokeThickness = 1.6,
                Data = new PathGeometry([line]), ToolTip = edge.From.Item2 + " → " + edge.To.Item2 };
            System.Windows.Automation.AutomationProperties.SetName(arrow, (string)arrow.ToolTip);
            canvas.Children.Add(arrow);
            canvas.Children.Add(new Polygon { Fill = Ink("Accent"), Points = [b, new Point(b.X - 9, b.Y - 5), new Point(b.X - 9, b.Y + 5)] });
            Place(new Ellipse { Width = 7, Height = 7, Fill = Ink("Accent") }, a.X - 3.5, a.Y - 3.5);
        }
        panel.Children.Add(new Viewbox { Child = canvas, Stretch = Stretch.Uniform,
            StretchDirection = StretchDirection.DownOnly, HorizontalAlignment = HorizontalAlignment.Left });
        return panel;

        void Place(FrameworkElement element, double x, double top)
        {
            Canvas.SetLeft(element, x);
            Canvas.SetTop(element, top);
            canvas.Children.Add(element);
        }

        static TextBlock Caption(string title, double width, int size, bool bold)
        {
            var label = LabelText(title, size, bold ? "Text" : "Muted", bold);
            label.Width = width;
            label.TextWrapping = TextWrapping.NoWrap;
            label.TextTrimming = TextTrimming.CharacterEllipsis;
            label.ToolTip = title;
            return label;
        }
    }
}
