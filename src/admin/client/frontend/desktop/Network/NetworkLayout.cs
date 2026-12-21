using System.Text.Json;
using Avalonia;

namespace FinancialAdmin.Desktop;

/// <summary>Располагает сети по колонкам и прокладывает связи в промежутках между ними.</summary>
internal sealed class NetworkLayout
{
    /// <summary>Хранит серверное состояние интерфейса контейнера.</summary>
    internal sealed record Node(string Id, string Container, string State, string Health, bool Fault,
        string? LabelRu, string? LabelEn);

    /// <summary>Объединяет интерфейсы одной сети в серверном порядке.</summary>
    internal sealed record Zone(string? Name, Node[] Nodes);

    /// <summary>Сохраняет направление, назначение и наблюдаемое число соединений.</summary>
    internal sealed record Route(string FromId, string ToId, int? Port, int Observed, bool Expected,
        string? Protocol, string? Ru, string? En);

    /// <summary>Читает только необходимые для отображения поля локальной топологии.</summary>
    internal sealed record Topology(bool Available, bool Stale, bool PartialTcp, string? TcpStatus,
        Zone[] Zones, Route[] Routes);

    /// <summary>Объединяет визуальные границы и данные для подсказки.</summary>
    internal sealed record Tile(Rect Bounds, Node Node);

    /// <summary>Хранит ломаную в координатах карты, общую для отрисовки и попадания.</summary>
    internal sealed record Link(Point[] Points, Route Route, string Source, string Target);

    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    internal Topology Report { get; }
    internal Dictionary<string, Tile> Tiles { get; } = new();
    internal List<Link> Links { get; } = [];
    internal List<(Point Origin, string? Name)> Headings { get; } = [];
    internal Size Extent { get; }

    /// <summary>Резервирует отдельную линию для каждого порта и общую полосу сверху для переходов между сетями.</summary>
    internal NetworkLayout(JsonElement report)
    {
        Report = report.Deserialize<Topology>(Options) ?? throw new JsonException();
        if (!Report.Available || Report.Stale) return;
        if (Report.Zones == null || Report.Routes == null
            || Report.Zones.Any(zone => zone?.Nodes == null ||
                zone.Nodes.Any(node => string.IsNullOrEmpty(node?.Id) || node.Container == null))
            || Report.Routes.Any(route => string.IsNullOrEmpty(route?.FromId) || string.IsNullOrEmpty(route.ToId)))
            throw new JsonException();

        var degree = new Dictionary<string, int>();
        foreach (var route in Report.Routes)
        {
            degree[route.FromId] = degree.GetValueOrDefault(route.FromId) + 1;
            degree[route.ToId] = degree.GetValueOrDefault(route.ToId) + 1;
        }

        double x = 16, height = 0;
        var columns = new Dictionary<string, Zone>();
        foreach (var zone in Report.Zones)
            foreach (var node in zone.Nodes)
                columns[node.Id] = zone;
        double top = 16 + Report.Routes.Count(route =>
            !ReferenceEquals(columns.GetValueOrDefault(route.FromId), columns.GetValueOrDefault(route.ToId))) * 10;
        foreach (var zone in Report.Zones)
        {
            Headings.Add((new Point(x, top), zone.Name));
            double y = top + 36;
            int lanes = 0;
            foreach (var node in zone.Nodes)
            {
                Tiles[node.Id] = new Tile(new Rect(x, y, 210, 56), node);
                lanes += degree.GetValueOrDefault(node.Id);
                y += 74;
            }
            height = Math.Max(height, y);
            x += 258 + lanes * 10;
        }
        Extent = new Size(x, height);

        var used = new Dictionary<double, int>();
        double bridge = top;
        foreach (var route in Report.Routes)
        {
            if (!Tiles.TryGetValue(route.FromId, out var from) || !Tiles.TryGetValue(route.ToId, out var to))
                continue;
            Point a = new(from.Bounds.Right, from.Bounds.Center.Y - 6);
            Point b = new(to.Bounds.Right, to.Bounds.Center.Y + 6);
            double start = NextLane(a.X);
            Point[] points;
            if (a.X == b.X)
                points = [a, new(start, a.Y), new(start, b.Y), b];
            else
            {
                double end = NextLane(b.X);
                bridge -= 10;
                points = [a, new(start, a.Y), new(start, bridge), new(end, bridge), new(end, b.Y), b];
            }
            Links.Add(new Link(points, route, from.Node.Container, to.Node.Container));
        }

        // Отступы заданы в логических единицах до применения масштаба карты и DPI окна.
        double NextLane(double right)
        {
            int lane = used.GetValueOrDefault(right);
            used[right] = lane + 1;
            return right + 20 + lane * 10;
        }
    }

    /// <summary>Выбирает карточку или ближайшую линию в пределах допуска в координатах карты.</summary>
    internal object? Hit(Point point, double tolerance)
    {
        foreach (var tile in Tiles.Values)
            if (tile.Bounds.Contains(point)) return tile;

        Link? nearest = null;
        foreach (var link in Links)
        {
            for (int i = 1; i < link.Points.Length; i++)
            {
                var a = link.Points[i - 1];
                var b = link.Points[i];
                double dx = point.X - Math.Clamp(point.X, Math.Min(a.X, b.X), Math.Max(a.X, b.X));
                double dy = point.Y - Math.Clamp(point.Y, Math.Min(a.Y, b.Y), Math.Max(a.Y, b.Y));
                double distance = Math.Sqrt(dx * dx + dy * dy);
                if (distance > tolerance) continue;
                nearest = link;
                tolerance = distance;
            }
        }
        return nearest;
    }
}
