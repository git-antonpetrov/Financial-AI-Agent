using System.Text.Json;
using Avalonia;

namespace FinancialAdmin.Desktop;

/// <summary>Располагает сети по колонкам и прокладывает связи в промежутках между ними.</summary>
internal sealed class NetworkLayout
{
    /// <summary>Хранит серверное состояние интерфейса контейнера.</summary>
    internal sealed record Node(string Id, string Container, string State, string Health, bool Fault,
        string? LabelRu, string? LabelEn, string? Network, string? Service, bool Ingress, bool External, int? ExitCode);

    /// <summary>Объединяет интерфейсы одной сети в серверном порядке.</summary>
    internal sealed record Zone(string? Name, Node[] Nodes, bool? Internal, string[]? Subnets);

    /// <summary>Сохраняет направление, назначение и наблюдаемое число соединений.</summary>
    internal sealed record Route(string FromId, string ToId, int? Port, int Observed, bool Expected,
        string? Protocol, string? Ru, string? En, string? FromNetwork, string? ToNetwork, bool Documented, string? Tone);

    /// <summary>Читает только необходимые для отображения поля локальной топологии.</summary>
    internal sealed record Topology(bool Available, bool Stale, bool PartialTcp, string? TcpStatus,
        Zone[] Zones, Route[] Routes, bool CatalogAvailable, bool EnclaveActive, string? CapturedAt);

    /// <summary>Объединяет визуальные границы и данные для подсказки.</summary>
    internal sealed record Tile(Rect Bounds, Node Node);

    /// <summary>Хранит ломаную в координатах карты, общую для отрисовки и попадания.</summary>
    internal sealed record Link(Point[] Points, Route Route, string Source, string Target);

    /// <summary>Соединяет сетевые интерфейсы контейнера без утверждения о TCP-трафике.</summary>
    internal sealed record InterfaceLink(Point[] Points, string Container, string FromId, string ToId);

    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    internal Topology Report { get; }
    internal Dictionary<string, Tile> Tiles { get; } = new();
    internal List<Link> Links { get; } = [];
    internal List<(Zone Zone, Rect Box)> Regions { get; } = [];
    internal List<InterfaceLink> Interfaces { get; } = [];
    internal Size Extent { get; }

    private const double Column = 430;
    private const double SingleWidth = 376;
    private const double ContainerWidth = 327;
    private const double Header = 47;
    private const double CardHeight = 51;
    private const double CardStep = 76;

    /// <summary>Группирует узлы по ролям сетей и прокладывает связи в обход карточек.</summary>
    internal NetworkLayout(JsonElement report)
    {
        Report = report.Deserialize<Topology>(Options) ?? throw new JsonException();
        if (!Report.Available || Report.Stale) return;
        if (Report.Zones == null || Report.Routes == null
            || Report.Zones.Any(zone => zone?.Nodes == null ||
                zone.Nodes.Any(node => string.IsNullOrEmpty(node?.Id) || node.Container == null))
            || Report.Routes.Any(route => string.IsNullOrEmpty(route?.FromId) || string.IsNullOrEmpty(route.ToId)))
            throw new JsonException();

        var map = Report;
        var positions = new Dictionary<string, Rect>(StringComparer.Ordinal);
        var nodesById = new Dictionary<string, Node>(StringComparer.Ordinal);
        var byName = map.Zones.ToDictionary(zone => zone.Name ?? "_isolated", StringComparer.Ordinal);
        byName.Remove("_outside", out var external);
        var ingress = external?.Nodes.Where(node => node.Ingress).OrderBy(node => node.Service).ToArray() ?? [];
        var egress = external?.Nodes.Where(node => !node.Ingress).OrderBy(node => node.Service).ToArray() ?? [];
        int exteriorRows = Math.Max((ingress.Length + 1) / 2, (egress.Length + 1) / 2);
        double laneTop = exteriorRows == 0 ? 60 : 133 + (exteriorRows - 1) * 66;
        var bottoms = new[] { laneTop, laneTop, laneTop, laneTop };
        var regions = Regions;

        AddLane("edge_net", 0);
        AddLane("admin_net", 0);
        AddLane("agent_runtime_net", 1);
        AddLane("connectors_net", 1);
        AddLane("runtime_pg_net", 1);
        AddLane("vertex_net", 2);
        AddLane("rag_api_net", 3);
        AddLane("pki_net", 3);
        AddLane("_isolated", 0);

        if (byName.Remove("data_net", out var data))
        {
            double dataTop = Math.Max(bottoms[2], bottoms[3]);
            double bottom = AddZone(data, 24 + 2 * Column, dataTop, SingleWidth + Column, true);
            bottoms[2] = bottoms[3] = bottom;
        }
        foreach (var zone in byName.Values.OrderBy(zone => zone.Name, StringComparer.Ordinal))
        {
            int index = Array.IndexOf(bottoms, bottoms.Min());
            bottoms[index] = AddZone(zone, 24 + index * Column, bottoms[index], SingleWidth);
        }

        AddExterior(ingress, 24);
        AddExterior(egress, 24 + 2 * Column);
        double height = bottoms.Max() - 24;
        double width = Math.Max(2 * Column, Math.Max(
            regions.Select(region => region.Box.Right).DefaultIfEmpty().Max(),
            positions.Values.Select(box => box.Right).DefaultIfEmpty().Max()) + 36);
        var obstacles = positions.Values.ToArray();
        var routes = new MapRouting(obstacles, width, height, regions.Select(region => region.Box).ToArray());
        int lane = 0;

        foreach (var group in nodesById.Values.Where(node => !node.External && node.State == "running")
                     .GroupBy(node => node.Container, StringComparer.Ordinal))
        {
            var interfaces = group.OrderBy(node => AliasOrder(node.Network)).ToArray();
            for (int index = 1; index < interfaces.Length; index++)
            {
                var from = interfaces[index - 1];
                var to = interfaces[index];
                Interfaces.Add(new(routes.Route(positions[from.Id], positions[to.Id], lane++, false),
                    from.Container, from.Id, to.Id));
            }
        }

        foreach (var edge in map.Routes.OrderByDescending(route => route.Observed > 0))
        {
            if (!Tiles.TryGetValue(edge.FromId, out var from) || !Tiles.TryGetValue(edge.ToId, out var to)) continue;
            bool storage = edge.FromNetwork == "data_net" && edge.ToNetwork == "data_net";
            var path = routes.Route(from.Bounds, to.Bounds, lane++, storage);
            Links.Add(new Link(path, edge, from.Node.Container, to.Node.Container));
        }
        Extent = new Size(width, height);

        // Запоминает область попадания и сведения об интерфейсе.
        void RegisterNode(Node node, Rect rect)
        {
            if (!Tiles.TryAdd(node.Id, new Tile(rect, node))) throw new JsonException();
            positions[node.Id] = rect;
            nodesById[node.Id] = node;
        }

        // Располагает внешние узлы над сетями.
        void AddExterior(Node[] nodes, double left)
        {
            for (int i = 0; i < nodes.Length; i++)
            {
                bool single = nodes.Length == 1;
                double x = left + (single ? 22 : i % 2 * 193);
                RegisterNode(nodes[i], new(x, 20 + i / 2 * 66, single ? 287 : 185, CardHeight));
            }
        }

        // Добавляет сеть в заданный столбец.
        void AddLane(string name, int index)
        {
            if (byName.Remove(name, out var zone))
                bottoms[index] = AddZone(zone, 24 + index * Column, bottoms[index], SingleWidth);
        }

        // Выделяет место для узлов сети и полос маршрутов.
        double AddZone(Zone zone, double left, double top, double width, bool twoRanks = false)
        {
            Node[] sources = twoRanks
                ? zone.Nodes.Where(node => map.Routes.Any(edge => edge.FromId == node.Id)).ToArray()
                : zone.Nodes;
            Node[] targets = twoRanks ? zone.Nodes.Except(sources).ToArray() : [];
            double height = Header + Math.Max(1, Math.Max(sources.Length, targets.Length)) * CardStep + 3;
            var rect = new Rect(left, top, width, height);
            regions.Add((zone, rect));
            for (int i = 0; i < sources.Length; i++)
            {
                double stagger = twoRanks ? 0 : i % 2 * 12;
                double y = top + Header + i * CardStep + (twoRanks && targets.Length > sources.Length ? 22 : 0);
                RegisterNode(sources[i], new(left + 20 + stagger, y, ContainerWidth, CardHeight));
            }
            for (int i = 0; i < targets.Length; i++)
                RegisterNode(targets[i], new(rect.Right - ContainerWidth - 20, top + Header + i * CardStep, ContainerWidth, CardHeight));
            return rect.Bottom + 75;
        }
    }

    // Соединяет интерфейсы без стрелок в порядке от границы к внутренним сервисам.
    private static int AliasOrder(string? network) => network switch
    {
        "edge_net" => 0, "admin_net" => 1, "agent_runtime_net" => 2, "connectors_net" => 3,
        "rag_api_net" => 4, "runtime_pg_net" => 4, "vertex_net" => 5, "data_net" => 6, _ => 7
    };

    /// <summary>Выбирает карточку или ближайшую линию в пределах допуска в координатах карты.</summary>
    internal object? Hit(Point point, double tolerance, bool observedOnly = false)
    {
        foreach (var tile in Tiles.Values)
            if (tile.Bounds.Contains(point)) return tile;

        object? nearest = null;
        // При равном расстоянии побеждает последний нарисованный сегмент.
        foreach (var item in Interfaces) Consider(item, item.Points);
        for (int index = Links.Count - 1; index >= 0; index--)
        {
            var link = Links[index];
            if (observedOnly && link.Route.Observed == 0) continue;
            Consider(link, link.Points);
        }
        return nearest;

        // Сравнивает расстояния до ортогональных отрезков линии.
        void Consider(object target, Point[] points)
        {
            for (int i = 1; i < points.Length; i++)
            {
                var a = points[i - 1];
                var b = points[i];
                double dx = point.X - Math.Clamp(point.X, Math.Min(a.X, b.X), Math.Max(a.X, b.X));
                double dy = point.Y - Math.Clamp(point.Y, Math.Min(a.Y, b.Y), Math.Max(a.Y, b.Y));
                double distance = Math.Sqrt(dx * dx + dy * dy);
                if (distance > tolerance) continue;
                nearest = target;
                tolerance = distance;
            }
        }
    }
}

/// <summary>Разводит ортогональные связи по промежуткам, учитывая карточки и занятые полосы.</summary>
internal sealed class MapRouting(Rect[] obstacles, double width, double height, Rect[] frames)
{
    private enum Side { Left, Right, Top, Bottom }

    private readonly List<(Point A, Point B)> occupied = [];

    /// <summary>Выбирает короткий маршрут, не перекрывающий подписи и уже занятые полосы.</summary>
    public Point[] Route(Rect source, Rect target, int lane, bool preferMiddle)
    {
        double spread = (lane % 7 - 3) * 4;
        double clearance = 16 + lane % 9 * 3;
        Point[]? best = null;
        double score = double.PositiveInfinity;
        var blockers = obstacles.Where(box => box != source && box != target).ToArray();
        var xGuides = blockers.SelectMany(rect => new[] { rect.Left - 13, rect.Right + 13 })
            .Concat(frames.SelectMany(rect => new[] { rect.Left - 22, rect.Right + 22 })).Distinct().ToArray();
        var yGuides = blockers.SelectMany(rect => new[] { rect.Top - 13, rect.Bottom + 13 })
            .Concat(frames.SelectMany(rect => new[] { rect.Top - 22, rect.Bottom + 22 })).Distinct().ToArray();

        foreach (Side from in Enum.GetValues<Side>())
        foreach (Side to in Enum.GetValues<Side>())
        {
            if (source == target && from == to) continue;
            Point start = Port(source, from, spread);
            Point tip = Port(target, to, -spread);
            double facingGap = FacingGap(source, from, target, to);
            double edgeClearance = facingGap > 0 ? Math.Min(clearance, facingGap / 2) : clearance;
            Point a = start + Direction(from) * edgeClearance;
            Point b = tip + Direction(to) * edgeClearance;
            double bias = preferMiddle && (from != Side.Right || to != Side.Left) ? 105 : 0;

            if (facingGap > 0)
            {
                if (from is Side.Bottom or Side.Top)
                {
                    double minX = Math.Max(source.Left, target.Left) + 16;
                    double maxX = Math.Min(source.Right, target.Right) - 16;
                    if (minX <= maxX)
                    {
                        double x = Math.Clamp((minX + maxX) / 2 + spread * 2, minX, maxX);
                        Offer([new(x, start.Y), new(x, tip.Y)], bias);
                    }
                }
                else
                {
                    double minY = Math.Max(source.Top, target.Top) + 12;
                    double maxY = Math.Min(source.Bottom, target.Bottom) - 12;
                    if (minY <= maxY)
                    {
                        double y = Math.Clamp((minY + maxY) / 2 + spread, minY, maxY);
                        Offer([new(start.X, y), new(tip.X, y)], bias);
                    }
                }
            }

            Offer([start, a, new(a.X, b.Y), b, tip], bias);
            Offer([start, a, new(b.X, a.Y), b, tip], bias);
            foreach (double x in CandidateLanes(a.X, b.X, width, spread,
                         xGuides))
                Offer([start, a, new(x, a.Y), new(x, b.Y), b, tip], bias);
            foreach (double y in CandidateLanes(a.Y, b.Y, height, spread,
                         yGuides))
                Offer([start, a, new(a.X, y), new(b.X, y), b, tip], bias);
        }

        best ??= [Port(source, Side.Right, spread), Port(target, Side.Left, -spread)];
        for (int index = 1; index < best.Length; index++)
            occupied.Add((best[index - 1], best[index]));
        return best;

        void Offer(Point[] route, double bias)
        {
            var segments = route.Where((point, index) => index == 0 || point != route[index - 1]).ToArray();
            for (int index = 2; index < segments.Length; index++)
            {
                Vector before = (Vector)(segments[index - 1] - segments[index - 2]);
                Vector after = (Vector)(segments[index] - segments[index - 1]);
                if (before.X * after.Y - before.Y * after.X == 0 && before.X * after.X + before.Y * after.Y < 0) return;
            }
            double cost = bias;
            for (int index = 1; index < route.Length; index++)
            {
                Point p = route[index - 1];
                Point q = route[index];
                if (p == q) continue;
                cost += ((Vector)(p - q)).Length + 12;
                if (index > 1 && Cuts(p, q, source) || index < route.Length - 1 && Cuts(p, q, target))
                    cost += 22000;
                foreach (var box in blockers)
                    if (Cuts(p, q, box)) cost += 21000;
                foreach (var frame in frames) cost += FrameProximity(p, q, frame);
                foreach (var existing in occupied.TakeLast(180))
                    cost += Congestion(p, q, existing.A, existing.B);
                if (cost >= score) return;
            }
            score = cost;
            best = segments;
        }
    }

    /// <summary>Предлагает оси между узлами и вдоль свободных рёбер карточек.</summary>
    private static IEnumerable<double> CandidateLanes(double a, double b, double limit, double spread, IEnumerable<double> boundaries) =>
        boundaries.Append((a + b) / 2 + spread).Append(10 + Math.Abs(spread)).Append(limit - 10 - Math.Abs(spread))
            .Where(value => value > 4 && value < limit - 4).Distinct();

    /// <summary>Смещает начало и конец стрелки по грани, не заходя в скруглённые углы.</summary>
    private static Point Port(Rect box, Side side, double shift) => side switch
    {
        Side.Left => new(box.Left, box.Top + box.Height / 2 + shift),
        Side.Right => new(box.Right, box.Top + box.Height / 2 + shift),
        Side.Top => new(box.Left + box.Width / 2 + shift * 2, box.Top),
        _ => new(box.Left + box.Width / 2 + shift * 2, box.Bottom)
    };

    /// <summary>Возвращает положительный зазор между встречными гранями двух карточек или ноль.</summary>
    private static double FacingGap(Rect source, Side from, Rect target, Side to) => (from, to) switch
    {
        (Side.Bottom, Side.Top) when target.Top > source.Bottom => target.Top - source.Bottom,
        (Side.Top, Side.Bottom) when source.Top > target.Bottom => source.Top - target.Bottom,
        (Side.Right, Side.Left) when target.Left > source.Right => target.Left - source.Right,
        (Side.Left, Side.Right) when source.Left > target.Right => source.Left - target.Right,
        _ => 0
    };

    /// <summary>Указывает направление от границы карточки наружу.</summary>
    private static Vector Direction(Side side) => side switch
    {
        Side.Left => new(-1, 0), Side.Right => new(1, 0), Side.Top => new(0, -1), _ => new(0, 1)
    };

    /// <summary>Проверяет, пересекает ли сегмент внутреннюю область карточки.</summary>
    private static bool Cuts(Point a, Point b, Rect box) => a.X == b.X
        ? a.X > box.Left && a.X < box.Right && Overlap(a.Y, b.Y, box.Top, box.Bottom) > 0
        : a.Y > box.Top && a.Y < box.Bottom && Overlap(a.X, b.X, box.Left, box.Right) > 0;

    /// <summary>Отводит длинные параллельные линии от рамки, не препятствуя её пересечению.</summary>
    private static double FrameProximity(Point a, Point b, Rect frame)
    {
        const double clearance = 17;
        bool vertical = a.X == b.X;
        double distance = vertical
            ? Math.Min(Math.Abs(a.X - frame.Left), Math.Abs(a.X - frame.Right))
            : Math.Min(Math.Abs(a.Y - frame.Top), Math.Abs(a.Y - frame.Bottom));
        if (distance >= clearance) return 0;
        double shared = vertical ? Overlap(a.Y, b.Y, frame.Top, frame.Bottom)
            : Overlap(a.X, b.X, frame.Left, frame.Right);
        return shared * 3.5 * (1 - distance / clearance);
    }

    /// <summary>Сильнее штрафует наложение линий, чем одно читаемое пересечение.</summary>
    private static double Congestion(Point a, Point b, Point c, Point d)
    {
        bool vertical = a.X == b.X;
        if (vertical == (c.X == d.X))
        {
            double distance = vertical ? Math.Abs(a.X - c.X) : Math.Abs(a.Y - c.Y);
            if (distance >= 8) return 0;
            double length = vertical ? Overlap(a.Y, b.Y, c.Y, d.Y) : Overlap(a.X, b.X, c.X, d.X);
            return length * (distance < 2 ? 1.7 : .65);
        }

        if (vertical) (a, b, c, d) = (c, d, a, b);
        return c.X > Math.Min(a.X, b.X) && c.X < Math.Max(a.X, b.X)
            && a.Y > Math.Min(c.Y, d.Y) && a.Y < Math.Max(c.Y, d.Y) ? 19 : 0;
    }

    /// <summary>Считает длину общей части двух отрезков на одной оси.</summary>
    private static double Overlap(double a, double b, double c, double d) =>
        Math.Max(0, Math.Min(Math.Max(a, b), Math.Max(c, d)) - Math.Max(Math.Min(a, b), Math.Min(c, d)));
}
