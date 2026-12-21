using System.Windows.Shapes;
using Path = System.Windows.Shapes.Path;

namespace FinancialAdmin;

public sealed partial class MainWindow
{
    private const double Column = 430;
    private const double SingleWidth = 376;
    private const double ContainerWidth = 327;
    private const double Header = 47;
    private const double CardHeight = 51;
    private const double CardStep = 76;
    private static readonly Brush EnclaveInk = new SolidColorBrush(Color.FromRgb(180, 168, 225));
    private static readonly Brush AliasInk = new SolidColorBrush(Color.FromRgb(112, 144, 153));

    /// <summary>Группирует готовую топологию по ролям: вход, ядро, выход и хранилища.</summary>
    private Canvas DrawNetworkMap(MapTopology map)
    {
        bool enclave = map.EnclaveActive;
        var canvas = new Canvas { Width = 4 * Column + 4, Background = Ink("Bg"), SnapsToDevicePixels = true };
        var positions = new Dictionary<string, Rect>(StringComparer.Ordinal);
        var nodesById = new Dictionary<string, MapNode>(StringComparer.Ordinal);
        var byName = map.Zones.ToDictionary(zone => zone.Name ?? "_isolated", StringComparer.Ordinal);
        byName.Remove(OutsideNetwork, out var external);
        var ingress = external?.Nodes.Where(node => node.Ingress).OrderBy(node => node.Service).ToArray() ?? [];
        var egress = external?.Nodes.Where(node => !node.Ingress).OrderBy(node => node.Service).ToArray() ?? [];
        int exteriorRows = Math.Max((ingress.Length + 1) / 2, (egress.Length + 1) / 2);
        double laneTop = exteriorRows == 0 ? 60 : 133 + (exteriorRows - 1) * 66;
        var bottoms = new[] { laneTop, laneTop, laneTop, laneTop };
        var regions = new List<(MapZone Zone, Rect Box)>();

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
        foreach (var (zone, box) in regions) DrawZone(canvas, zone, box, enclave);
        AddExterior(ingress, 24);
        AddExterior(egress, 24 + 2 * Column);
        canvas.Height = bottoms.Max() - 24;
        canvas.Width = Math.Max(2 * Column, Math.Max(
            regions.Select(region => region.Box.Right).DefaultIfEmpty().Max(),
            positions.Values.Select(box => box.Right).DefaultIfEmpty().Max()) + 36);
        var obstacles = positions.Values.ToArray();
        var routes = new MapRouting(obstacles, canvas.Width, canvas.Height, regions.Select(region => region.Box).ToArray());
        int lane = 0;

        foreach (var group in nodesById.Values.Where(node => !node.External && node.State == "running")
                     .GroupBy(node => node.Container, StringComparer.Ordinal))
        {
            var interfaces = group.OrderBy(node => AliasOrder(node.Network)).ToArray();
            for (int index = 1; index < interfaces.Length; index++)
            {
                var from = interfaces[index - 1];
                var to = interfaces[index];
                DrawLine(canvas, null,
                    routes.Route(positions[from.Id], positions[to.Id], lane++, false),
                    T("Интерфейсы одного контейнера: ", "Interfaces of the same container: ") + from.Container,
                    map.CatalogAvailable);
            }
        }

        var routed = map.Routes.OrderByDescending(route => route.Observed > 0)
            .Where(edge => positions.ContainsKey(edge.FromId) && positions.ContainsKey(edge.ToId))
            .Select(edge =>
            {
                bool storage = edge.FromNetwork == "data_net" && edge.ToNetwork == "data_net";
                return (Edge: edge, Points: routes.Route(positions[edge.FromId], positions[edge.ToId], lane++, storage));
            }).ToArray();
        foreach (var (edge, points) in routed.Reverse()) DrawLine(canvas, edge, points, RouteDetail(edge), map.CatalogAvailable);
        foreach (var (id, box) in positions) DrawNode(canvas, nodesById[id], box, enclave);
        return canvas;

        void RegisterNode(MapNode node, Rect rect)
        {
            positions[node.Id] = rect;
            nodesById[node.Id] = node;
        }

        void AddExterior(MapNode[] nodes, double left)
        {
            for (int i = 0; i < nodes.Length; i++)
            {
                bool single = nodes.Length == 1;
                double x = left + (single ? 22 : i % 2 * 193);
                RegisterNode(nodes[i], new(x, 20 + i / 2 * 66, single ? 287 : 185, CardHeight));
            }
        }

        void AddLane(string name, int index)
        {
            if (byName.Remove(name, out var zone))
                bottoms[index] = AddZone(zone, 24 + index * Column, bottoms[index], SingleWidth);
        }

        double AddZone(MapZone zone, double left, double top, double width, bool twoRanks = false)
        {
            MapNode[] sources = twoRanks
                ? zone.Nodes.Where(node => map.Routes.Any(edge => edge.FromId == node.Id)).ToArray()
                : zone.Nodes;
            MapNode[] targets = twoRanks ? zone.Nodes.Except(sources).ToArray() : [];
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

    /// <summary>Соединяет интерфейсы без стрелок в порядке от границы к внутренним сервисам.</summary>
    private static int AliasOrder(string? network) => network switch
    {
        "edge_net" => 0, "admin_net" => 1, "agent_runtime_net" => 2, "connectors_net" => 3,
        "rag_api_net" => 4, "runtime_pg_net" => 4, "vertex_net" => 5, "data_net" => 6, _ => 7
    };

    /// <summary>Выносит название и статус над рамкой сетевой зоны.</summary>
    private void DrawZone(Canvas canvas, MapZone zone, Rect box, bool enclave)
    {
        Brush tone = zone.Name switch
        {
            "agent_runtime_net" or "runtime_pg_net" when enclave => EnclaveInk,
            "edge_net" or "vertex_net" => AliasInk,
            _ => Ink("Line")
        };
        var frame = new Border
        {
            Width = box.Width, Height = box.Height, BorderBrush = tone, BorderThickness = new Thickness(1),
            Background = Ink("Panel"), CornerRadius = new CornerRadius(12)
        };
        Place(canvas, frame, box.TopLeft);
        string title = zone.Name ?? T("Контейнеры без IP-сети", "Containers without an IP network");
        string status = zone.Name switch
        {
            "edge_net" => T("ВХОД", "INGRESS"),
            "vertex_net" => T("ВЫХОД", "EGRESS"),
            "agent_runtime_net" or "runtime_pg_net" when enclave => T("ВНУТРЕННЯЯ · ЯДРО", "INTERNAL · RUNTIME"),
            _ when zone.Internal == true => T("ВНУТРЕННЯЯ", "INTERNAL"),
            _ when zone.Internal == false => T("МОСТ", "BRIDGE"),
            _ => T("ИЗОЛЯЦИЯ", "ISOLATED")
        };
        var heading = new DockPanel { LastChildFill = false, Width = box.Width - 3 };
        heading.Children.Add(MapLabel(title, box.Width - 160, 16, true));
        var badge = LabelText(status, 10, "Muted", true);
        badge.Foreground = tone == Ink("Line") ? Ink("Muted") : tone;
        badge.VerticalAlignment = VerticalAlignment.Center;
        DockPanel.SetDock(badge, Dock.Right);
        heading.Children.Add(badge);
        Place(canvas, heading, new(box.Left + 1, box.Top - 28));
        if (zone.Subnets.Length > 0)
            Place(canvas, MapLabel(string.Join("  ·  ", zone.Subnets), box.Width - 34, 12, false),
                new(box.Left + 20, box.Top + 12));
        if (zone.Nodes.Length == 0)
            Place(canvas, LabelText(T("Нет контейнеров в снимке", "No containers in snapshot"), 13, "Muted"),
                new(box.Left + 20, box.Top + Header));
    }

    /// <summary>Показывает имя и статус контейнера справа вверху, выделяя только контейнер ядра.</summary>
    private void DrawNode(Canvas canvas, MapNode node, Rect box, bool enclave)
    {
        bool runtime = enclave && node.Service == "agent-runtime";
        bool issuer = node.Network == "pki_net" && node.Service == "root-ca";
        var body = new Grid();
        body.ColumnDefinitions.Add(new ColumnDefinition());
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        string title = node.External ? T(node.LabelRu ?? node.Service, node.LabelEn ?? node.Service)
            : node.Service;
        var names = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        var name = LabelText(title, 14, "Text", true);
        name.TextWrapping = TextWrapping.NoWrap;
        name.TextTrimming = TextTrimming.CharacterEllipsis;
        names.Children.Add(name);
        if (runtime || issuer || !node.External && node.Container != node.Service)
        {
            string detail = runtime ? T("Анклав · Gramine Direct", "Enclave · Gramine Direct")
                : issuer ? T("Выпуск сертификатов", "Certificate issuance")
                : node.Container;
            var subtitle = LabelText(detail, 11, "Muted");
            subtitle.TextWrapping = TextWrapping.NoWrap;
            subtitle.TextTrimming = TextTrimming.CharacterEllipsis;
            if (runtime) subtitle.Foreground = EnclaveInk;
            names.Children.Add(subtitle);
        }
        body.Children.Add(names);
        if (node.External)
        {
            names.HorizontalAlignment = HorizontalAlignment.Center;
            name.TextAlignment = TextAlignment.Center;
        }
        else
        {
            var status = issuer && node.State == "missing" ? Badge(T("Нет в снимке", "Not in snapshot"))
                : issuer && node is { State: "exited", ExitCode: 0 }
                    ? Badge(T("Не запущен", "Stopped"))
                    : StateBadge(node.State, node.Health, node.ExitCode, node.Fault);
            status.VerticalAlignment = VerticalAlignment.Center;
            status.HorizontalAlignment = HorizontalAlignment.Right;
            status.Margin = new Thickness(8, 0, 0, 0);
            Grid.SetColumn(status, 1);
            body.Children.Add(status);
        }
        var card = new Border
        {
            Child = body, Width = box.Width, Height = box.Height, Padding = node.External ? new Thickness(10, 5, 10, 5) : new Thickness(11, 5, 9, 5),
            Background = Ink(node.External ? "Panel" : "Surface"),
            BorderBrush = runtime ? EnclaveInk : node.External ? AliasInk : Ink("Line"),
            BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(7),
            ToolTip = node.External ? null : node.Network is null ? node.Container : node.Container + "  ·  " + node.Network
        };
        card.MouseEnter += (_, _) => HighlightRoutes(canvas, node.Container);
        card.MouseLeave += (_, _) => HighlightRoutes(canvas, null);
        Place(canvas, card, box.TopLeft);
    }

    /// <summary>Рисует независимые пути наблюдений, справочных каналов и общих интерфейсов.</summary>
    private static void DrawLine(Canvas canvas, MapRoute? edge, Point[] points, string detail, bool catalogAvailable)
    {
        Point tip = points[^1];
        Vector forward = tip - points[^2];
        if (forward.Length < 1) return;
        forward.Normalize();
        Point tail = tip - forward * 8;
        var figure = new PathFigure { StartPoint = points[0], IsClosed = false };
        figure.Segments.Add(new PolyLineSegment(edge is null ? points.Skip(1) : points.Skip(1).SkipLast(1).Append(tail), true));
        var geometry = new PathGeometry([figure]);
        var hit = new Path { Data = geometry, Stroke = Brushes.Transparent, StrokeThickness = 11, ToolTip = detail, Tag = edge };
        var line = new Path
        {
            Data = geometry, Stroke = edge is null ? AliasInk : Ink(RouteTone(edge, catalogAvailable)),
            StrokeThickness = edge is { Observed: > 0 } ? 2.2 : 1.45,
            StrokeLineJoin = PenLineJoin.Round, IsHitTestVisible = false, Tag = edge,
            Opacity = edge is null ? .55 : 1
        };
        if (edge is null) line.StrokeDashArray = [1, 4];
        else if (edge.Observed == 0) line.StrokeDashArray = [5, 3];
        if (edge is not null)
            System.Windows.Automation.AutomationProperties.SetName(line, edge.FromContainer + " → " + edge.ToContainer);
        hit.MouseEnter += (_, _) => { line.StrokeThickness += 1.4; line.Opacity = 1; };
        hit.MouseLeave += (_, _) =>
        {
            line.StrokeThickness = edge is { Observed: > 0 } ? 2.2 : 1.45;
            line.Opacity = edge is null ? .55 : 1;
        };
        canvas.Children.Add(hit);
        canvas.Children.Add(line);
        if (edge is null) return;
        var wing = new Vector(-forward.Y, forward.X) * 4;
        canvas.Children.Add(new Polygon { Fill = line.Stroke, IsHitTestVisible = false, Tag = edge,
            Points = [tip, tail + wing, tail - wing] });
    }

    /// <summary>Выделяет все связанные интерфейсы и стрелки при наведении на контейнер.</summary>
    private static void HighlightRoutes(Canvas canvas, string? container)
    {
        foreach (var shape in canvas.Children.OfType<Shape>())
        {
            if (shape.IsHitTestVisible || shape.Tag is not MapRoute route) continue;
            bool related = container is null || route.FromContainer == container || route.ToContainer == container;
            shape.Opacity = related ? 1 : .18;
        }
    }

    /// <summary>Удерживает заголовки в пределах отведённой ширины.</summary>
    private static TextBlock MapLabel(string title, double width, int size, bool bold)
    {
        var label = LabelText(title, size, bold ? "Text" : "Muted", bold);
        label.MaxWidth = width;
        label.TextWrapping = TextWrapping.NoWrap;
        label.TextTrimming = TextTrimming.CharacterEllipsis;
        label.ToolTip = title;
        return label;
    }

    /// <summary>Размещает элемент по координатам единого полотна.</summary>
    private static void Place(Canvas canvas, FrameworkElement element, Point at)
    {
        Canvas.SetLeft(element, at.X);
        Canvas.SetTop(element, at.Y);
        canvas.Children.Add(element);
    }
}
