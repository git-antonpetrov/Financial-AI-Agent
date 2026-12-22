using System.Globalization;
using System.Text.Json;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using static FinancialAdmin.Desktop.NetworkLayout;

namespace FinancialAdmin.Desktop;

/// <summary>Отображает интерактивную топологию Docker в логических координатах Avalonia.</summary>
internal sealed partial class NetworkView : UserControl
{
    private NetworkLayout? layout;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(30) };
    private double MapTop => Toolbar.Bounds.Height + 12;
    private bool Filtered => ObservedOnly.IsChecked == true;
    private bool english;
    private DesktopText Labels => DesktopText.For(english);
    private Point? drag;
    private Point? origin;
    private object? selected;
    private IEnumerable<object> Targets => layout is null || NodeCount == 0 ? [] : layout.Report.Zones
        .SelectMany(zone => zone.Nodes).Select(node => layout.Tiles[node.Id]).Cast<object>()
        .Concat(layout.Links.Where(VisibleLink)).Concat(layout.Interfaces);
    internal string? Details => Selection.Text;
    private object? hover;
    private bool autoFit = true;
    internal int NodeCount => layout?.Tiles.Count ?? 0;
    internal int VisibleRouteCount => layout?.Links.Count(VisibleLink) ?? 0;
    internal int RouteCount => layout?.Links.Count ?? 0;
    internal double Zoom { get; private set; } = 1;
    internal Vector Offset { get; private set; }

    /// <summary>Включает получение фокуса и ограничивает отрисовку областью карты.</summary>
    public NetworkView()
    {
        InitializeComponent();
        Focusable = true;
        ClipToBounds = true;
        ActualSize.Click += (_, _) => ScaleAt(new Point(Bounds.Width / 2, (MapTop + Bounds.Height) / 2), 0, 1);
        FitMap.Click += (_, _) => Fit();
        RefreshMap.Click += async (_, _) =>
        {
            if (DataContext is NetworkMapViewModel model) await model.RefreshAsync();
        };
        ObservedOnly.IsCheckedChanged += (_, _) =>
        {
            SetHover(null);
            if (selected is Link link && !VisibleLink(link)) Select(null);
            InvalidateVisual();
        };
        timer.Tick += async (_, _) =>
        {
            if (DataContext is NetworkMapViewModel model) await model.LoadAsync(false);
        };
        Loaded += (_, _) => timer.Start();
        Unloaded += (_, _) => timer.Stop();
        Toolbar.SizeChanged += (_, _) => { if (autoFit) Fit(); };
        SetLanguage(false);
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
        SizeChanged += (_, _) => { if (autoFit) Fit(); };
    }

    /// <summary>Выбирает язык подсказок и подписи для экранного диктора.</summary>
    internal void SetLanguage(bool english)
    {
        this.english = english;
        Title.Text = T("Сети и связи", "Networks and links");
        Subtitle.Text = T("Стрелки показывают связи Docker, сети сгруппированы по назначению.", "Arrows show Docker links. Networks are grouped by purpose.");
        RefreshMap.Content = T("Обновить", "Refresh");
        FitMap.Content = T("Обзор", "Overview");
        ObservedOnly.Content = T("Только замеченные", "Observed only");
        Observed.Text = T("━━  TCP замечено", "━━  TCP observed");
        Unexpected.Text = T("━━  TCP вне схемы", "━━  TCP not in documentation");
        ToolTip.SetTip(ActualSize, T("Исходный масштаб", "Actual size"));
        ToolTip.SetTip(FitMap, Labels.MapHelp);
        AutomationProperties.SetName(this, Labels.MapName);
        UpdateLegend();
        SetHover(null);
        InvalidateVisual();
    }

    /// <summary>Обновляет отчёт без сброса заданной пользователем позиции.</summary>
    internal void UpdateReport(JsonElement report)
    {
        layout = new NetworkLayout(report);
        UpdateLegend();
        Select(selected switch
        {
            Tile tile => layout.Tiles.GetValueOrDefault(tile.Node.Id),
            InterfaceLink bridge => layout.Interfaces.FirstOrDefault(item => item.Container == bridge.Container
                && item.FromId == bridge.FromId && item.ToId == bridge.ToId),
            Link link => layout.Links.FirstOrDefault(item => VisibleLink(item) && item.Route.FromId == link.Route.FromId
                && item.Route.ToId == link.Route.ToId && item.Route.Port == link.Route.Port),
            _ => null
        });
        SetHover(null);
        if (autoFit) Fit();
        InvalidateVisual();
    }

    /// <summary>Забывает снимок, подсказку и пользовательское положение при выходе.</summary>
    internal void Clear()
    {
        Select(null);
        layout = null;
        timer.Stop();
        ObservedOnly.IsChecked = false;
        UpdateLegend();
        drag = null;
        SetHover(null);
        Zoom = 1;
        Offset = default;
        autoFit = true;
        InvalidateVisual();
    }

    /// <summary>Вписывает все сети в видимую область под строкой состояния.</summary>
    private void Fit()
    {
        autoFit = true;
        if (layout is null || NodeCount == 0 || Bounds.Width <= 0 || Bounds.Height <= MapTop) return;
        Zoom = Math.Min(1, Math.Min(Bounds.Width / layout.Extent.Width, (Bounds.Height - MapTop) / layout.Extent.Height));
        Offset = new Vector((Bounds.Width - layout.Extent.Width * Zoom) / 2, MapTop);
        SetHover(null);
        InvalidateVisual();
    }

    /// <summary>Возвращает точку карты под указателем в логических единицах до масштабирования.</summary>
    internal Point World(Point point) => new((point.X - Offset.X) / Zoom, (point.Y - Offset.Y) / Zoom);

    /// <summary>Сохраняет точку карты под курсором при увеличении и уменьшении.</summary>
    private void ScaleAt(Point anchor, double steps, double? absolute = null)
    {
        var point = World(anchor);
        Zoom = Math.Clamp(absolute ?? Zoom * Math.Pow(1.2, steps), Math.Min(Zoom, 0.05), 5);
        Offset = new Vector(anchor.X - point.X * Zoom, anchor.Y - point.Y * Zoom);
        autoFit = false;
        SetHover(null);
        InvalidateVisual();
    }

    /// <summary>Передвигает карту вместе с указателем.</summary>
    private void Pan(Vector delta)
    {
        Offset += delta;
        autoFit = false;
        SetHover(null);
        InvalidateVisual();
    }

    /// <summary>Масштабирует карту колесом в точке события.</summary>
    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        base.OnPointerWheelChanged(e);
        if (e.GetPosition(this).Y < MapTop) return;
        ScaleAt(e.GetPosition(this), e.Delta.Y);
        e.Handled = true;
    }

    /// <summary>Начинает перетаскивание или возвращает обзор двойным нажатием.</summary>
    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (e.GetPosition(this).Y < MapTop || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        Focus();
        if (e.ClickCount == 2) Fit();
        else
        {
            origin = drag = e.GetPosition(this);
            e.Pointer.Capture(this);
        }
        e.Handled = true;
    }

    /// <summary>Освобождает указатель после панорамирования.</summary>
    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var point = e.GetPosition(this);
        if (drag != null && origin is { } start && ((Vector)(point - start)).Length < 4)
            Select(point.Y < MapTop ? null : layout?.Hit(World(point), 5 / Zoom, Filtered));
        if (drag is not null) e.Pointer.Capture(null);
        drag = null;
    }

    /// <summary>Прерывает панорамирование при перехвате указателя другим окном.</summary>
    protected override void OnPointerCaptureLost(PointerCaptureLostEventArgs e)
    {
        base.OnPointerCaptureLost(e);
        drag = null;
    }

    /// <summary>Снимает подсветку при уходе с карты.</summary>
    protected override void OnPointerExited(PointerEventArgs e)
    {
        base.OnPointerExited(e);
        SetHover(null);
    }

    /// <summary>Отличает перетаскивание от наведения на узел или маршрут.</summary>
    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var point = e.GetPosition(this);
        if (drag is { } last)
        {
            Pan(point - last);
            drag = point;
        }
        else SetHover(point.Y < MapTop ? null : layout?.Hit(World(point), 5 / Zoom, Filtered));
    }

    /// <summary>Поддерживает обзор, масштаб и навигацию с клавиатуры.</summary>
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Source != this) return;
        var center = new Point(Bounds.Width / 2, Bounds.Height / 2);
        switch (e.Key)
        {
            case Key.Escape: Select(null); break;
            case Key.Enter:
                Select(Targets.SkipWhile(target => !ReferenceEquals(target, selected)).Skip(1).FirstOrDefault()
                    ?? Targets.FirstOrDefault());
                break;
            case Key.Home: Fit(); break;
            case Key.OemPlus or Key.Add: ScaleAt(center, 1); break;
            case Key.OemMinus or Key.Subtract: ScaleAt(center, -1); break;
            case Key.Left: Pan(new Vector(40, 0)); break;
            case Key.Right: Pan(new Vector(-40, 0)); break;
            case Key.Up: Pan(new Vector(0, 40)); break;
            case Key.Down: Pan(new Vector(0, -40)); break;
            default: return;
        }
        e.Handled = true;
    }

    /// <summary>Подставляет локализованное имя внешнего узла при наличии.</summary>
    private string NameOf(Node node) => (english ? node.LabelEn : node.LabelRu) ?? node.Container;

    /// <summary>Синхронизирует подсветку и системную подсказку с ближайшим элементом.</summary>
    private void SetHover(object? value)
    {
        if (ReferenceEquals(value, hover)) return;
        hover = value;
        ToolTip.SetTip(this, Describe(value));
        InvalidateVisual();
    }

    /// <summary>Удерживает подробности выбора при уходе указателя и изменении масштаба.</summary>
    private void Select(object? target)
    {
        selected = target;
        Selection.Text = Describe(target);
        SelectionPanel.IsVisible = target != null;
        InvalidateVisual();
    }

    /// <summary>Выбирает подпись на языке интерфейса.</summary>
    private string T(string ru, string en) => english ? en : ru;

    /// <summary>Применяет один фильтр к отрисовке, клавиатуре и выбору.</summary>
    private bool VisibleLink(Link link) => !Filtered || link.Route.Observed > 0;

    /// <summary>Различает недоступность наблюдения и отсутствие измеренных связей.</summary>
    private void UpdateLegend()
    {
        var report = layout?.Report;
        bool catalog = report?.CatalogAvailable == true;
        UnexpectedBadge.IsVisible = catalog;
        Documented.Text = catalog ? T("┄┄  По документации", "┄┄  Documented")
            : T("Справочник недоступен", "Catalog unavailable");
        Stamp.Text = DateTimeOffset.TryParse(report?.CapturedAt, out var stamp)
            ? T("Снимок хоста", "Host snapshot") + $"  ·  {stamp.LocalDateTime:g}" : "";
        Notice.Text = report switch
        {
            null => "",
            { Available: false } => Labels.NoReport,
            { Stale: true } => Labels.StaleReport,
            _ when NodeCount == 0 => Labels.NoContainers,
            { TcpStatus: "unavailable" } => Labels.TcpUnavailable,
            { PartialTcp: true } => Labels.TcpPartial,
            _ when !report.Routes.Any(route => route.Observed > 0) =>
                T("В этом замере внутренних связей не обнаружено", "No internal links observed"),
            _ => ""
        };
        Notice.IsVisible = !string.IsNullOrEmpty(Notice.Text);
    }

    /// <summary>Показывает наблюдения отдельно от описания защищённого канала.</summary>
    private string? Describe(object? value)
    {
        if (value is Tile tile)
            return $"{NameOf(tile.Node)}  {tile.Node.Network}\n{tile.Node.State} · {tile.Node.Health}";
        if (value is InterfaceLink bridge)
            return T("Интерфейсы одного контейнера: ", "Interfaces of the same container: ") + bridge.Container;
        if (value is not Link edge) return null;
        var route = edge.Route;
        string basis = route.Observed > 0 ? T($"TCP замечено: {route.Observed}", $"TCP observed: {route.Observed}")
            : T("Только документация", "Documentation only");
        string security = route.Documented && route.Protocol != null
            ? route.Protocol + T(" (по документации)", " (documented)")
            : T("Протокол и защита не подтверждены", "Protocol and protection unconfirmed");
        return $"{edge.Source} → {edge.Target}  {route.Port}\n{basis}\n{security}\n{(english ? route.En : route.Ru)}";
    }

    /// <summary>Отрисовывает зоны, линии и карточки в общей системе координат.</summary>
    public override void Render(DrawingContext context)
    {
        base.Render(context);
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        if (layout is null || !layout.Report.Available || layout.Report.Stale || Bounds.Height <= MapTop) return;
        using var clip = context.PushClip(new Rect(0, MapTop, Bounds.Width, Bounds.Height - MapTop));
        using var transform = context.PushTransform(Matrix.CreateScale(Zoom, Zoom) *
            Matrix.CreateTranslation(Offset.X, Offset.Y));
        bool dark = ActualThemeVariant == ThemeVariant.Dark;
        IBrush Brush(string key) => (IBrush)this.FindResource(ActualThemeVariant, key)!;
        var ink = Brush("Ink");
        var muted = Brush("Muted");
        var accent = Brush("AccentBrush");
        var alert = Brush("FailureBrush");
        var line = Brush("Outline");
        var card = Brush("ButtonSurface");
        var panel = Brush("PanelSurface");
        var enclave = new SolidColorBrush(Color.Parse(dark ? "#B4A8E1" : "#654596"));
        var alias = new SolidColorBrush(Color.Parse(dark ? "#709099" : "#386474"));
        foreach (var (zone, box) in layout.Regions)
        {
            bool core = layout.Report.EnclaveActive && zone.Name is "agent_runtime_net" or "runtime_pg_net";
            IBrush tone = core ? enclave : zone.Name is "edge_net" or "vertex_net" ? alias : line;
            context.DrawRectangle(panel, new Pen(tone), box, 12, 12);
            string status = zone.Name switch
            {
                "edge_net" => T("ВХОД", "INGRESS"),
                "vertex_net" => T("ВЫХОД", "EGRESS"),
                _ when core => T("ВНУТРЕННЯЯ · ЯДРО", "INTERNAL · RUNTIME"),
                _ when zone.Internal == true => T("ВНУТРЕННЯЯ", "INTERNAL"),
                _ when zone.Internal == false => T("МОСТ", "BRIDGE"),
                _ => T("ИЗОЛЯЦИЯ", "ISOLATED")
            };
            Draw(box.Left, box.Top - 28, zone.Name ?? T("Контейнеры без IP-сети", "Containers without an IP network"),
                16, ink, box.Width - 134, true);
            Draw(box.Right - 132, box.Top - 24, status, 10, tone == line ? muted : tone, 130, true, true);
            Draw(box.Left + 20, box.Top + 12, string.Join("  ·  ", zone.Subnets ?? []), 12, muted, box.Width - 34);
            if (zone.Nodes.Length == 0)
                Draw(box.Left + 20, box.Top + 47, T("Нет контейнеров в снимке", "No containers in snapshot"), 13, muted, 320);
        }

        var highlight = (hover ?? selected) switch
        {
            Tile tile => tile.Node.Container,
            InterfaceLink bridge => bridge.Container,
            _ => null
        };
        foreach (var bridge in layout.Interfaces)
            Path(bridge.Points, alias, bridge.Container == highlight, true, false);
        foreach (var edge in layout.Links.AsEnumerable().Reverse().Where(VisibleLink))
        {
            bool documentedOnly = edge.Route.Observed == 0;
            bool unexpected = layout.Report.CatalogAvailable && (edge.Route.Tone == "observed_unexpected"
                || edge.Route.Tone == null && !edge.Route.Expected);
            var color = documentedOnly ? muted : unexpected ? alert : accent;
            Path(edge.Points, color, edge.Source == highlight || edge.Target == highlight ||
                ReferenceEquals(hover, edge) || ReferenceEquals(selected, edge), documentedOnly, true);
        }
        foreach (var tile in layout.Tiles.Values)
        {
            var node = tile.Node;
            var box = tile.Bounds;
            bool runtime = layout.Report.EnclaveActive && node.Service == "agent-runtime";
            bool issuer = node.Network == "pki_net" && node.Service == "root-ca";
            bool active = node.Container == highlight;
            IBrush border = active ? accent : runtime ? enclave : node.External ? alias : line;
            context.DrawRectangle(node.External ? panel : card, new Pen(border, active ? 2.5 : 1), box, 7, 7);
            if (node.External)
            {
                Draw(box.Left + 10, box.Top + 15, NameOf(node), 14, ink, box.Width - 20, true);
                continue;
            }
            string status = issuer && node.State == "missing" ? T("Нет в снимке", "Not in snapshot")
                : issuer && node is { State: "exited", ExitCode: 0 } ? T("Не запущен", "Stopped")
                : !string.IsNullOrEmpty(node.Health) && node.Health != "none" ? $"{node.State} · {node.Health}"
                : node.ExitCode is int code && node.State == "exited" ? $"exited ({code})" : node.State ?? "—";
            var color = node.Fault ? alert : node.Health == "healthy" ? accent : muted;
            double badge = Math.Min(146, 18 + status.Length * 6.1);
            using (context.PushOpacity(0.12))
                context.DrawRectangle(color, null, new Rect(box.Right - badge - 10, box.Top + 13, badge, 25), 4, 4);
            Draw(box.Right - badge - 3, box.Top + 18, status, 11, color, badge - 10);
            string? detail = runtime ? T("Анклав · Gramine Direct", "Enclave · Gramine Direct")
                : issuer ? T("Выпуск сертификатов", "Certificate issuance")
                : node.Service != null && node.Container != node.Service ? node.Container : null;
            Draw(box.Left + 11, box.Top + (detail == null ? 15 : 7), node.Service ?? NameOf(node), 14, ink,
                box.Width - badge - 32, true);
            if (detail != null) Draw(box.Left + 11, box.Top + 27, detail, 11, runtime ? enclave : muted, box.Width - badge - 32);
        }

        // Разворачивает стрелку по последнему сегменту маршрута.
        void Path(Point[] points, IBrush color, bool active, bool dashed, bool arrow)
        {
            var pen = new Pen(color, active ? 3 : 1.6, dashed ? DashStyle.Dash : null);
            for (int i = 1; i < points.Length; i++) context.DrawLine(pen, points[i - 1], points[i]);
            if (!arrow) return;
            var direction = (Vector)(points[^2] - points[^1]);
            if (direction.Length == 0) return;
            direction /= direction.Length;
            var normal = new Vector(-direction.Y, direction.X);
            context.DrawLine(new Pen(color, 2), points[^1], points[^1] + direction * 7 + normal * 4);
            context.DrawLine(new Pen(color, 2), points[^1], points[^1] + direction * 7 - normal * 4);
        }

        // Ограничивает длинные подписи границами карточки.
        void Draw(double x, double y, string text, double size, IBrush color, double width, bool bold = false, bool right = false)
        {
            var label = new FormattedText(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight,
                new Typeface(FontFamily, FontStyle.Normal, bold ? FontWeight.SemiBold : FontWeight.Normal), size, color)
            {
                MaxTextWidth = width, MaxLineCount = 1, Trimming = TextTrimming.CharacterEllipsis,
                TextAlignment = right ? TextAlignment.Right : TextAlignment.Left
            };
            context.DrawText(label, new Point(x, y));
        }
    }
}
