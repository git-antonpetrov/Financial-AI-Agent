using System.Globalization;
using System.Text.Json;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Styling;
using static FinancialAdmin.Desktop.NetworkLayout;

namespace FinancialAdmin.Desktop;

/// <summary>Отображает интерактивную топологию Docker в логических координатах Avalonia.</summary>
internal sealed class NetworkView : UserControl
{
    private NetworkLayout? layout;
    private bool english;
    private Point? drag;
    private object? hover;
    private bool autoFit = true;
    internal int NodeCount => layout?.Tiles.Count ?? 0;
    internal int RouteCount => layout?.Links.Count ?? 0;
    internal double Zoom { get; private set; } = 1;
    internal Vector Offset { get; private set; }

    /// <summary>Включает получение фокуса и ограничивает отрисовку областью карты.</summary>
    public NetworkView()
    {
        Focusable = true;
        ClipToBounds = true;
        SetLanguage(false);
        ActualThemeVariantChanged += (_, _) => InvalidateVisual();
        SizeChanged += (_, _) => { if (autoFit) Fit(); };
    }

    /// <summary>Выбирает язык подсказок и подписи для экранного диктора.</summary>
    internal void SetLanguage(bool english)
    {
        this.english = english;
        AutomationProperties.SetName(this, english ? "Docker network map" : "Карта сетей Docker");
        SetHover(null);
        InvalidateVisual();
    }

    /// <summary>Обновляет отчёт без сброса заданной пользователем позиции.</summary>
    internal void UpdateReport(JsonElement report)
    {
        layout = new NetworkLayout(report);
        SetHover(null);
        if (autoFit) Fit();
        InvalidateVisual();
    }

    /// <summary>Забывает снимок, подсказку и пользовательское положение при выходе.</summary>
    internal void Clear()
    {
        layout = null;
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
        if (layout is null || NodeCount == 0 || Bounds.Width <= 0 || Bounds.Height <= 40) return;
        Zoom = Math.Min(1, Math.Min(Bounds.Width / layout.Extent.Width, (Bounds.Height - 40) / layout.Extent.Height));
        Offset = new Vector((Bounds.Width - layout.Extent.Width * Zoom) / 2, 40);
        SetHover(null);
        InvalidateVisual();
    }

    /// <summary>Возвращает точку карты под указателем в логических единицах до масштабирования.</summary>
    internal Point World(Point point) => new((point.X - Offset.X) / Zoom, (point.Y - Offset.Y) / Zoom);

    /// <summary>Сохраняет точку карты под курсором при увеличении и уменьшении.</summary>
    private void ScaleAt(Point anchor, double steps)
    {
        var point = World(anchor);
        Zoom = Math.Clamp(Zoom * Math.Pow(1.2, steps), Math.Min(Zoom, 0.05), 5);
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
        ScaleAt(e.GetPosition(this), e.Delta.Y);
        e.Handled = true;
    }

    /// <summary>Начинает перетаскивание или возвращает обзор двойным нажатием.</summary>
    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        Focus();
        if (e.ClickCount == 2) Fit();
        else
        {
            drag = e.GetPosition(this);
            e.Pointer.Capture(this);
        }
        e.Handled = true;
    }

    /// <summary>Освобождает указатель после панорамирования.</summary>
    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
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
        else SetHover(point.Y < 40 ? null : layout?.Hit(World(point), 5 / Zoom));
    }

    /// <summary>Поддерживает обзор, масштаб и навигацию с клавиатуры.</summary>
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        var center = new Point(Bounds.Width / 2, Bounds.Height / 2);
        switch (e.Key)
        {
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
        string? tip = value switch
        {
            Tile tile => $"{NameOf(tile.Node)}\n{tile.Node.State} · {tile.Node.Health}",
            Link edge => $"{edge.Source} → {edge.Target}  {edge.Route.Protocol} {edge.Route.Port}\n" +
                (english ? "Connections" : "Соединения") + $": {edge.Route.Observed}\n" +
                (english ? edge.Route.En : edge.Route.Ru),
            _ => null
        };
        ToolTip.SetTip(this, tip);
        InvalidateVisual();
    }

    /// <summary>Рисует связи под карточками, отличая наблюдаемые линии от справочных.</summary>
    public override void Render(DrawingContext context)
    {
        base.Render(context);
        bool dark = ActualThemeVariant == ThemeVariant.Dark;
        var ink = dark ? Brushes.WhiteSmoke : Brushes.MidnightBlue;
        var accent = dark ? Brushes.Turquoise : Brushes.Teal;
        var alert = dark ? Brushes.Salmon : Brushes.Firebrick;
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        string status = layout?.Report switch
        {
            null or { Available: false } => english ? "No report available" : "Отчёт недоступен",
            { Stale: true } => english ? "Stale report" : "Устаревший отчёт",
            _ when NodeCount == 0 => english ? "No containers" : "Нет контейнеров",
            { TcpStatus: "unavailable" } => english ? "TCP unavailable" : "TCP недоступен",
            { PartialTcp: true } => english ? "Partial TCP data" : "Неполные данные TCP",
            _ => english ? "Network map" : "Карта сетей"
        };
        DrawLabel(new Point(12, 8), status + $"   {Zoom:P0}   " +
            (english ? "Wheel to zoom · Drag to pan · Home to fit" : "Колесо — масштаб · Потяни для сдвига · Home — обзор"), 14);
        if (layout is null || NodeCount == 0 || Bounds.Height <= 40) return;
        using var clip = context.PushClip(new Rect(0, 40, Bounds.Width, Bounds.Height - 40));
        using var transform = context.PushTransform(Matrix.CreateScale(Zoom, Zoom) *
            Matrix.CreateTranslation(Offset.X, Offset.Y));
        foreach (var edge in layout.Links)
        {
            var color = !edge.Route.Expected ? alert : edge.Route.Observed > 0 ? accent : ink;
            var pen = new Pen(color, ReferenceEquals(hover, edge) ? 4 : 1.6,
                edge.Route.Observed == 0 ? DashStyle.Dash : null);
            var points = edge.Points;
            for (int i = 1; i < points.Length; i++) context.DrawLine(pen, points[i - 1], points[i]);
            var arrow = new Pen(color, 2);
            context.DrawLine(arrow, points[^1], points[^1] + new Vector(7, -4));
            context.DrawLine(arrow, points[^1], points[^1] + new Vector(7, 4));
        }
        foreach (var (origin, name) in layout.Headings)
            DrawLabel(origin, name ?? (english ? "Isolated" : "Без сети"), 15);
        foreach (var tile in layout.Tiles.Values)
        {
            var node = tile.Node;
            var pen = new Pen(node.Fault ? alert : accent, ReferenceEquals(hover, tile) ? 4 : 1.5);
            context.DrawRectangle(dark ? Brushes.DarkSlateGray : Brushes.AliceBlue, pen, tile.Bounds, 7, 7);
            using var crop = context.PushClip(tile.Bounds.Deflate(4));
            DrawLabel(tile.Bounds.TopLeft + new Vector(10, 7), NameOf(node), 14);
            DrawLabel(tile.Bounds.TopLeft + new Vector(10, 30),
                (node.Fault ? "! " : "") + $"{node.State} · {node.Health}", 12);
        }

        // Текст и линии используют одну матрицу, поэтому DPI не участвует в расчёте попадания.
        void DrawLabel(Point at, string text, double size) =>
            context.DrawText(new FormattedText(text, CultureInfo.CurrentCulture, FlowDirection.LeftToRight,
                Typeface.Default, size, ink), at);
    }
}
