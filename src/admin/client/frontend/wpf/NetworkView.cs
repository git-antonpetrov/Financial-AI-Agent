using System.Windows.Input;
using System.Windows.Threading;

namespace FinancialAdmin;

public sealed partial class MainWindow
{
    /// <summary>Сохраняет вид карты между снимками в рамках открытой страницы.</summary>
    private sealed class MapViewState
    {
        public double Scale { get; set; } = 1;
        public double X { get; set; }
        public double Y { get; set; }
        public bool FitToViewport { get; set; } = true;
        public bool ObservedOnly { get; set; }
    }

    /// <summary>Показывает одну карту со связями, состоянием и отдельной расшифровкой стрелок.</summary>
    private FrameworkElement NetworkView(Report report, MapViewState state)
    {
        if (report.Snapshot is not { } data) return new Border();
        var map = BuildMap(data, ReadNetworkCatalog(report.NetworkCatalog));
        if (map.Zones.Length == 0) return LabelText(T("Нет сетей и контейнеров", "No Docker networks or containers"), 14, "Muted");

        var panel = Stack();
        var canvas = DrawNetworkMap(map, data.Enclave?.Mode == "gramine-direct");
        var viewport = new ScrollViewer
        {
            Content = canvas,
            Height = Math.Max(310, ActualHeight - 285),
            HorizontalScrollBarVisibility = ScrollBarVisibility.Hidden,
            VerticalScrollBarVisibility = ScrollBarVisibility.Hidden,
            PanningMode = PanningMode.Both,
            HorizontalContentAlignment = HorizontalAlignment.Left,
            VerticalContentAlignment = VerticalAlignment.Top,
            IsDeferredScrollingEnabled = false,
            Background = Ink("Bg")
        };
        viewport.Resources[SystemColors.ControlBrushKey] = Ink("Bg");
        System.Windows.Automation.AutomationProperties.SetName(viewport, T("Карта Docker", "Docker map"));
        var scale = new ScaleTransform(state.Scale, state.Scale);
        var observedOnly = new CheckBox
        {
            Content = T("Только замеченные", "Observed only"), IsChecked = state.ObservedOnly,
            Foreground = Ink("Text"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(9, 0, 0, 0)
        };
        var tools = new WrapPanel { Margin = new Thickness(0, 5, 0, 12) };
        tools.Children.Add(Row(
            MapCommand("100%", T("Исходный масштаб", "Actual size"), () => ApplyZoom(1, Center())),
            MapCommand(T("Обзор", "Overview"), T("Показать всю карту", "Show the whole map"), Fit)));
        tools.Children.Add(observedOnly);
        panel.Children.Add(tools);
        panel.Children.Add(map.CatalogAvailable
            ? Row(Badge(T("━━  TCP замечено", "━━  TCP observed"), "Accent"),
                Badge(T("┄┄  По документации", "┄┄  Documented")),
                Badge(T("━━  TCP вне схемы", "━━  TCP not in documentation"), "Error"))
            : Row(Badge(T("━━  TCP замечено", "━━  TCP observed"), "Accent"),
                Badge(T("Справочник недоступен", "Catalog unavailable"))));
        if (data.TcpStatus == "unavailable")
            panel.Children.Add(LabelText(T("Наблюдение TCP недоступно", "TCP observation unavailable"), 14, "Muted"));
        else if (data.TcpStatus == "partial" || data.Links.Any(link => link.SourceNetwork == null || link.TargetNetwork == null))
            panel.Children.Add(LabelText(T("Получены неполные данные TCP", "Partial TCP coverage"), 14, "Muted"));
        else if (map.Routes.All(route => route.Observed == 0))
            panel.Children.Add(LabelText(T("В этом замере внутренних связей не обнаружено", "No internal links observed"), 14, "Muted"));

        viewport.Margin = new Thickness(0, 24, 0, 0);
        panel.Children.Add(viewport);
        observedOnly.Checked += (_, _) => ApplyFilter(true);
        observedOnly.Unchecked += (_, _) => ApplyFilter(false);
        ApplyFilter(state.ObservedOnly);

        canvas.LayoutTransform = scale;
        var saved = new Point(state.X, state.Y);
        viewport.Loaded += (_, _) => viewport.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
        {
            if (!viewport.IsLoaded) return;
            if (state.FitToViewport) Fit();
            else
            {
                viewport.ScrollToHorizontalOffset(saved.X);
                viewport.ScrollToVerticalOffset(saved.Y);
            }
            viewport.ScrollChanged += (_, _) =>
            {
                state.X = viewport.HorizontalOffset;
                state.Y = viewport.VerticalOffset;
            };
        }));
        SizeChangedEventHandler resize = (_, _) => viewport.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
        {
            if (!viewport.IsLoaded) return;
            AdjustHeight();
            if (state.FitToViewport) Fit();
        }));
        viewport.Loaded += (_, _) =>
        {
            SizeChanged += resize;
            AdjustHeight();
        };
        viewport.Unloaded += (_, _) => SizeChanged -= resize;
        viewport.PreviewMouseWheel += (_, args) =>
        {
            ApplyZoom(state.Scale * (args.Delta > 0 ? 1.15 : 1 / 1.15), args.GetPosition(viewport));
            args.Handled = true;
        };
        EnablePanning(canvas, viewport);
        return panel;

        void AdjustHeight()
        {
            if (!viewport.IsLoaded) return;
            double top = viewport.TranslatePoint(new Point(), this).Y;
            viewport.Height = Math.Max(260, ActualHeight - top - 38);
        }

        void Fit()
        {
            state.FitToViewport = true;
            viewport.UpdateLayout();
            if (viewport.ViewportWidth <= 0 || viewport.ViewportHeight <= 0) return;
            var fitted = Math.Min(viewport.ViewportWidth / canvas.Width, viewport.ViewportHeight / canvas.Height);
            ApplyZoom(Math.Min(1, fitted), new Point(), keepOverview: true);
            viewport.ScrollToHorizontalOffset(0);
            viewport.ScrollToVerticalOffset(0);
        }

        Point Center() => new(viewport.ViewportWidth / 2, viewport.ViewportHeight / 2);

        void ApplyZoom(double value, Point anchor, bool keepOverview = false)
        {
            if (!keepOverview) state.FitToViewport = false;
            double next = Math.Clamp(value, .05, 2.5);
            double x = (viewport.HorizontalOffset + anchor.X) * next / state.Scale - anchor.X;
            double y = (viewport.VerticalOffset + anchor.Y) * next / state.Scale - anchor.Y;
            state.Scale = next;
            scale.ScaleX = scale.ScaleY = next;
            viewport.UpdateLayout();
            viewport.ScrollToHorizontalOffset(x);
            viewport.ScrollToVerticalOffset(y);
        }

        void ApplyFilter(bool onlyObserved)
        {
            state.ObservedOnly = onlyObserved;
            foreach (UIElement element in canvas.Children)
            {
                if (element is FrameworkElement { Tag: MapRoute route })
                    element.Visibility = onlyObserved && route.Observed == 0 ? Visibility.Collapsed : Visibility.Visible;
            }
        }
    }

    /// <summary>Оставляет прокрутку и клавиатуру доступными вместе с перетаскиванием.</summary>
    private static void EnablePanning(Canvas canvas, ScrollViewer viewport)
    {
        Point? start = null;
        var offset = new Point();
        canvas.Cursor = Cursors.Hand;
        canvas.MouseLeftButtonDown += (_, args) =>
        {
            start = args.GetPosition(viewport);
            offset = new Point(viewport.HorizontalOffset, viewport.VerticalOffset);
            if (canvas.CaptureMouse()) args.Handled = true;
            else start = null;
        };
        canvas.MouseMove += (_, args) =>
        {
            if (start is not { } origin || !canvas.IsMouseCaptured) return;
            Vector delta = args.GetPosition(viewport) - origin;
            viewport.ScrollToHorizontalOffset(offset.X - delta.X);
            viewport.ScrollToVerticalOffset(offset.Y - delta.Y);
        };
        canvas.MouseLeftButtonUp += (_, _) => canvas.ReleaseMouseCapture();
        canvas.LostMouseCapture += (_, _) => start = null;
    }

    /// <summary>Присваивает кратким органам масштаба понятные подсказки и имена.</summary>
    private static Button MapCommand(string label, string hint, Action action)
    {
        var button = Btn(label, () => { action(); return Task.CompletedTask; });
        button.ToolTip = hint;
        button.Padding = new Thickness(11, 6, 11, 6);
        System.Windows.Automation.AutomationProperties.SetName(button, hint);
        return button;
    }

    /// <summary>Отделяет увиденный TCP от справочных и неизвестных маршрутов.</summary>
    private static string RouteTone(MapRoute route) =>
        route.Observed == 0 ? "Muted" : route.Reference is null && route.CatalogAvailable ? "Error" : "Accent";

    /// <summary>Указывает наблюдение и защиту как два разных утверждения.</summary>
    private string RouteDetail(MapRoute route)
    {
        var port = route.Port is int number ? $" :{number}" : "";
        string basis = route.Observed > 0 ? T($"TCP замечено: {route.Observed}", $"TCP observed: {route.Observed}")
            : T("Только документация", "Documentation only");
        string security = route.Reference is { } reference
            ? reference.Protocol + " · " + T(reference.Ru, reference.En) + " (" + T("по документации", "documented") + ")"
            : T("Протокол и защита не подтверждены", "Protocol and protection unconfirmed");
        return $"{route.From.Info.Container} → {route.To.Info.Container}{port}  |  {basis}  |  {security}";
    }
}
