using Avalonia;
using Avalonia.Media;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление Diagnostics с визуальным деревом.</summary>
internal sealed partial class DiagnosticsView : UserControl
{
    public DiagnosticsView() => InitializeComponent();

    /// <summary>Запускает повторную проверку оборудования.</summary>
    private async void Diagnose(object? sender, RoutedEventArgs e) =>
        await ((ProcessingSettingsViewModel)DataContext!).DiagnoseAsync();
}

/// <summary>Описывает число физических единиц либо доступную долю ресурса.</summary>
internal sealed record ResourceGauge(string Label, string Value, double Fraction, int Segments)
{
    /// <summary>Назначает отдельное деление каждому ядру или потоку.</summary>
    public static ResourceGauge Count(string label, int count) => new(label, count.ToString(), 1, count);

    /// <summary>Показывает свободную ёмкость в ГиБ, сохраняя поддержку старых ответов без общего размера диска.</summary>
    public static ResourceGauge Capacity(string label, double free, double total, bool english)
    {
        string size = total > 0 ? $"{free:N1} / {total:N1}" : $"{free:N1}";
        return new(label, $"{size} {(english ? "GiB" : "ГиБ")}", total > 0 ? free / total : 0, 0);
    }
}

/// <summary>Рисует деления снимка ресурсов или дискретного ползунка.</summary>
internal sealed class SegmentStrip : Control
{
    public static readonly StyledProperty<double> LevelProperty = AvaloniaProperty.Register<SegmentStrip, double>(nameof(Level));
    public static readonly StyledProperty<double> MinProperty = AvaloniaProperty.Register<SegmentStrip, double>(nameof(Min));
    public static readonly StyledProperty<double> MaxProperty = AvaloniaProperty.Register<SegmentStrip, double>(nameof(Max), 1);
    public static readonly StyledProperty<int> SegmentsProperty = AvaloniaProperty.Register<SegmentStrip, int>(nameof(Segments));
    public static readonly StyledProperty<IBrush?> FillProperty = AvaloniaProperty.Register<SegmentStrip, IBrush?>(nameof(Fill));
    public static readonly StyledProperty<IBrush?> RailProperty = AvaloniaProperty.Register<SegmentStrip, IBrush?>(nameof(Rail));

    /// <summary>Обновляет шкалу при смене темы и значений.</summary>
    static SegmentStrip() => AffectsRender<SegmentStrip>(LevelProperty, MinProperty, MaxProperty,
        SegmentsProperty, FillProperty, RailProperty);

    public double Level { get => GetValue(LevelProperty); set => SetValue(LevelProperty, value); }
    public double Min { get => GetValue(MinProperty); set => SetValue(MinProperty, value); }
    public double Max { get => GetValue(MaxProperty); set => SetValue(MaxProperty, value); }
    public int Segments { get => GetValue(SegmentsProperty); set => SetValue(SegmentsProperty, value); }
    public IBrush? Fill { get => GetValue(FillProperty); set => SetValue(FillProperty, value); }
    public IBrush? Rail { get => GetValue(RailProperty); set => SetValue(RailProperty, value); }

    /// <summary>Подстраивает шаг шкалы под ширину панели.</summary>
    public override void Render(DrawingContext context)
    {
        if (Fill == null || Rail == null) return;
        double fraction = Max > Min ? Math.Clamp((Level - Min) / (Max - Min), 0, 1) : 0;
        int count = Segments > 0 ? Segments : Math.Max(1, (int)(Bounds.Width / 5));
        double step = Bounds.Width / count;
        double width = Segments > 0 ? Math.Max(step - 4, step * .6) : step * .5;
        for (int i = 0; i < count; i++)
            context.FillRectangle(i + .5 <= fraction * count ? Fill : Rail, new Rect(i * step, 0, width, Bounds.Height));
    }
}
