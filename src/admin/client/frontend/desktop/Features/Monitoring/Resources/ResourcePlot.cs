using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;

namespace FinancialAdmin.Desktop;

/// <summary>Отрисовывает точки без соединения разрывов в истории измерений.</summary>
internal sealed class ResourcePlot : Control
{
    static ResourcePlot() => AffectsRender<ResourcePlot>(DataContextProperty, BoundsProperty);

    public ResourcePlot() => ActualThemeVariantChanged += (_, _) => InvalidateVisual();

    public override void Render(DrawingContext context)
    {
        if (DataContext is not ResourceSeries series || !series.HasSamples) return;
        var brush = ActualThemeVariant == ThemeVariant.Dark ? Brushes.LightSkyBlue : Brushes.SteelBlue;
        double width = Bounds.Width / series.Samples.Length;
        for (int index = 0; index < series.Samples.Length; index++)
        {
            if (series.Samples[index] is not double value) continue;
            double ratio = series.Maximum > 0 ? Math.Clamp(value / series.Maximum, 0, 1) : 0;
            double height = Math.Max(1, Bounds.Height * ratio);
            context.FillRectangle(brush, new Rect(index * width, Bounds.Height - height, width * 0.86, height));
        }
    }
}
