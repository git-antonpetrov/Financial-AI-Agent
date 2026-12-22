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

    /// <summary>Рисует сегменты или парные столбцы с областью наведения на полную высоту графика.</summary>
    public override void Render(DrawingContext context)
    {
        bool dark = ActualThemeVariant == ThemeVariant.Dark;
        var accent = new SolidColorBrush(Color.Parse(dark ? "#B6E4B0" : "#286230"));
        var alert = new SolidColorBrush(Color.Parse("#D95C5C"));
        var empty = new SolidColorBrush(Color.Parse(dark ? "#383A3A" : "#CDD5D5"));
        if (DataContext is UsageMeter meter)
        {
            int count = meter.Segments;
            double step = Bounds.Width / count;
            double gap = Math.Min(2, step / 2);
            for (int i = 0; i < count; i++)
            {
                IBrush fill = i < count * (meter.Percent ?? 0) / 100 ? meter.High ? alert : accent : empty;
                context.FillRectangle(fill, new Rect(i * step + gap / 2, 0, step - gap, Bounds.Height));
            }
            return;
        }
        if (DataContext is not ChartPair pair || !pair.HasSamples) return;
        context.FillRectangle(Brushes.Transparent, new Rect(Bounds.Size));
        double width = Bounds.Width / pair.Columns;
        for (int i = 0; i < pair.Hints.Length; i++)
        {
            double x = (pair.Columns - pair.Hints.Length + i) * width;
            DrawBar(x, pair.First.Samples[i], pair.First.Maximum, accent);
            DrawBar(x + width / 2, pair.Second.Samples[i], pair.Second.Maximum, alert);
        }

        void DrawBar(double left, double? sample, double maximum, IBrush brush)
        {
            if (sample is not double value) return;
            double height = Math.Clamp(Bounds.Height * value / Math.Max(1, maximum), 1, Math.Max(1, Bounds.Height));
            context.FillRectangle(value == 0 ? empty : brush,
                new Rect(left, Bounds.Height - height, width * 0.44, height));
        }
    }

    protected override void OnPointerMoved(Avalonia.Input.PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        if (DataContext is not ChartPair pair || Bounds.Width == 0) return;
        int index = (int)(e.GetPosition(this).X * pair.Columns / Bounds.Width) - pair.Columns + pair.Hints.Length;
        ToolTip.SetTip(this, index >= 0 && index < pair.Hints.Length ? pair.Hints[index] : null);
    }
}
