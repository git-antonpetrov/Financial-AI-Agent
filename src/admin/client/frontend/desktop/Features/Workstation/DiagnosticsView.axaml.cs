using Avalonia;
using Avalonia.Media;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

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
    public static readonly StyledProperty<bool> IndeterminateProperty = AvaloniaProperty.Register<SegmentStrip, bool>(nameof(Indeterminate));
    public static readonly StyledProperty<double> PhaseProperty = AvaloniaProperty.Register<SegmentStrip, double>(nameof(Phase));
    private DispatcherTimer? pulse;

    /// <summary>Обновляет шкалу при смене темы и значений.</summary>
    static SegmentStrip() => AffectsRender<SegmentStrip>(LevelProperty, MinProperty, MaxProperty,
        SegmentsProperty, FillProperty, RailProperty, IndeterminateProperty, PhaseProperty);

    public double Level { get => GetValue(LevelProperty); set => SetValue(LevelProperty, value); }
    public double Min { get => GetValue(MinProperty); set => SetValue(MinProperty, value); }
    public double Max { get => GetValue(MaxProperty); set => SetValue(MaxProperty, value); }
    public int Segments { get => GetValue(SegmentsProperty); set => SetValue(SegmentsProperty, value); }
    public IBrush? Fill { get => GetValue(FillProperty); set => SetValue(FillProperty, value); }
    public IBrush? Rail { get => GetValue(RailProperty); set => SetValue(RailProperty, value); }
    public bool Indeterminate { get => GetValue(IndeterminateProperty); set => SetValue(IndeterminateProperty, value); }
    public double Phase { get => GetValue(PhaseProperty); set => SetValue(PhaseProperty, value); }
    internal bool AnimationActive => pulse?.IsEnabled == true;

    /// <summary>Включает или останавливает анимацию бегущего окна при изменении режима индикации.</summary>
    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == IndeterminateProperty) SyncAnimation();
    }

    /// <summary>Запускает таймер неопределённого прогресса после присоединения к визуальному дереву.</summary>
    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        SyncAnimation();
    }

    /// <summary>Гарантированно останавливает таймер при удалении элемента из визуального дерева.</summary>
    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        StopAnimation();
        base.OnDetachedFromVisualTree(e);
    }

    /// <summary>Синхронизирует состояние таймера анимации с текущим режимом и подключением к дереву.</summary>
    private void SyncAnimation()
    {
        if (Indeterminate && VisualRoot != null)
        {
            if (pulse != null) return;
            pulse = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(70) };
            pulse.Tick += AdvancePhase;
            pulse.Start();
            return;
        }
        StopAnimation();
    }

    /// <summary>Останавливает и освобождает таймер неопределённого прогресса.</summary>
    private void StopAnimation()
    {
        if (pulse == null) return;
        pulse.Stop();
        pulse.Tick -= AdvancePhase;
        pulse = null;
    }

    /// <summary>Сдвигает фазу бегущего окна сегментов.</summary>
    private void AdvancePhase(object? sender, EventArgs args) => Phase = (Phase + 0.04) % 1.0;

    /// <summary>Подстраивает шаг шкалы под ширину панели и рисует заполненный или неопределённый прогресс.</summary>
    public override void Render(DrawingContext context)
    {
        if (Fill == null || Rail == null) return;
        int count = Segments > 0 ? Segments : Math.Max(1, (int)(Bounds.Width / 5));
        double step = Bounds.Width / count;
        double width = Segments > 0 ? Math.Max(step - 4, step * .6) : step * .5;
        if (Indeterminate)
        {
            int span = Math.Max(2, count / 4);
            int head = (int)Math.Floor(Phase * count) % count;
            for (int i = 0; i < count; i++)
            {
                int offset = (i - head + count) % count;
                context.FillRectangle(offset < span ? Fill : Rail, new Rect(i * step, 0, width, Bounds.Height));
            }
            return;
        }
        double fraction = Max > Min ? Math.Clamp((Level - Min) / (Max - Min), 0, 1) : 0;
        for (int i = 0; i < count; i++)
            context.FillRectangle(i + .5 <= fraction * count ? Fill : Rail, new Rect(i * step, 0, width, Bounds.Height));
    }
}
