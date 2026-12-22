using Avalonia.Controls;

namespace FinancialAdmin.Desktop;

internal sealed partial class MonitoringView : UserControl
{
    internal event Action<int>? SectionChanged;

    /// <summary>Адаптирует фильтры к ширине окна и смягчает смену отчёта.</summary>
    public MonitoringView()
    {
        InitializeComponent();
        SizeChanged += (_, args) =>
        {
            bool compact = args.NewSize.Width < 560;
            CompactSelectors.IsVisible = compact;
            FilterBar.IsVisible = !compact;
        };
        SectionPicker.SelectionChanged += (_, _) =>
        {
            if (SectionPicker.SelectedIndex < 0) return;
            SectionChanged?.Invoke(SectionPicker.SelectedIndex);
            if (IsLoaded) Shell.Animate(ReportHost);
        };
    }

    internal void SelectSection(int index) =>
        (DataContext as MonitoringViewModel)?.InitializeSection(index);

    private async void Refresh(object? sender, Avalonia.Interactivity.RoutedEventArgs args)
    {
        if (DataContext is MonitoringViewModel model) await model.RefreshAsync();
    }

    private void Filter(object? sender, Avalonia.Interactivity.RoutedEventArgs args)
    {
        if (DataContext is not MonitoringViewModel model || sender is not Button { Content: string value } button) return;
        if (button.Tag is "service") ServiceFilter.SelectedItem = value;
        else LevelFilter.SelectedItem = value;
        model.ApplyFilters();
    }
}
