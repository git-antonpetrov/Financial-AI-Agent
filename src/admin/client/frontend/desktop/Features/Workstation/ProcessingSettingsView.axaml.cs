using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление ProcessingSettings с визуальным деревом.</summary>
internal sealed partial class ProcessingSettingsView : UserControl
{
    public ProcessingSettingsView() => InitializeComponent();

    /// <summary>Переносит настройки под ресурсы в узком окне.</summary>
    private void ArrangePanels(object? sender, SizeChangedEventArgs args)
    {
        bool narrow = args.NewSize.Width < 820;
        Grid.SetColumnSpan(ResourcesPanel, narrow ? 2 : 1);
        ResourcesPanel.Margin = new Avalonia.Thickness(0, 0, narrow ? 0 : 16, narrow ? 14 : 0);
        Grid.SetColumn(Options, narrow ? 0 : 1);
        Grid.SetColumnSpan(Options, narrow ? 2 : 1);
        Grid.SetRow(Options, narrow ? 1 : 0);
    }

    private ProcessingSettingsViewModel Model => (ProcessingSettingsViewModel)DataContext!;
    private void ToggleMode(object? sender, RoutedEventArgs e) => Model.ToggleMode();
    private void Defer(object? sender, RoutedEventArgs e) => Model.Defer();
    private void CancelSettings(object? sender, RoutedEventArgs e) => Model.Dismiss();
    private async void SaveClicked(object? sender, RoutedEventArgs e) => await Model.SubmitAsync("save");
    private async void SaveServer(object? sender, RoutedEventArgs e) => await Model.SaveServerAsync();
}
