using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление ProcessingSettings с визуальным деревом.</summary>
internal sealed partial class ProcessingSettingsView : UserControl
{
    public ProcessingSettingsView() => InitializeComponent();

    private ProcessingSettingsViewModel Model => (ProcessingSettingsViewModel)DataContext!;
    private void Defer(object? sender, RoutedEventArgs e) => Model.Defer();
    private async void SaveClicked(object? sender, RoutedEventArgs e) => await Model.SubmitAsync("save");
    private async void SaveServer(object? sender, RoutedEventArgs e) => await Model.SaveServerAsync();
}
