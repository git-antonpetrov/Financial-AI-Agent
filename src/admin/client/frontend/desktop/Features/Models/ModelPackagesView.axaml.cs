using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление ModelPackages с визуальным деревом.</summary>
internal sealed partial class ModelPackagesView : UserControl
{
    public ModelPackagesView() => InitializeComponent();

    private ProcessingSettingsViewModel Model => (ProcessingSettingsViewModel)DataContext!;
    private async void Cancel(object? sender, RoutedEventArgs e) => await Model.CancelAsync();

    private async void Action(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string action }) await Model.SubmitAsync(action);
    }
}
