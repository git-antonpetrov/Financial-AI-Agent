using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление Diagnostics с визуальным деревом.</summary>
internal sealed partial class DiagnosticsView : UserControl
{
    public DiagnosticsView() => InitializeComponent();

    private async void Diagnose(object? sender, RoutedEventArgs e) =>
        await ((ProcessingSettingsViewModel)DataContext!).SubmitAsync("diagnose");
}
