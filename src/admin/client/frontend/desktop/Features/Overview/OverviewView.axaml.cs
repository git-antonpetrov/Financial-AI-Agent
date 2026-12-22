using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление Overview с визуальным деревом.</summary>
internal sealed partial class OverviewView : UserControl
{
    public OverviewView() => InitializeComponent();

    /// <summary>Запускает проверку соединения и обновляет сводку обзора.</summary>
    private async void Refresh(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not OverviewViewModel model) return;
        await model.ProbeAsync();
        if (DataContext == model && string.IsNullOrEmpty(model.Message)) await model.RefreshAsync();
    }
}
