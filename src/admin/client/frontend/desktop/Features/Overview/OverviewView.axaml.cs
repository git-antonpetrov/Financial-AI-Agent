using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление Overview с визуальным деревом.</summary>
internal sealed partial class OverviewView : UserControl
{
    public OverviewView() => InitializeComponent();

    private void Go(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string value } && Enum.TryParse<Route>(value, out var route))
            ((OverviewViewModel)DataContext!).Navigate?.Invoke(route);
    }

    private async void Probe(object? sender, RoutedEventArgs e) =>
        await ((OverviewViewModel)DataContext!).ProbeAsync();
}
