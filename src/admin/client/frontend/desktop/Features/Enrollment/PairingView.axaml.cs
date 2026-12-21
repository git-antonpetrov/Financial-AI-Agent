using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление Pairing с визуальным деревом.</summary>
internal sealed partial class PairingView : UserControl
{
    public PairingView() => InitializeComponent();

    private void HideKey(object? sender, RoutedEventArgs e) => (DataContext as PairingViewModel)?.Clear();
}
