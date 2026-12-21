using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class AuditView : UserControl
{
    public AuditView() => InitializeComponent();

    private async void Refresh(object? sender, RoutedEventArgs e) => await ((AuditViewModel)DataContext!).RefreshAsync();
}
