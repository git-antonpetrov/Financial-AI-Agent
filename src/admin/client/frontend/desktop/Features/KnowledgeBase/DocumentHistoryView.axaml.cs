using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class DocumentHistoryView : UserControl
{
    public DocumentHistoryView() => InitializeComponent();

    private async void ShowDetails(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: DocumentEntry { Revision: Guid id } } && DataContext is CatalogViewModel model)
            await model.ShowRevisionAsync(id);
    }

    private async void CancelRevision(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: DocumentEntry { Revision: Guid id } } && DataContext is CatalogViewModel model)
            await model.CancelRevisionAsync(id);
    }
}
