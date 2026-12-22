using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class RequestsView : UserControl
{
    public RequestsView() => InitializeComponent();

    private RequestsViewModel Model => (RequestsViewModel)DataContext!;

    /// <summary>Ограничивает время хранения выбранных файлов одним диалогом.</summary>
    private async void Approve(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        if (model.Busy || TopLevel.GetTopLevel(this) is not Window owner) return;
        model.ClearBatch();
        model.Batch = sender is Button { DataContext: DecisionRow row } ? [row] : model.Selection;
        if (model.Batch.Length == 0) return;
        foreach (var item in model.Batch) item.SetFile(null);
        var dialog = new ApprovalDialog { DataContext = model, RequestedThemeVariant = owner.ActualThemeVariant };
        using var registration = model.Token.Register(() =>
            Avalonia.Threading.Dispatcher.UIThread.Post(() => { if (dialog.IsVisible) dialog.Close(); }));
        try
        {
            await dialog.ShowDialog(owner);
        }
        finally { model.ClearBatch(); }
    }

    private async void Reject(object? sender, RoutedEventArgs e) =>
        await Model.DecideAsync(false, sender is Button { DataContext: DecisionRow row } ? [row] : null);
    private async void Refresh(object? sender, RoutedEventArgs e) => await Model.RefreshAsync();
    private void Open(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id }) Model.OpenRevision?.Invoke(id);
    }
}
