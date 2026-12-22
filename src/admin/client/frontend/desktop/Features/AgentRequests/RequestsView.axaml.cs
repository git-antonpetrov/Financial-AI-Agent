using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class RequestsView : UserControl
{
    public RequestsView() => InitializeComponent();

    private RequestsViewModel Model => (RequestsViewModel)DataContext!;

    /// <summary>Переключает список на страницу решения и очищает выбранные файлы при возврате.</summary>
    private void Approve(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        if (model.Busy || Content is not Grid list) return;
        model.ClearBatch();
        model.Batch = sender is Button { DataContext: DecisionRow row } ? [row] : model.Selection;
        if (model.Batch.Length == 0) return;
        foreach (var item in model.Batch) item.SetFile(null);
        model.Message = "";
        var approval = new ApprovalDialog
        {
            DataContext = model,
            Return = () =>
            {
                model.ClearBatch();
                Content = list;
                Shell.Animate(list);
            }
        };
        Content = approval;
        Shell.Animate(approval);
    }

    private async void Reject(object? sender, RoutedEventArgs e) =>
        await Model.DecideAsync(false, sender is Button { DataContext: DecisionRow row } ? [row] : null);
    private async void Refresh(object? sender, RoutedEventArgs e) => await Model.RefreshAsync();
    private void Open(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id }) Model.OpenRevision?.Invoke(id);
    }
}
