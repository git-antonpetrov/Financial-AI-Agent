using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class UploadQueueView : UserControl
{
    public UploadQueueView() => InitializeComponent();

    private UploadFormViewModel Model => (UploadFormViewModel)DataContext!;
    private bool SelectJob(object? sender)
    {
        if (sender is not Button { DataContext: UploadJob job } || !Model.Jobs.Contains(job)) return false;
        Model.Selected = job;
        return true;
    }

    private void Open(object? sender, RoutedEventArgs e)
    {
        if (!SelectJob(sender)) return;
        if (Model.Selected?.Revision is Guid id) Model.OpenRevision?.Invoke(id);
        else Model.OpenCatalog?.Invoke();
    }

    private async Task<string?> ChooseOriginalAsync()
    {
        if (TopLevel.GetTopLevel(this) is not { } owner) return null;
        var files = await owner.StorageProvider.OpenFilePickerAsync(
            new() { Title = Model.Text.Original });
        return files.FirstOrDefault()?.TryGetLocalPath();
    }

    private async void Cancel(object? sender, RoutedEventArgs e) { if (SelectJob(sender)) await Model.CancelAsync(); }
    private async void Retry(object? sender, RoutedEventArgs e) { if (SelectJob(sender)) await Model.RepeatAsync(false, ChooseOriginalAsync); }
    private async void Again(object? sender, RoutedEventArgs e) { if (SelectJob(sender)) await Model.RepeatAsync(true, ChooseOriginalAsync); }
}
