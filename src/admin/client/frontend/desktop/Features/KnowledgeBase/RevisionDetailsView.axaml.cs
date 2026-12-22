using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class RevisionDetailsView : UserControl
{
    public RevisionDetailsView() => InitializeComponent();

    private CatalogViewModel Model => (CatalogViewModel)DataContext!;
    private async void CloseDetails(object? sender, RoutedEventArgs e) => await Model.CloseDetailsAsync();
    private async void Previous(object? sender, RoutedEventArgs e) => await Model.OriginsAsync(-1);
    private async void Next(object? sender, RoutedEventArgs e) => await Model.OriginsAsync(1);
    private async void Reprocess(object? sender, RoutedEventArgs e) => await Model.QueueAsync(false);
    private async void Reindex(object? sender, RoutedEventArgs e) => await Model.QueueAsync(true);
    private async void ConfirmReview(object? sender, RoutedEventArgs e) => await Model.ConfirmReviewAsync();
    private void Requests(object? sender, RoutedEventArgs e) => Model.OpenRequests?.Invoke();

    private async void Save(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        var file = await TopLevel.GetTopLevel(this)!.StorageProvider.SaveFilePickerAsync(
            new() { Title = model.Text.Save, SuggestedFileName = Path.GetFileName(model.Filename), ShowOverwritePrompt = true });
        if (file?.TryGetLocalPath() is string path) await model.SaveAsync(path);
    }
}
