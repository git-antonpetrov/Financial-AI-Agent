using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class ApprovalDialog : Window
{
    public ApprovalDialog() => InitializeComponent();

    private async void Choose(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: DecisionRow row }) return;
        var files = await StorageProvider.OpenFilePickerAsync(new() { Title = row.Title });
        if (files.FirstOrDefault()?.TryGetLocalPath() is string path) row.SetFile(path);
    }

    private void Confirm(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RequestsViewModel model) return;
        if (model.Selection.All(row => row.FilePath is { } path && File.Exists(path) && UploadSource.ValidName(path))) Close(true);
        else Warning.Text = model.Text.Invalid;
    }

    private void Cancel(object? sender, RoutedEventArgs e) => Close(false);
}
