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
        if (IsVisible && files.FirstOrDefault()?.TryGetLocalPath() is string path) row.SetFile(path);
    }

    /// <summary>Сохраняет файлы и комментарий для повторной попытки при отказе.</summary>
    private async void Confirm(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RequestsViewModel { Busy: false, CanConfirm: true } model) return;
        Warning.Text = "";
        await model.DecideAsync(true, model.Batch);
        if (!IsVisible) return;
        if (model.ApprovalAccepted || model.Token.IsCancellationRequested) Close();
        else Warning.Text = string.IsNullOrEmpty(model.Message) ? model.Outcome : model.Message;
    }

    /// <summary>Не разрешает закрыть окно во время отправки до завершения сеанса.</summary>
    protected override void OnClosing(WindowClosingEventArgs e)
    {
        base.OnClosing(e);
        if (DataContext is RequestsViewModel { Busy: true } model && !model.Token.IsCancellationRequested)
            e.Cancel = true;
    }

    private void Cancel(object? sender, RoutedEventArgs e) => Close(false);
}
