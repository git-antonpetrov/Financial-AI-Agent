using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class UploadFormView : UserControl
{
    public UploadFormView() => InitializeComponent();

    private UploadFormViewModel Model => (UploadFormViewModel)DataContext!;

    private async void Choose(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        var files = await TopLevel.GetTopLevel(this)!.StorageProvider.OpenFilePickerAsync(
            new() { AllowMultiple = true, Title = model.Text.Choose });
        if (files.Count == 0 || model.Token.IsCancellationRequested) return;
        var paths = files.Select(file => file.TryGetLocalPath()).OfType<string>().ToArray();
        if (paths.Length != files.Count) { model.Message = model.Text.Invalid; return; }
        model.Select(paths);
        await model.SendAsync();
    }

    private void Toggle(object? sender, RoutedEventArgs e)
    {
        Model.ToggleReason();
        if (Model.Expanded) ReasonField.Focus();
    }

    private async void Send(object? sender, RoutedEventArgs e) => await Model.SendAsync();
    private void Stop(object? sender, RoutedEventArgs e) => Model.Stop();
}
