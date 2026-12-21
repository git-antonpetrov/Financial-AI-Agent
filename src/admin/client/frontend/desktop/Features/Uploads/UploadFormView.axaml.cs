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
        if (files.Count > 0) model.Select(files.Select(file => file.TryGetLocalPath()).OfType<string>().ToArray());
    }

    private async void Send(object? sender, RoutedEventArgs e) => await Model.SendAsync();
    private void Stop(object? sender, RoutedEventArgs e) => Model.Stop();
}
