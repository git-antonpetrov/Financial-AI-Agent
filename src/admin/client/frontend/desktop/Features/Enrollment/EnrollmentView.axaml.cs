using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление Enrollment с визуальным деревом.</summary>
internal sealed partial class EnrollmentView : UserControl
{
    public EnrollmentView() => InitializeComponent();

    internal Action? Cancelled { get; init; }

    /// <summary>Показывает отмену при наличии страницы возврата.</summary>
    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        CancelButton.IsVisible = Cancelled != null;
    }

    /// <summary>Возвращает предыдущую страницу после завершения операции.</summary>
    private void Cancel(object? sender, RoutedEventArgs e)
    {
        if (!Model.Busy) Cancelled?.Invoke();
    }

    private EnrollmentViewModel Model => (EnrollmentViewModel)DataContext!;
    private async void Renew(object? sender, RoutedEventArgs e) => await Model.RenewAsync();
    private async void Request(object? sender, RoutedEventArgs e) => await Model.RequestAsync();

    /// <summary>Открывает диалог сохранения запроса PKCS#10.</summary>
    private async void SaveRequest(object? sender, RoutedEventArgs e)
    {
        if (TopLevel.GetTopLevel(this) is not { } owner) return;
        var model = Model;
        await model.SaveRequestAsync(async () =>
        {
            using var file = await owner.StorageProvider.SaveFilePickerAsync(new()
            {
                Title = model.Text.SaveRequest,
                SuggestedFileName = "admin-device.req",
                DefaultExtension = "req",
                FileTypeChoices = [new("PKCS#10") { Patterns = ["*.req"] }]
            });
            return file == null || model.Token.IsCancellationRequested ? null : await file.OpenWriteAsync();
        });
    }

    private async void CopyFingerprint(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        if (model.Fingerprint is not { Length: > 0 } fingerprint || TopLevel.GetTopLevel(this)?.Clipboard is not { } clipboard) return;
        try { await clipboard.SetTextAsync(fingerprint); }
        catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException or NotSupportedException)
        {
            model.Message = model.Text.Failed;
        }
    }

    private async void Install(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        var id = model.Id;
        if (TopLevel.GetTopLevel(this) is not { } owner) return;
        try
        {
            var files = await owner.StorageProvider.OpenFilePickerAsync(new()
            {
                Title = model.Text.InstallCert,
                FileTypeFilter = [new("PEM") { Patterns = ["*.cer", "*.crt", "*.pem"] }]
            });
            using var file = files.FirstOrDefault();
            if (file != null) await model.InstallAsync(id, file.OpenReadAsync);
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            model.Message = model.Text.Failed;
        }
    }

}
