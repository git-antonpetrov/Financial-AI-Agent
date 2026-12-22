using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class ApprovalDialog : UserControl
{
    private CancellationTokenSource? toastCts;

    public ApprovalDialog() => InitializeComponent();

    internal Action? Return { get; init; }
    internal TimeSpan ToastDuration { get; set; } = TimeSpan.FromMilliseconds(2500);
    internal TimeSpan ToastFadeDuration { get; set; } = TimeSpan.FromMilliseconds(170);

    /// <summary>Показывает верхний тост ошибки в диалоге с плавным появлением и автоскрытием.</summary>
    internal void ShowToast(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            HideToast();
            return;
        }
        CancelToast();
        var cts = new CancellationTokenSource();
        toastCts = cts;
        Warning.Text = text;
        _ = RunToastAsync(cts);
    }

    /// <summary>Управляет жизненным циклом тоста в диалоге: fade-in, удержание и fade-out.</summary>
    private async Task RunToastAsync(CancellationTokenSource cts)
    {
        try
        {
            ApprovalNotice.IsHitTestVisible = true;
            await Shell.FadeAsync(ApprovalNotice, ApprovalNotice.Opacity, 1, ToastFadeDuration, cts.Token);
            if (ToastDuration > TimeSpan.Zero)
                await Task.Delay(ToastDuration, cts.Token);
            ApprovalNotice.IsHitTestVisible = false;
            await Shell.FadeAsync(ApprovalNotice, ApprovalNotice.Opacity, 0, ToastFadeDuration, cts.Token);
        }
        catch (OperationCanceledException) { }
        finally
        {
            if (toastCts == cts)
            {
                ApprovalNotice.IsHitTestVisible = false;
                ApprovalNotice.Opacity = 0;
                toastCts = null;
            }
            cts.Dispose();
        }
    }

    /// <summary>Скрывает тост диалога и останавливает активный таймер.</summary>
    private void HideToast()
    {
        CancelToast();
        ApprovalNotice.IsHitTestVisible = false;
        ApprovalNotice.Opacity = 0;
    }

    /// <summary>Отменяет активный таймер или анимацию тоста.</summary>
    private void CancelToast()
    {
        var previous = toastCts;
        toastCts = null;
        if (previous == null) return;
        try { previous.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    /// <summary>Останавливает таймер тоста при отсоединении диалога от визуального дерева.</summary>
    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        HideToast();
        base.OnDetachedFromVisualTree(e);
    }

    /// <summary>Выбирает локальный файл только для текущей страницы.</summary>
    private async void Choose(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: DecisionRow row } || TopLevel.GetTopLevel(this) is not { } owner) return;
        var files = await owner.StorageProvider.OpenFilePickerAsync(new() { Title = row.Title });
        if (TopLevel.GetTopLevel(this) == owner && files.FirstOrDefault()?.TryGetLocalPath() is string path) row.SetFile(path);
    }

    /// <summary>Сохраняет файлы и комментарий для повторной попытки при отказе.</summary>
    private async void Confirm(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not RequestsViewModel { Busy: false, CanConfirm: true } model) return;
        HideToast();
        await model.DecideAsync(true, model.Batch);
        if (model.Token.IsCancellationRequested) return;
        if (model.ApprovalAccepted) Return?.Invoke();
        else if (TopLevel.GetTopLevel(this) is Shell shell)
        {
            if (string.IsNullOrEmpty(model.Message) && !string.IsNullOrEmpty(model.Outcome))
                shell.ShowToast(model.Outcome, isError: true);
        }
        else ShowToast(string.IsNullOrEmpty(model.Message) ? model.Outcome : model.Message);
    }

    /// <summary>Возвращает список после отмены решения.</summary>
    private void Cancel(object? sender, RoutedEventArgs e)
    {
        if (DataContext is RequestsViewModel { Busy: false } model)
        {
            HideToast();
            model.Message = "";
            Return?.Invoke();
        }
    }
}
