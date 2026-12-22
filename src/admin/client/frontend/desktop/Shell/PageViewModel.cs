using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace FinancialAdmin.Desktop;

/// <summary>Ограничивает время жизни команд одним посещением раздела.</summary>
internal abstract class PageViewModel(bool english, LocalApi api) : INotifyPropertyChanged, IDisposable
{
    private readonly CancellationTokenSource lifetime = new();
    private CancellationTokenSource? backgroundCts;
    private string message = "";
    public event PropertyChangedEventHandler? PropertyChanged;
    internal event Action? Expired;
    public LocalApi Api => api;
    public bool English => english;
    public CancellationToken Token => lifetime.Token;
    public bool Busy { get; private set; }
    public string Message
    {
        get => message;
        set => SetMessage(value, value.Length > 0 && value != DesktopText.For(English).Saved);
    }
    public bool IsError { get; private set; }

    /// <summary>Показывает информационное сообщение без оформления ошибки.</summary>
    protected void Inform(string value) => SetMessage(value, false);

    /// <summary>Обновляет текст и оформление уведомления одновременно.</summary>
    private void SetMessage(string value, bool error)
    {
        message = value;
        IsError = error;
        Changed(nameof(IsError));
        Changed(nameof(Message));
    }

    protected void Changed([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    protected void NotifyExpired()
    {
        if (!Token.IsCancellationRequested) Expired?.Invoke();
    }

    public virtual Task RefreshAsync() => Task.CompletedTask;
    public virtual void UpdateState(ApplicationState state) { }

    /// <summary>Отменяет активное фоновое обновление, не блокируя пользовательское действие.</summary>
    protected void CancelBackground()
    {
        var current = backgroundCts;
        backgroundCts = null;
        if (current == null) return;
        try { current.Cancel(); }
        catch (ObjectDisposedException) { }
    }

    /// <summary>Исключает повтор пользовательской команды, отменяет активный фоновый запрос и не передаёт внутренние сообщения сервера в интерфейс.</summary>
    protected async Task RunAsync(Func<Task> action)
    {
        if (Busy || Token.IsCancellationRequested) return;
        CancelBackground();
        Busy = true;
        Changed(nameof(Busy));
        Message = "";
        try { await action(); }
        catch (ApiException error) when (error.Status == 401)
        {
            Message = DesktopText.For(English).SessionDenied;
            NotifyExpired();
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
            or ApiException or JsonException or InvalidOperationException or KeyNotFoundException or FormatException
            or UnauthorizedAccessException or ArgumentException or OverflowException or NotSupportedException)
        {
            Message = error is ApiException { Status: 403 }
                ? DesktopText.For(English).PermissionDenied
                : DesktopText.For(English).RetryOperation;
        }
        finally
        {
            Busy = false;
            Changed(nameof(Busy));
        }
    }

    /// <summary>Выполняет фоновое обновление с защитой от параллельного входа без перевода экрана в состояние Busy.</summary>
    protected async Task RunBackgroundAsync(Func<CancellationToken, Task> action)
    {
        if (Busy || backgroundCts != null || Token.IsCancellationRequested) return;
        var cts = CancellationTokenSource.CreateLinkedTokenSource(Token);
        backgroundCts = cts;
        try
        {
            await action(cts.Token);
            if (!cts.Token.IsCancellationRequested && IsError && !string.IsNullOrEmpty(Message))
                Message = "";
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
        }
        catch (ApiException error) when (error.Status == 401)
        {
            if (cts.IsCancellationRequested) return;
            Message = DesktopText.For(English).SessionDenied;
            NotifyExpired();
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
            or ApiException or JsonException or InvalidOperationException or KeyNotFoundException or FormatException
            or UnauthorizedAccessException or ArgumentException or OverflowException or NotSupportedException)
        {
            if (cts.IsCancellationRequested) return;
            Message = error is ApiException { Status: 403 }
                ? DesktopText.For(English).PermissionDenied
                : DesktopText.For(English).RetryOperation;
        }
        finally
        {
            if (ReferenceEquals(backgroundCts, cts)) backgroundCts = null;
            cts.Dispose();
        }
    }

    public virtual void Dispose()
    {
        CancelBackground();
        lifetime.Cancel();
        Expired = null;
    }
}
