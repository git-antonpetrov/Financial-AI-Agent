using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace FinancialAdmin.Desktop;

/// <summary>Ограничивает время жизни команд одним посещением раздела.</summary>
internal abstract class PageViewModel(bool english, LocalApi api) : INotifyPropertyChanged, IDisposable
{
    private readonly CancellationTokenSource lifetime = new();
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

    /// <summary>Исключает повтор команды и не передаёт внутренние сообщения сервера в интерфейс.</summary>
    protected async Task RunAsync(Func<Task> action)
    {
        if (Busy || Token.IsCancellationRequested) return;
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

    public virtual void Dispose()
    {
        lifetime.Cancel();
        Expired = null;
    }
}
