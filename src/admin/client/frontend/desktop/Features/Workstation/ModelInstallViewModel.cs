namespace FinancialAdmin.Desktop;

/// <summary>Передаёт параметры сохранённой рабочей станции на экран установки локальной модели.</summary>
internal sealed record ModelInstallRequest(string ModelId, string ModelTitle, int Limit, int TransferLimit);

/// <summary>Фиксирует завершённый исход установки для сохранения состояния при смене языка.</summary>
internal enum ModelInstallOutcome { None, Cancelled, Failed }

/// <summary>Управляет загрузкой, проверкой, отменой и повтором установки локальной модели Qwen.</summary>
internal sealed class ModelInstallViewModel(
    bool english,
    LocalApi api,
    ModelInstallRequest request,
    Action completed,
    Action backToDiagnostics) : PageViewModel(english, api)
{
    private const string Endpoint = "/api/local/workstation";
    private bool installing;
    private bool cancelling;
    private bool returning;
    private bool finished;
    private Task? activeInstall;
    private TaskCompletionSource<bool>? cancellation;

    internal Action? SubmissionChanged { get; init; }
    internal int PollIntervalMs { get; init; } = 400;
    internal bool AutoStart { get; init; } = true;
    internal ModelInstallOutcome Outcome { get; private set; } = ModelInstallOutcome.None;

    public DesktopText Text => DesktopText.For(English);
    public string ModelId => request.ModelId;
    public string ModelTitle => request.ModelTitle;
    public string Title => English ? "Installing local model" : "Установка локальной модели";
    public string Subtitle => English
        ? $"Downloading and verifying {ModelTitle} before continuing."
        : $"Загрузка и проверка {ModelTitle} перед продолжением работы.";
    public string CancelLabel => Text.Cancel;
    public string RetryLabel => English ? "Retry" : "Повторить";
    public bool Installing => installing;
    public bool Failed => Outcome == ModelInstallOutcome.Failed;
    internal bool Active => installing || cancelling || returning;
    public bool Indeterminate { get; private set; } = true;
    public double Progress { get; private set; }
    public string CurrentFile { get; private set; } = "";
    public string TransferDetails { get; private set; } = "";
    public string StageText { get; private set; } = "";
    public bool HasFile => CurrentFile.Length > 0;
    public bool HasTransferDetails => TransferDetails.Length > 0;
    public bool CanCancel => installing && !cancelling;
    public bool CanRetry => !installing && !finished && !cancelling && !returning;
    public bool CanReturn => !cancelling && !returning;

    /// <summary>Автоматически запускает установку модели при открытии экрана, если автозапуск разрешён.</summary>
    public override Task RefreshAsync() => AutoStart ? StartInstallAsync() : Task.CompletedTask;

    /// <summary>Восстанавливает локализованный текст прежнего исхода без повторного запуска загрузки.</summary>
    internal void RestoreOutcome(ModelInstallOutcome outcome)
    {
        Outcome = outcome;
        Indeterminate = false;
        if (outcome == ModelInstallOutcome.Cancelled)
        {
            StageText = Text.Cancelled;
            Inform(Text.Cancelled);
        }
        else if (outcome == ModelInstallOutcome.Failed)
        {
            MarkFailed(Text.Failed, Text.Failed);
        }
        NotifyAll();
    }

    /// <summary>Фиксирует ошибку установки, останавливает бегущую анимацию и заполняет ленту целиком.</summary>
    private void MarkFailed(string stageText, string message)
    {
        Outcome = ModelInstallOutcome.Failed;
        Indeterminate = false;
        Progress = 100;
        StageText = stageText;
        Message = message;
    }

    /// <summary>Запускает или повторяет загрузку и проверку выбранной локальной модели.</summary>
    internal Task StartInstallAsync()
    {
        if (installing || cancelling || returning || finished || Token.IsCancellationRequested)
            return activeInstall ?? Task.CompletedTask;
        activeInstall = ExecuteInstallAsync();
        return activeInstall;
    }

    /// <summary>Выполняет запрос установки, опрашивает прогресс и снимает блокировку после успешной проверки пакета.</summary>
    private async Task ExecuteInstallAsync()
    {
        installing = true;
        cancelling = false;
        Outcome = ModelInstallOutcome.None;
        Indeterminate = true;
        Progress = 0;
        CurrentFile = "";
        TransferDetails = "";
        StageText = English ? "Starting download…" : "Запуск загрузки…";
        Message = "";
        NotifyAll();
        SubmissionChanged?.Invoke();

        bool succeeded = false;
        try
        {
            var settings = new
            {
                action = "install",
                model = request.ModelId,
                location = "local",
                limit = request.Limit,
                transfer_limit = request.TransferLimit
            };
            var operation = Api.InstallAsync(settings);
            _ = operation.ContinueWith(task => _ = task.Exception, TaskContinuationOptions.OnlyOnFaulted);
            while (!Token.IsCancellationRequested && !operation.IsCompleted)
            {
                if (await Task.WhenAny(operation, Task.Delay(PollIntervalMs, Token)) == operation
                    || Token.IsCancellationRequested)
                    break;
                await PollProgressAsync(operation);
            }
            var result = await operation;
            if (Token.IsCancellationRequested) return;
            if (!IsModelInstalled(result, request.ModelId))
            {
                MarkFailed(Text.Failed, Text.Failed);
                return;
            }
            finished = true;
            succeeded = true;
            Outcome = ModelInstallOutcome.None;
            Indeterminate = false;
            Progress = 100;
            CurrentFile = "";
            TransferDetails = "";
            StageText = Text.Installed;
        }
        catch (ApiException error) when (error.Status == 409 && cancellation != null)
        {
            if (await cancellation.Task)
            {
                Outcome = ModelInstallOutcome.Cancelled;
                Indeterminate = false;
                StageText = Text.Cancelled;
                Inform(Text.Cancelled);
            }
            else
            {
                MarkFailed(Text.Failed, Text.Failed);
            }
        }
        catch (ApiException error) when (error.Status == 401)
        {
            MarkFailed(Text.SessionDenied, Text.SessionDenied);
            NotifyExpired();
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
            or ApiException or JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            if (Token.IsCancellationRequested) return;
            MarkFailed(Text.Failed, Text.Failed);
        }
        finally
        {
            installing = false;
            cancelling = false;
            cancellation = null;
            activeInstall = null;
            NotifyAll();
            SubmissionChanged?.Invoke();
        }

        if (succeeded && !returning && !Token.IsCancellationRequested) completed();
    }

    /// <summary>Запрашивает текущий прогресс скачивания файла или статус проверки пакета, игнорируя разовые сбои опроса.</summary>
    private async Task PollProgressAsync(Task operation)
    {
        try
        {
            var report = await Api.TransferAsync(request.ModelId);
            if (operation.IsCompleted || Token.IsCancellationRequested || !report.TryGetProperty("file", out var file))
                return;
            string? fileName = file.GetString();
            if (string.IsNullOrEmpty(fileName))
            {
                CurrentFile = "";
                TransferDetails = "";
                Indeterminate = true;
                StageText = Text.TestingPackage;
                NotifyAll();
                return;
            }
            CurrentFile = fileName;
            if (report.TryGetProperty("received", out var bytes) && bytes.TryGetInt64(out long received))
            {
                string unit = English ? "MiB" : "МиБ";
                if (report.TryGetProperty("total", out var size) && size.TryGetInt64(out long total) && total > 0)
                {
                    TransferDetails = $"{received / 1048576d:N1} / {total / 1048576d:N1} {unit}";
                    Progress = Math.Clamp(received * 100d / total, 0, 100);
                    Indeterminate = false;
                }
                else
                {
                    TransferDetails = $"{received / 1048576d:N1} {unit}";
                    Indeterminate = true;
                }
                StageText = English ? "Downloading model files…" : "Загрузка файлов модели…";
            }
            NotifyAll();
        }
        catch (Exception error) when (error is HttpRequestException or ApiException or OperationCanceledException
            or JsonException or IOException or InvalidOperationException)
        {
            // Разовый сбой опроса прогресса не прерывает наблюдение за активной установкой.
        }
    }

    /// <summary>Отменяет активную загрузку выбранной модели через локальный API.</summary>
    internal async Task<bool> CancelAsync()
    {
        if (Token.IsCancellationRequested || !CanCancel || cancellation != null) return false;
        var pending = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        cancellation = pending;
        cancelling = true;
        NotifyAll();
        bool confirmed = false;
        try
        {
            var response = await Api.PostAsync(Endpoint + "/cancel", new { model = request.ModelId }, Token);
            confirmed = response.TryGetProperty("cancelled", out var value) && value.ValueKind == JsonValueKind.True;
            if (confirmed)
            {
                StageText = Text.Cancelled;
                Inform(Text.Cancelled);
            }
            else
            {
                Message = Text.Failed;
            }
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
            or JsonException or ApiException or InvalidOperationException or KeyNotFoundException)
        {
            if (confirmed) Inform(Text.Cancelled);
            else Message = Text.Failed;
        }
        finally
        {
            pending.TrySetResult(confirmed);
            if (!installing || !confirmed)
            {
                cancellation = null;
                cancelling = false;
            }
            NotifyAll();
        }
        return confirmed;
    }

    /// <summary>Отменяет активную загрузку, откатывает станцию на сервер и закрывает экран установки.</summary>
    internal async Task CancelAndExitAsync()
    {
        if (Token.IsCancellationRequested || cancelling || returning) return;
        returning = true;
        NotifyAll();
        SubmissionChanged?.Invoke();
        try
        {
            if (installing)
            {
                var current = activeInstall;
                bool cancelled = await CancelAsync();
                if (current != null && (cancelled || current.IsCompleted)) await current;
            }
            if (!installing && !finished && !Token.IsCancellationRequested)
            {
                try
                {
                    await Api.PostAsync(Endpoint, new
                    {
                        action = "save",
                        model = request.ModelId,
                        location = "server",
                        limit = request.Limit,
                        transfer_limit = request.TransferLimit
                    }, Token);
                }
                catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
                    or ApiException or JsonException or InvalidOperationException or KeyNotFoundException)
                {
                    // Ошибка сохранения не должна запирать пользователя на экране установки.
                }
            }
        }
        finally
        {
            returning = false;
            NotifyAll();
            SubmissionChanged?.Invoke();
        }
        if (finished && !Token.IsCancellationRequested) completed();
        else if (!installing && !finished && !Token.IsCancellationRequested) backToDiagnostics();
    }

    /// <summary>Строго подтверждает наличие установленного пакета в ответе локального сервиса.</summary>
    internal static bool IsModelInstalled(JsonElement result, string modelId)
    {
        if (result.ValueKind != JsonValueKind.Object
            || !result.TryGetProperty("models", out var list)
            || list.ValueKind != JsonValueKind.Array)
            return false;
        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object
                && item.TryGetProperty("id", out var id)
                && id.GetString() == modelId)
                return item.TryGetProperty("installed", out var installed)
                    && installed.ValueKind == JsonValueKind.True;
        }
        return false;
    }

    /// <summary>Уведомляет интерфейс об изменении состояния загрузки и доступности команд.</summary>
    private void NotifyAll() => Changed(null);
}
