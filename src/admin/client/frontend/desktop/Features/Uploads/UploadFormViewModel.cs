using System.Collections.ObjectModel;
using System.ComponentModel;

namespace FinancialAdmin.Desktop;

/// <summary>Сохраняет исходное основание для повторной передачи файла.</summary>
internal sealed record UploadSource(string Path, string? Agent, string Reason, string Language, string Comment, long? Request = null)
{
    /// <summary>Проверяет имя файла перед включением в заголовок multipart.</summary>
    internal static bool ValidName(string path) =>
        System.IO.Path.GetFileName(path).IndexOfAny(['\r', '\n', '"']) < 0;

    internal async Task<string> SubmitAsync(LocalApi api, CancellationToken token, string? retry = null, bool fresh = false)
    {
        string name = System.IO.Path.GetFileName(Path);
        if (!ValidName(Path)) throw new ArgumentException(nameof(Path));
        using var file = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.Read, 65536,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var body = new MultipartFormDataContent { HeaderEncodingSelector = (_, _) => System.Text.Encoding.UTF8 };
        var part = new StreamContent(file);
        part.Headers.TryAddWithoutValidation("Content-Disposition", $"form-data; name=\"file\"; filename=\"{name}\"");
        body.Add(part);
        void Add(string key, string value) => body.Add(new StringContent(value), key);
        if (!string.IsNullOrWhiteSpace(Agent)) Add("agent_name", Agent);
        Add("source_type", Request.HasValue ? "agent_request" : "manual");
        if (Request.HasValue) Add("request_ids", Request.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        else if (!string.IsNullOrWhiteSpace(Reason))
        {
            Add("reason", Reason.Trim());
            Add("reason_language", Language);
        }
        if (!string.IsNullOrWhiteSpace(Comment)) Add("operator_comment", Comment.Trim());
        if (fresh) Add("new_upload", "true");
        else if (retry != null) Add("retry_id", retry);
        var result = await api.PostAsync("/api/local/process", body, token);
        return Guid.TryParse(result.GetProperty("job_id").GetString(), out var id) ? id.ToString() : throw new JsonException();
    }
}

/// <summary>Отображает одно задание Python, сохраняя выбор при обновлении прогресса.</summary>
internal sealed class UploadJob(string id, string status, bool english) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public Guid? Revision { get; set; }
    public string Id => id;
    internal UploadSource? Source { get; set; }
    public DocumentText Text { get; } = new(english);
    public string Title => Source == null ? id : Path.GetFileName(Source.Path);
    public bool CanCancel => Status != "server_processing" && !LocalApi.IsUploadTerminal(Status);
    public bool CanOpen => Revision != null || Status == "unknown";
    private string T(string ru, string en) => english ? en : ru;
    private readonly List<string> stages = [];
    private string Message = "";
    private string currentStage = "";
    private string serverStatusCode = "";
    private string publicationStatusCode = "";
    private double maxProgress;
    public string StatusLabel => Status switch
    {
        "receiving" => T("Приём файла", "Receiving file"),
        "needs_review" => Text.NeedsReview,
        "transferring" => T("Передача", "Transferring"),
        "receipt" => T("Ожидание квитанции", "Awaiting receipt"),
        "server_processing" => T("Обработка на сервере", "Server processing"),
        "cancelled" => T("Отменено", "Cancelled"),
        "unknown" => T("Статус неизвестен", "Status unknown"),
        "processing" => T("В процессе", "Processing"),
        "completed" => T("Завершено", "Completed"),
        "done" => T("Отправлено", "Sent"),
        "skipped" => T("Пропущено", "Skipped"),
        "error" => T("Ошибка", "Error"),
        _ => T("В ожидании", "Pending")
    };

    /// <summary>Проверяет пользовательский этап очереди: проверка файла и каскад распознавания.</summary>
    private static bool IsQueueStage(string stage) =>
        stage is "checking" or "validation" or "paddle" or "deepseek" or "qwen";

    /// <summary>Возвращает долю прогресса для известного кода этапа локальной обработки.</summary>
    private static double? StageProgress(string stage) => stage switch
    {
        "checking" or "validation" => 12,
        "paddle" => 38,
        "deepseek" => 62,
        "qwen" => 86,
        "transferring" or "receipt" => 92,
        _ => null
    };

    /// <summary>Сравнивает две подписи без учёта регистра и концевой пунктуации.</summary>
    private static bool SameLabel(string left, string right) =>
        string.Equals(left.Trim().TrimEnd('.'), right.Trim().TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

    /// <summary>Фиксирует достигнутую границу прогресса для текущего статуса без отката назад.</summary>
    private void AdvanceProgress()
    {
        double floor = Status switch
        {
            "completed" or "done" or "skipped" => 100,
            "server_processing" => serverStatusCode switch
            {
                "completed" or "done" => 100,
                "running" or "processing" => 95,
                _ => 92
            },
            "transferring" or "receipt" => 92,
            _ => 0
        };
        if (floor > maxProgress) maxProgress = floor;
    }

    /// <summary>Добавляет уникальный этап обработки и продвигает достигнутый прогресс.</summary>
    private void AddStage(string stage)
    {
        if (string.IsNullOrWhiteSpace(stage)) return;
        if (StageProgress(stage) is { } step && step > maxProgress)
            maxProgress = step;
        if (stages.Count >= 64) return;
        string label = Text.TranslateProgress(stage);
        if (!stages.Contains(stage) && !stages.Any(existing => Text.TranslateProgress(existing) == label))
            stages.Add(stage);
    }

    /// <summary>Обновляет цепочку этапов и состояние редакции из события локального обработчика.</summary>
    internal void ApplyProgress(JsonElement update)
    {
        Status = update.GetProperty("status").GetString() ?? throw new JsonException();
        Message = update.TryGetProperty("message", out var message) ? message.GetString() ?? "" : "";
        if (Status == "unknown")
            Message = T("Проверь статус в разделе «История».", "Check the status under History.");
        if (update.TryGetProperty("result", out var result) && result.ValueKind == JsonValueKind.Object)
        {
            string Field(string name) => result.TryGetProperty(name, out var value) ? value.GetString() ?? "" : "";
            string stage = Field("stage");
            if (stage.Length > 0)
            {
                currentStage = stage;
                AddStage(stage);
            }
            else if (Status == "processing" && Message.Length > 0)
            {
                currentStage = Message;
                AddStage(Message);
            }
            else if (Status != "processing")
            {
                currentStage = "";
            }
            serverStatusCode = Field("server_status");
            publicationStatusCode = Field("publication_status");
            if (Guid.TryParse(Field("revision_id"), out var revision)) Revision = revision;
        }
        else if (Status == "processing" && Message.Length > 0)
        {
            currentStage = Message;
            AddStage(Message);
        }
        else if (Status != "processing")
        {
            currentStage = "";
        }
        AdvanceProgress();
        PropertyChanged?.Invoke(this, new(null));
    }

    public string Status { get; private set; } = status;
    public bool IsSuccess => Status is "completed" or "done";
    public bool IsError => Status == "error";

    public bool CanRetry => Source != null && Revision == null && Status is "cancelled" or "error";
    public bool CanStartNew => Source != null && Status is "completed" or "done" or "cancelled" or "error" or "skipped";
    public bool HasActions => CanOpen || CanCancel || CanRetry || CanStartNew;

    /// <summary>Возвращает текущий процент выполнения задания для сегментной шкалы.</summary>
    public double Progress => Status switch
    {
        "completed" or "done" or "skipped" or "error" or "needs_review" => 100,
        "server_processing" => serverStatusCode switch
        {
            "completed" or "done" => 100,
            "running" or "processing" => Math.Max(95, maxProgress),
            _ => Math.Max(92, maxProgress)
        },
        "transferring" or "receipt" => Math.Max(92, maxProgress),
        "cancelled" or "unknown" => maxProgress,
        _ => maxProgress > 0 ? maxProgress : 8
    };

    /// <summary>Указывает, следует ли отображать бегущий индикатор до появления конкретного этапа.</summary>
    public bool Indeterminate => Status switch
    {
        "transferring" or "receipt" or "server_processing" or "completed" or "done" or "skipped"
            or "error" or "cancelled" or "unknown" or "needs_review" => false,
        _ => maxProgress <= 0
    };

    /// <summary>Возвращает понятную подпись текущего этапа обработки документа.</summary>
    public string StageLabel => Status switch
    {
        "needs_review" => T("Открой детали ревизии и проверь текст", "Open revision details to review the text"),
        "transferring" => T("Передача на сервер", "Sending to server"),
        "receipt" => T("Ожидание квитанции", "Awaiting receipt"),
        "server_processing" => serverStatusCode switch
        {
            "queued" or "pending" => T("В очереди на сервере", "Queued on server"),
            "running" or "processing" => IsQueueStage(currentStage)
                ? Text.TranslateProgress(currentStage)
                : T("Обрабатывается на сервере", "Processing on server"),
            "completed" or "done" => publicationStatusCode == "published"
                ? T("Опубликовано в базе знаний", "Published to knowledge base")
                : T("Обработка завершена", "Processing completed"),
            _ => T("Обработка на сервере", "Server processing")
        },
        "completed" or "done" => publicationStatusCode == "published"
            ? T("Опубликовано в базе знаний", "Published to knowledge base")
            : T("Обработка завершена", "Processing completed"),
        "skipped" => publicationStatusCode == "published"
            ? T("Опубликовано в базе знаний", "Published to knowledge base")
            : T("Пропущено", "Skipped"),
        "error" => T("Ошибка обработки", "Processing failed"),
        "cancelled" => T("Отменено", "Cancelled"),
        "unknown" => T("Проверь статус в разделе «История»", "Check the status under History"),
        "processing" => currentStage.Length > 0
            ? Text.TranslateProgress(currentStage)
            : Message.Length > 0
                ? Text.TranslateProgress(Message)
                : T("Обработка документа", "Processing document"),
        "receiving" => stages.Count > 0
            ? Text.TranslateProgress(stages[^1])
            : T("Приём файла", "Receiving file"),
        _ => stages.Count > 0
            ? Text.TranslateProgress(stages[^1])
            : Message.Length > 0
                ? Text.TranslateProgress(Message)
                : T("В очереди", "Queued")
    };

    /// <summary>Возвращает дополнительную подпись под шкалой без дублирования статуса и этапа.</summary>
    public string DetailNote
    {
        get
        {
            if (Status is "error" or "cancelled")
            {
                string note = Text.TranslateProgress(Message);
                return !string.IsNullOrWhiteSpace(note) && !SameLabel(note, StageLabel) && !SameLabel(note, StatusLabel)
                    ? note
                    : "";
            }
            if (string.IsNullOrWhiteSpace(publicationStatusCode)) return "";
            if (publicationStatusCode == "published"
                && SameLabel(StageLabel, T("Опубликовано в базе знаний", "Published to knowledge base")))
                return "";
            return publicationStatusCode switch
            {
                "published" => T("База знаний: опубликовано", "Knowledge base: published"),
                "unpublished" => T("База знаний: не опубликовано", "Knowledge base: not published"),
                _ => FormatPublicationNote(publicationStatusCode)
            };
        }
    }

    /// <summary>Указывает, есть ли дополнительная подпись для отображения под шкалой прогресса.</summary>
    public bool HasDetailNote => DetailNote.Length > 0;

    /// <summary>Форматирует нестандартный код публикации для компактной строки под шкалой.</summary>
    private string FormatPublicationNote(string code)
    {
        string label = Text.DocumentStatus(code);
        if (string.IsNullOrWhiteSpace(label)) return "";
        string lower = label.ToLowerInvariant();
        return T($"База знаний: {lower}", $"Knowledge base: {lower}");
    }

    /// <summary>Обновляет статус задания и уведомляет интерфейс об изменении свойств.</summary>
    internal void Update(string next, string? info = null)
    {
        Status = next;
        if (info != null) Message = info;
        AdvanceProgress();
        PropertyChanged?.Invoke(this, new(null));
    }
}

/// <summary>Передаёт файлы последовательно и наблюдает очередь, которой управляет Python.</summary>
internal sealed class UploadFormViewModel(bool english, LocalApi api) : PageViewModel(english, api)
{
    public DocumentText Text { get; } = new(english);
    public Dictionary<string, UploadSource> Sources { get; init; } = [];
    public Action? OpenCatalog { get; init; }
    public Action<Guid>? OpenRevision { get; set; }

    public bool Expanded { get; private set; }
    public string ToggleLabel => Expanded ? Text.RemoveReason : Text.AddReason;
    public string QueueTitle => $"{Text.SessionFiles}   ·   {Jobs.Count}";
    public bool HasFiles => files.Length > 0;

    internal void ToggleReason()
    {
        Expanded = !Expanded;
        if (!Expanded)
        {
            Reason = Comment = "";
            Changed(nameof(Reason));
            Changed(nameof(Comment));
        }
        Changed(nameof(Expanded));
        Changed(nameof(ToggleLabel));
    }
    public string[] Languages { get; } = ["ru", "en"];
    public string Language { get; set; } = english ? "en" : "ru";
    public string Reason { get; set; } = "";
    public string Comment { get; set; } = "";
    private string[] files = [];
    public string Names => string.Join(", ", files.Select(Path.GetFileName));
    public ObservableCollection<UploadJob> Jobs { get; } = [];
    public bool Empty => Jobs.Count == 0;
    public UploadJob? Selected
    {
        get;
        set { field = value; Changed(); }
    }
    private CancellationTokenSource? transfer;
    public bool Submitting => transfer != null;
    internal Action? SubmissionChanged { get; init; }

    /// <summary>Управляет передачей файлов в Python и обрабатывает её прерывание.</summary>
    private async Task TransferAsync(Func<CancellationToken, Task> send)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        transfer = stop;
        Changed(nameof(Submitting));
        SubmissionChanged?.Invoke();
        try { await send(stop.Token); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            Inform(Text.TransferCancelled);
        }
        finally
        {
            transfer = null;
            Changed(nameof(Submitting));
            if (!Token.IsCancellationRequested) SubmissionChanged?.Invoke();
        }
    }

    internal void Select(string[] paths)
    {
        files = paths;
        Changed(nameof(Names));
        Changed(nameof(HasFiles));
    }

    public override void UpdateState(ApplicationState state)
    {
        if (Token.IsCancellationRequested) return;
        var active = state.Jobs ?? [];
        foreach (var item in active) Track(item.JobId, item.Status);
        foreach (var old in Jobs.Where(job => !active.Any(item => item.JobId == job.Id)).ToArray())
        {
            Jobs.Remove(old);
            Changed(nameof(Empty));
            Changed(nameof(QueueTitle));
            Sources.Remove(old.Id);
        }
    }

    /// <summary>Добавляет новое задание в начало очереди сеанса и обновляет уже известное без смены порядка.</summary>
    private void Track(string id, string status, UploadSource? source = null)
    {
        if (Token.IsCancellationRequested) return;
        if (source != null) Sources[id] = source;
        var job = Jobs.FirstOrDefault(item => item.Id == id);
        if (job == null)
        {
            job = new UploadJob(id, status, English) { Source = Sources.GetValueOrDefault(id) };
            // Снимок Python идёт в порядке регистрации, поэтому вставка в начало даёт newest-first.
            Jobs.Insert(0, job);
            Changed(nameof(Empty));
            Changed(nameof(QueueTitle));
            _ = ObserveAsync(job);
        }
        else
        {
            job.Source ??= Sources.GetValueOrDefault(id);
            job.Update(source == null ? status : job.Status);
        }
    }

    private async Task ObserveAsync(UploadJob job)
    {
        try
        {
            await foreach (var item in Api.ProgressAsync(job.Id, Token))
            {
                Token.ThrowIfCancellationRequested();
                job.ApplyProgress(item);
                job.Update(job.Status);
            }
        }
        catch (ApiException error) when (error.Status == 401)
        {
            NotifyExpired();
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or ApiException or OperationCanceledException
            or InvalidOperationException or KeyNotFoundException or JsonException)
        {
            if (!Token.IsCancellationRequested) job.Update(job.Status, Text.Failed);
        }
    }

    public override void Dispose()
    {
        base.Dispose();
        Jobs.Clear();
        Selected = null;
        files = [];
        Comment = Reason = "";
        OpenRevision = null;
    }

    internal void Stop() => transfer?.Cancel();

    internal Task SendAsync() => RunAsync(async () =>
    {
        if (files.Length == 0 || files.Any(path => !UploadSource.ValidName(path))) { Message = Text.Invalid; return; }
        string[] pending = files;
        var batch = pending.Select(path => new UploadSource(path, null, Reason, Language, Comment)).ToArray();
        await TransferAsync(async token =>
        {
            foreach (var source in batch)
            {
                token.ThrowIfCancellationRequested();
                Track(await source.SubmitAsync(Api, token), "queued", source);
                if (files == pending) Select(pending = pending[1..]);
            }
            Inform(Text.Queued);
        });
    });

    internal Task CancelAsync() => RunAsync(async () =>
    {
        if (Selected is not { } job) { Message = Text.Invalid; return; }
        await Api.PostAsync($"/api/local/jobs/{Uri.EscapeDataString(job.Id)}/cancel", token: Token);
    });

    internal Task RepeatAsync(bool fresh, Func<Task<string?>> chooseOriginal) => RunAsync(async () =>
    {
        bool Allowed(UploadJob item) => Jobs.Contains(item) && (fresh ? item.CanStartNew : item.CanRetry);
        if (Selected is not { Source: { } source } job || !Allowed(job))
        {
            Message = Text.Invalid;
            return;
        }
        if (!File.Exists(source.Path))
        {
            string? path = await chooseOriginal();
            if (path == null || Token.IsCancellationRequested || Selected != job || !Allowed(job)) return;
            if (!UploadSource.ValidName(path))
            {
                Message = Text.Invalid;
                return;
            }
            source = source with { Path = path };
        }
        await TransferAsync(async token =>
            Track(await source.SubmitAsync(Api, token, job.Id, fresh), "queued", source));
    });
}
