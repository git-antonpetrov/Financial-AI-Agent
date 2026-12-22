using System.Collections.ObjectModel;
using System.ComponentModel;

namespace FinancialAdmin.Desktop;

/// <summary>Сохраняет исходное основание для повторной передачи файла.</summary>
internal sealed record UploadSource(string Path, string Agent, string Reason, string Language, string Comment, long? Request = null)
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
        Add("agent_name", Agent);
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
    public string Title => Source == null ? id : $"{Path.GetFileName(Source.Path)}   ·   {Text.Group(Source.Agent)}";
    public bool CanCancel => Status is not ("server_processing" or "completed" or "done" or "cancelled" or "error" or "skipped" or "unknown");
    public bool CanOpen => Revision != null || Status == "unknown";
    private string T(string ru, string en) => english ? en : ru;
    private readonly List<string> stages = [];
    private string Message = "", State = "";
    public string StatusLabel => Status switch
    {
        "receiving" => T("Приём файла", "Receiving file"),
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

    /// <summary>Обновляет цепочку этапов и состояние редакции из события локального обработчика.</summary>
    internal void ApplyProgress(JsonElement update)
    {
        Status = update.GetProperty("status").GetString() ?? throw new JsonException();
        Message = update.TryGetProperty("message", out var message) ? message.GetString() ?? "" : "";
        if (Status == "processing" && stages.Count < 64 && Message.Length > 0 && !stages.Contains(Message))
            stages.Add(Message);
        if (Status == "unknown")
            Message = T("Проверь статус в разделе «Редакции».", "Check the status under Revisions.");
        if (!update.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Object) return;
        string Field(string name) => result.TryGetProperty(name, out var value) ? value.GetString() ?? "" : "";
        if (Status is "done" or "server_processing" or "completed")
            Message = Field("processing_state") switch
            {
                "RAW" when result.TryGetProperty("fallback", out var fallback) && fallback.ValueKind == JsonValueKind.True
                    => "Документ передан на сервер для завершения обработки",
                "RAW" => "Оригинал отправлен на сервер",
                "PROCESSED" => "Результат локальной обработки отправлен",
                _ => Message
            };
        if (stages.Count < 64 && Field("stage") is { Length: > 0 } stage && stages.LastOrDefault() != stage) stages.Add(stage);
        var reason = Field("fallback_reason") switch
        {
            "resources" => T("Недостаточно ресурсов", "Insufficient resources"),
            "timeout" => T("Истекло время обработки", "Processing timed out"),
            "mismatch" => T("Результат не соответствует документу", "Result mismatch"),
            "incomplete" => T("Неполный результат", "Incomplete result"),
            "obsolete_pipeline" => T("Устаревшая версия обработки", "Outdated processing version"),
            _ => ""
        };
        State = reason.Length == 0 ? "" : "\n" + reason;
        if (Field("server_status") is { Length: > 0 } state)
            State += "\n" + T("Сервер · ", "Server · ") + Text.DocumentStatus(state);
        if (Field("publication_status") is { Length: > 0 } publication)
            State += "\n" + T("Публикация · ", "Publication · ") + Text.DocumentStatus(publication);
        if (Guid.TryParse(Field("revision_id"), out var revision)) Revision = revision;
        if (Revision != null) State += $"\n{Text.Details} · {Revision}";
    }

    public string Status { get; private set; } = status;

    public bool CanRetry => Source != null && Revision == null && Status is "cancelled" or "error";
    public bool CanStartNew => Source != null && Status is "completed" or "done" or "cancelled" or "error" or "skipped";
    public string Description => Text.TranslateProgress(Message);
    public string StagesLabel => string.Join(" → ", stages.Select(Text.StageName)) + State;

    internal void Update(string next, string? info = null)
    {
        Status = next;
        if (info != null) Message = info;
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
    public string[] Agents { get; } = ["main", "bank", "invest", "digital"];
    public string Agent { get; set; } = "main";
    public string Group => Text.Group(Agent);
    public string[] Groups => Agents.Select(Text.Group).ToArray();
    public int GroupIndex
    {
        get => Array.IndexOf(Agents, Agent);
        set
        {
            if (value < 0 || value >= Agents.Length) return;
            Agent = Agents[value];
            Changed(nameof(Group));
        }
    }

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
            Message = Text.TransferCancelled;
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

    private void Track(string id, string status, UploadSource? source = null)
    {
        if (Token.IsCancellationRequested) return;
        if (source != null) Sources[id] = source;
        var job = Jobs.FirstOrDefault(item => item.Id == id);
        if (job == null)
        {
            job = new UploadJob(id, status, English) { Source = Sources.GetValueOrDefault(id) };
            Jobs.Add(job);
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
        var batch = pending.Select(path => new UploadSource(path, Agent, Reason, Language, Comment)).ToArray();
        await TransferAsync(async token =>
        {
            foreach (var source in batch)
            {
                token.ThrowIfCancellationRequested();
                Track(await source.SubmitAsync(Api, token), "queued", source);
                if (files == pending) Select(pending = pending[1..]);
            }
            Message = Text.Queued;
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
