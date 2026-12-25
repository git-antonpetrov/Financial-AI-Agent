using System.ComponentModel;

namespace FinancialAdmin.Desktop;

internal sealed record RevisionLink(Guid Id, string Label);

/// <summary>Привязывает выбранный файл к идентификатору заявки независимо от порядка ответов.</summary>
internal sealed class DecisionRow(long id, string agent, string title, string reason, string details,
    RevisionLink[] revisions, bool pending, string choose, Action changed) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public long Id => id;
    public string Agent => agent;
    public required DocumentText Text { get; init; }
    public string Group => $"{Text.Group(Agent)}   ·   #{Id}";
    public required string Name { get; init; }
    public string Title => title;
    public string Reason => reason;
    public string Details => details;
    public RevisionLink[] Revisions => revisions;
    public bool Pending => pending;
    public bool StartsProcessed { get; internal set; }
    public string? FilePath { get; private set; }
    public string FileLabel => FilePath == null ? choose : Path.GetFileName(FilePath);
    public bool Chosen
    {
        get;
        set
        {
            field = pending && value;
            PropertyChanged?.Invoke(this, new(nameof(Chosen)));
            changed();
        }
    }

    /// <summary>Обновляет имя и доступность подтверждения пакета.</summary>
    internal void SetFile(string? path)
    {
        FilePath = path;
        PropertyChanged?.Invoke(this, new(nameof(FileLabel)));
        PropertyChanged?.Invoke(this, new(nameof(FilePath)));
        changed();
    }
}

internal sealed class RequestsViewModel(bool english, LocalApi api) : PageViewModel(english, api)
{
    private const string Route = "/api/local/agent-requests";
    public DocumentText Text { get; } = new(english);
    public Dictionary<string, UploadSource> Sources { get; init; } = [];
    internal Action? SubmissionChanged { get; init; }
    internal bool Submitting { get; private set; }
    internal Action? OpenQueue { get; init; }
    public Action<Guid>? OpenRevision { get; set; }
    public DecisionRow[] Rows { get; private set; } = [];
    public bool NoPending { get; private set; }
    public DecisionRow[] Selection => Rows.Where(row => row.Chosen).ToArray();
    public DecisionRow[] Batch { get; internal set; } = [];
    public bool CanConfirm => Batch.Length > 0 && Batch.All(row => row.FilePath != null);
    internal bool ApprovalAccepted { get; private set; }
    public string Count => $"{Text.Selected} · {Selection.Length}";
    public bool CanDecide => Selection.Length > 0;
    public string Comment { get; set; } = "";
    public string Outcome { get; private set; } = "";

    public override void Dispose()
    {
        base.Dispose();
        ClearBatch();
        Rows = [];
        Comment = Outcome = "";
        OpenRevision = null;
    }

    /// <summary>Удаляет привязки к локальным файлам и комментарий при уходе со страницы решения.</summary>
    internal void ClearBatch()
    {
        foreach (var row in Batch) row.SetFile(null);
        Batch = [];
        Comment = "";
        Changed(nameof(Comment));
        Changed(nameof(CanConfirm));
    }

    private void UpdateCount()
    {
        Changed(nameof(Count));
        Changed(nameof(CanDecide));
        Changed(nameof(CanConfirm));
    }

    /// <summary>Сохраняет строки открытого решения при обновлении страницы с клавиатуры.</summary>
    public override Task RefreshAsync() => Batch.Length == 0 ? RunAsync(ReadAsync) : Task.CompletedTask;

    /// <summary>Разделяет ожидающие и обработанные заявки, сохраняя порядок внутри групп.</summary>
    private async Task ReadAsync()
    {
        var selected = Selection.ToDictionary(row => (row.Id, row.Agent), row => row.FilePath);
        Rows = [];
        NoPending = false;
        Changed(nameof(NoPending));
        Changed(nameof(Rows));
        UpdateCount();
        var response = await Api.GetAsync(Route);
        Token.ThrowIfCancellationRequested();
        var rows = response.EnumerateArray().Select(item =>
        {
            string Field(string key) => item.TryGetProperty(key, out var value) ? value.ToString() : "";
            string Local(string key)
            {
                string preferred = Field(key + (English ? "_en" : "_ru"));
                return string.IsNullOrWhiteSpace(preferred) ? Field(key + (English ? "_ru" : "_en")) : preferred;
            }
            var id = item.GetProperty("id").GetInt64();
            var agent = Field("agent_name");
            var status = Field("status");
            var title = $"#{id} · {agent} · {Local("document_name")}";
            string decision = status switch { "pending" => Text.Pending, "approved" => Text.Approved, "rejected" => Text.Rejected, _ => status };
            var details = $"{decision}   {Field("approved_by")} {Field("approved_at")} {Field("rejected_by")} {Field("rejected_at")}".Trim();
            RevisionLink[] links = item.TryGetProperty("linked_revisions", out var revisions) && revisions.ValueKind == JsonValueKind.Array
                ? revisions.EnumerateArray().Select(link => new RevisionLink(link.GetProperty("revision_id").GetGuid(),
                    $"{link.GetProperty("document_id")} · {link.GetProperty("revision_id")}")).ToArray() : [];
            var row = new DecisionRow(id, agent, title, Local("justification"), details, links, status == "pending",
                Text.ChooseOne, UpdateCount) { Text = Text, Name = Local("document_name") };
            if (row.Pending && selected.TryGetValue((id, agent), out var path))
            {
                row.Chosen = true;
                if (path != null) row.SetFile(path);
            }
            return row;
        }).ToArray();
        if (rows.Any(row => row.Id <= 0) || rows.DistinctBy(row => row.Id).Count() != rows.Length) throw new JsonException();
        Rows = rows.OrderByDescending(row => row.Pending).ToArray();
        if (Rows.FirstOrDefault(row => !row.Pending) is { } first) first.StartsProcessed = true;
        NoPending = !Rows.Any(row => row.Pending);
        Changed(nameof(NoPending));
        Changed(nameof(Rows));
        UpdateCount();
    }

    /// <summary>Разрешает отправку только для однозначно подтверждённых заявок текущего пакета.</summary>
    internal static HashSet<long> Accepted(JsonElement response, long[] ids, bool approve)
    {
        var status = response.GetProperty("status").GetString();
        if (status is not ("ok" or "partial" or "error")) throw new JsonException();
        if (!response.TryGetProperty("results", out var results) || results.ValueKind == JsonValueKind.Null ||
            results.GetArrayLength() == 0) return status == "ok" ? [.. ids] : [];
        var seen = new HashSet<long>();
        var accepted = new HashSet<long>();
        foreach (var result in results.EnumerateArray())
        {
            long id = result.GetProperty("request_id").GetInt64();
            if (!ids.Contains(id) || !seen.Add(id)) throw new JsonException();
            bool hasError = result.TryGetProperty("error", out var error) && !string.IsNullOrEmpty(error.ToString())
                || result.TryGetProperty("error_code", out var errorCode) && !string.IsNullOrEmpty(errorCode.ToString());
            if (result.GetProperty("status").GetString() == (approve ? "approved" : "rejected") && !hasError)
                accepted.Add(id);
        }
        return accepted;
    }

    /// <summary>Сохраняет выбранные файлы, пока ни одна заявка не одобрена.</summary>
    internal Task DecideAsync(bool approve, DecisionRow[]? batch = null) => RunAsync(async () =>
    {
        ApprovalAccepted = false;
        var selection = batch ?? Selection;
        if (selection.Any(row => !row.Pending || !Rows.Contains(row))) { Message = Text.Invalid; return; }
        Outcome = "";
        Changed(nameof(Outcome));
        if (selection.Length == 0 || approve && selection.Any(row =>
            !File.Exists(row.FilePath) || !UploadSource.ValidName(row.FilePath)))
        {
            Message = Text.Invalid;
            return;
        }
        Submitting = true;
        SubmissionChanged?.Invoke();
        bool queued;
        try { queued = await SubmitAsync(selection, approve); }
        finally
        {
            Submitting = false;
            if (!Token.IsCancellationRequested) SubmissionChanged?.Invoke();
        }
        Token.ThrowIfCancellationRequested();
        if (approve && !ApprovalAccepted) return;
        if (approve) ClearBatch();
        if (queued && OpenQueue != null) OpenQueue();
        else await ReadAsync();
    });

    /// <summary>Разрешает переход в очередь только после постановки каждого файла подтверждённого пакета.</summary>
    private async Task<bool> SubmitAsync(DecisionRow[] selection, bool approve)
    {
        var ids = selection.Select(row => row.Id).ToArray();
        var result = await Api.PostAsync(Route + (approve ? "/approve" : "/reject"), new { request_ids = ids }, Token);
        Token.ThrowIfCancellationRequested();
        var accepted = Accepted(result, ids, approve);
        ApprovalAccepted = approve && accepted.Count > 0;
        int queued = 0;
        var outcomes = new List<string>();
        static bool IsAlreadyProcessed(JsonElement item) =>
            item.TryGetProperty("error_code", out var errorCode) && errorCode.ToString() == "already_processed"
            || item.TryGetProperty("error", out var error) && error.ToString() == "already_processed";

        var conflicts = result.TryGetProperty("results", out var items) && items.ValueKind == JsonValueKind.Array
            ? items.EnumerateArray().Where(IsAlreadyProcessed)
                .Select(item => item.GetProperty("request_id").GetInt64()).ToHashSet() : [];
        foreach (var row in selection)
        {
            string status = conflicts.Contains(row.Id) ? Text.AlreadyProcessed : Text.Failed;
            if (accepted.Contains(row.Id))
            {
                row.Chosen = false;
                status = approve ? Text.Approved : Text.Rejected;
                if (approve)
                {
                    Token.ThrowIfCancellationRequested();
                    var upload = new UploadSource(row.FilePath!, row.Agent, "", "", Comment, row.Id);
                    try
                    {
                        string job = await upload.SubmitAsync(Api, Token);
                        Token.ThrowIfCancellationRequested();
                        Sources[job] = upload;
                        queued++;
                        status += " · " + Text.Queued + " " + job;
                    }
                    catch (Exception ex) when (ex is IOException or HttpRequestException or UnauthorizedAccessException
                        or ApiException { Status: not 401 } or JsonException or KeyNotFoundException or InvalidOperationException)
                    {
                        status += " · " + Text.Upload + " · " + Text.Failed;
                    }
                }
            }
            outcomes.Add($"#{row.Id} · {status}");
            Outcome = string.Join(Environment.NewLine, outcomes);
            Changed(nameof(Outcome));
        }
        return queued == selection.Length && result.GetProperty("status").GetString() == "ok";
    }
}
