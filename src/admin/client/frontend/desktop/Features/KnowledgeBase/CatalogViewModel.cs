using System.Globalization;

namespace FinancialAdmin.Desktop;

internal enum CatalogMode { Catalog, Registry }
internal sealed record StatusFilter(int Index, string Label, bool Active);
internal sealed record KeyValueRow(string Label, string Value, bool Good = false, bool Warning = false);
internal sealed record DocumentEntry(string Key, string Title, string Description, Guid? Revision = null,
    string Status = "", string Filename = "", string Hash = "", bool Completed = false)
{
    public string? DetailsLabel { get; init; }
    public string? CancelLabel { get; init; }
    public bool CanCancel { get; init; }
    /// <summary>Показывает подпись отмены на месте кнопки для редакции со статусом cancelled.</summary>
    public bool HasCancelledStatus { get; init; }
    public KeyValueRow[] Details { get; init; } = [];
    public bool IsRevision => Revision != null;
    public bool HasStatus => Status.Length > 0;
    public bool HasDescription => Description.Length > 0;
    public bool HasDetails => Details.Length > 0;
    public bool HasFilename => Filename.Length > 0;
    public bool HasHash => Hash.Length > 0;
    public bool HasFooter => IsRevision || HasHash;
}

/// <summary>Фиксирует фильтры при поиске и сохраняет выбор при обновлении той же страницы.</summary>
internal sealed partial class CatalogViewModel(bool english, LocalApi api) : PageViewModel(english, api)
{
    private const string Route = "/api/local/documents";
    private const int Limit = 20;
    private int offset;
    private long total;
    private string filters = "", search = "";
    public DocumentText Text { get; } = new(english);
    public CatalogMode Mode { get; private set; }
    public bool IsRegistry => Mode == CatalogMode.Registry;
    public bool IsCatalog => Mode == CatalogMode.Catalog;

    /// <summary>Устанавливает исходную вкладку до первичной загрузки данных, например после смены языка.</summary>
    internal void InitializeMode(CatalogMode mode)
    {
        if (Mode == mode) return;
        Mode = mode;
        Changed(nameof(Mode));
        Changed(nameof(IsCatalog));
        Changed(nameof(IsRegistry));
    }
    public string Query { get; set; } = "";
    public int Status { get; set; }
    public int Source { get; set; }
    public int Agent { get; set; }
    public int Justified { get; set; }
    public string Request { get; set; } = "";
    public string Uploader { get; set; } = "";
    public string From { get; set; } = "";
    public string Until { get; set; } = "";
    public string[] SourceOptions => [Text.Source, Text.Manual, Text.ByAgent, Text.Unknown];
    public string[] AgentOptions => [Text.Agent, "main", "bank", "invest", "digital"];
    public string[] JustifiedOptions => [Text.Justified, Text.Yes, Text.No];
    public StatusFilter[] StatusFilters => StatusOptions.Select((label, index) => new StatusFilter(index, label, Status == index)).ToArray();
    private string[] StatusOptions => [Text.All, Text.DocumentStatus("applicable"), Text.DocumentStatus("informational"), Text.DocumentStatus("not_applicable")];
    public DocumentEntry[] Rows { get; private set; } = [];
    public DocumentEntry? Selected { get; set; }
    public bool CanBack => offset > 0;
    public bool CanNext => offset + Limit < total;
    public string Range => Rows.Length == 0 ? $"0 / {total}" : $"{offset + 1}–{offset + Rows.Length} / {total}";

    /// <summary>Очищает фильтры текущей вкладки и возвращает её на первую страницу.</summary>
    internal Task ResetAsync()
    {
        if (Busy || Token.IsCancellationRequested) return Task.CompletedTask;
        if (IsCatalog)
        {
            Status = 0;
            Query = "";
            Changed(nameof(Status));
            Changed(nameof(Query));
            Changed(nameof(StatusFilters));
        }
        else if (IsRegistry)
        {
            Source = Agent = Justified = 0;
            Request = Uploader = From = Until = "";
            foreach (string property in new[] { nameof(Source), nameof(Agent), nameof(Justified), nameof(Request),
                nameof(Uploader), nameof(From), nameof(Until) }) Changed(property);
        }
        return LoadAsync(Mode);
    }

    internal string RegistryFilters()
    {
        static DateTimeOffset? Date(string value) => string.IsNullOrWhiteSpace(value) ? null :
            DateTimeOffset.Parse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);
        var start = Date(From);
        var end = Date(Until);
        if (start >= end || (!string.IsNullOrWhiteSpace(Request) &&
            (!long.TryParse(Request.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id <= 0)))
            throw new FormatException();
        var values = new Dictionary<string, string?>
        {
            ["source_type"] = Source switch { 1 => "manual", 2 => "agent_request", 3 => "unknown", _ => null },
            ["agent_name"] = Agent > 0 && Agent < AgentOptions.Length ? AgentOptions[Agent] : null,
            ["request_id"] = Request.Trim(),
            ["has_justification"] = Justified switch { 1 => "true", 2 => "false", _ => null },
            ["uploaded_by"] = Uploader.Trim(),
            ["uploaded_from"] = start?.UtcDateTime.ToString("O"),
            ["uploaded_to"] = end?.UtcDateTime.ToString("O")
        };
        return string.Concat(values.Where(pair => !string.IsNullOrEmpty(pair.Value))
            .Select(pair => $"&{pair.Key}={Uri.EscapeDataString(pair.Value!)}"));
    }

    public override Task RefreshAsync() => ShowingDetails ? ShowRevisionAsync(revision, originOffset)
        : RunAsync(() => ReadAsync(Mode, offset, filters, search));

    internal Task MoveAsync(int direction) =>
        RunAsync(() => ReadAsync(Mode, offset + Limit * direction, filters, search));

    /// <summary>Загружает первую страницу каталога или истории с текущими фильтрами вкладки.</summary>
    internal Task LoadAsync(CatalogMode mode) => RunAsync(async () =>
    {
        string[] states = ["", "applicable", "informational", "not_applicable"];
        string filter = "";
        if (mode == CatalogMode.Registry)
        {
            try { filter = RegistryFilters(); }
            catch (FormatException) { Message = Text.Invalid; return; }
        }
        if (mode == CatalogMode.Catalog && Status > 0 && Status < states.Length) filter = "&status=" + states[Status];
        await ReadAsync(mode, 0, filter, mode == CatalogMode.Catalog ? Query.Trim() : "");
    });

    private async Task ReadAsync(CatalogMode mode, int start, string filter, string query)
    {
        string suffix = mode switch
        {
            CatalogMode.Registry => "/registry",
            _ => query.Length > 0 ? "/search" : ""
        };
        string url = $"{Route}{suffix}?limit={Limit}&offset={start}{filter}";
        var result = query.Length == 0 ? await Api.GetAsync(url) : await Api.PostAsync(url, new { q = query }, Token);
        Token.ThrowIfCancellationRequested();
        var rows = result.GetProperty("items").EnumerateArray().Select(item => Entry(mode, item)).ToArray();
        var selected = Mode == mode ? Selected?.Key : null;
        total = result.GetProperty("total").GetInt64();
        (Mode, offset, filters, search, Rows) = (mode, start, filter, query, rows);
        Changed(nameof(Rows));
        Selected = rows.FirstOrDefault(item => item.Key == selected) ?? rows.FirstOrDefault();
        foreach (var property in new[] { nameof(Selected), nameof(IsRegistry), nameof(IsCatalog),
            nameof(StatusFilters), nameof(CanBack), nameof(CanNext), nameof(Range) }) Changed(property);
        if (Rows.Length == 0) Inform(Text.Empty);
    }

    /// <summary>Отменяет обработку редакции на сервере и обновляет текущий список.</summary>
    internal Task CancelRevisionAsync(Guid id) => RunAsync(async () =>
    {
        await Api.PostAsync($"{Route}/registry/{id:D}/cancel", token: Token);
        await ReadAsync(Mode, offset, filters, search);
    });

    /// <summary>Собирает строку каталога или истории из ответа локального API.</summary>
    private DocumentEntry Entry(CatalogMode mode, JsonElement item)
    {
        string Field(string key) => item.TryGetProperty(key, out var value) ? value.ToString() : "";
        return mode switch
        {
            CatalogMode.Registry => RegistryEntry(item, Field),
            _ => CatalogEntry(item, Field)
        };
    }

    /// <summary>Строит строку истории по статусу обработки и отдельным полям публикации.</summary>
    private DocumentEntry RegistryEntry(JsonElement item, Func<string, string> field)
    {
        string rawStatus = field("status");
        return new(field("revision_id"), field("filename"), "", item.GetProperty("revision_id").GetGuid(),
            Status: Text.DocumentStatus(rawStatus), Completed: rawStatus is "completed" or "done")
        {
            DetailsLabel = Text.HistoryDetails,
            CancelLabel = Text.CancelRevision,
            CanCancel = rawStatus is "queued" or "needs_review",
            HasCancelledStatus = rawStatus == "cancelled",
            Details = BuildStatusRows(item)
        };
    }

    /// <summary>Строит строку опубликованного каталога по revision_id и legal_status.</summary>
    private DocumentEntry CatalogEntry(JsonElement item, Func<string, string> field)
    {
        Guid revision = item.GetProperty("revision_id").GetGuid();
        string filename = field("filename");
        string legalStatus = field("legal_status");
        string description = string.Join("   ·   ", new[] { field("published_at"), field("created_at") }
            .Where(value => value.Length > 0));
        return new(revision.ToString("D"), filename.Length > 0 ? filename : "—", description, revision,
            Status: Text.DocumentStatus(legalStatus), Hash: field("file_hash"),
            Completed: legalStatus is "applicable" or "informational")
        {
            DetailsLabel = Text.Details
        };
    }
}
