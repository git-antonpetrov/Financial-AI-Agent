namespace FinancialAdmin.Desktop;

internal sealed record RevisionField(string Name, string Value, bool Expanded = false);

/// <summary>Сохраняет фильтры каталога при просмотре редакции и её оснований.</summary>
internal sealed partial class CatalogViewModel
{
    private Guid revision;
    private int originOffset;
    private int originTotal;
    public Action? OpenRequests { get; set; }
    public Action<Guid>? OpenRevision { get; set; }
    public string Filename { get; private set; } = "";
    public string Heading { get; private set; } = "";
    public RevisionField[] Fields { get; private set; } = [];
    public bool ShowingDetails => revision != Guid.Empty;
    public bool Earlier => originOffset > 0;
    public bool Later => originOffset + Limit < originTotal;
    public string OriginRange => $"{Text.Origins} · {Math.Min(originOffset + 1, originTotal)}–{Math.Min(originOffset + Limit, originTotal)} / {originTotal}";

    private string State(JsonElement item)
    {
        string Value(string key) => item.TryGetProperty(key, out var value)
            && value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(value.GetString())
            ? Text.StageName(value.GetString()!) : Text.Empty;
        return $"{Text.Processing} · {Value("stage")}   {Text.Publication} · {Value("publication")}   {Text.Legal} · {Value("legal_status")}";
    }

    internal Task OriginsAsync(int direction) => ShowRevisionAsync(revision, originOffset + direction * Limit);

    internal Task ShowRevisionAsync(Guid id, int start = 0) => RunAsync(async () =>
    {
        var data = await Api.GetAsync($"{Route}/registry/{id:D}?origins_limit={Limit}&origins_offset={start}");
        Token.ThrowIfCancellationRequested();
        if (data.GetProperty("revision_id").GetGuid() != id) throw new JsonException();
        var fields = new List<RevisionField>();
        var origins = data.TryGetProperty("origins", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Select(Origin).ToArray() : [];
        int count = data.TryGetProperty("origins_total", out var total) ? total.GetInt32() : origins.Length;
        fields.Add(new(Text.Origins, origins.Length == 0 ? Text.Empty : string.Join("\n\n", origins), true));
        var labels = new Dictionary<string, string>
        {
            ["text"] = Text.Text, ["structure"] = Text.Structure, ["categories"] = Text.Categories,
            ["requisites"] = Text.References, ["revisions"] = Text.Versions, ["relations"] = Text.Relations,
            ["quality"] = Text.Quality, ["issues"] = Text.Issues
        };
        foreach (var (key, label) in labels)
            if (data.TryGetProperty(key, out var value))
                fields.Add(new(label, value.ValueKind is JsonValueKind.Object or JsonValueKind.Array
                    ? JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true,
                        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }) : value.ToString()));
        string filename = data.GetProperty("filename").GetString() ?? throw new JsonException();
        string heading = $"{filename} · {State(data)}";
        if (data.TryGetProperty("truncated", out var partial) && partial.ValueKind == JsonValueKind.True)
            heading += " · " + Text.Truncated;
        (revision, originOffset, originTotal, Fields, Filename, Heading) = (id, start, count, fields.ToArray(), filename, heading);
        foreach (var property in new[] { nameof(Heading), nameof(ShowingDetails), nameof(Earlier), nameof(Later),
            nameof(OriginRange), nameof(Fields) }) Changed(property);
    });

    private string Origin(JsonElement item)
    {
        string Field(string key) => item.TryGetProperty(key, out var value) ? value.ToString() : "";
        string Local(string key)
        {
            string preferred = Field(key + (English ? "_en" : "_ru"));
            return string.IsNullOrWhiteSpace(preferred) ? Field(key + (English ? "_ru" : "_en")) : preferred;
        }
        var source = Field("source_type") switch { "manual" => Text.Manual, "agent_request" => Text.ByAgent, _ => Text.Unknown };
        string meta = string.Join("   ·   ", new[] { source, Field("uploaded_at"), Field("uploaded_by"),
            Text.Group(Field("agent_name")), Field("request_id"), Field("request_status"), Field("request_version") }
            .Where(s => s.Length > 0));
        string[] parts = [meta, Local("document_name"),
            Field("justification_ru") is { Length: > 0 } ru ? "RU · " + ru : "",
            Field("justification_en") is { Length: > 0 } en ? "EN · " + en : "", Field("manual_reason"),
            Field("manual_language"), Field("operator_comment") is { Length: > 0 } comment ? $"{Text.Comment} · {comment}" : "", Field("approved_by"), Field("approved_at"),
            Field("origin_id"), Field("upload_id")];
        return string.Join("\n", parts.Where(part => part.Length > 0));
    }

    internal Task CloseDetailsAsync()
    {
        revision = Guid.Empty;
        Fields = [];
        Changed(nameof(Fields));
        Changed(nameof(ShowingDetails));
        return Rows.Length == 0 ? LoadAsync(CatalogMode.Registry) : Task.CompletedTask;
    }

    internal Task QueueAsync(bool index) => RunAsync(async () =>
    {
        var action = index ? "reindex" : "reprocess";
        var result = await Api.PostAsync($"{Route}/registry/{revision:D}/{action}", token: Token);
        if (result.GetProperty("status").GetString() != "queued") throw new JsonException();
        Message = Text.Queued;
    });

    /// <summary>Заменяет целевой файл только после успешного получения всего оригинала.</summary>
    internal Task SaveAsync(string path) => RunAsync(async () =>
    {
        string temp = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
        var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, true);
        try
        {
            await using (stream)
                await Api.DownloadAsync($"{Route}/registry/{revision:D}/original", stream, Token);
            Token.ThrowIfCancellationRequested();
            File.Move(temp, path, true);
        }
        finally
        {
            File.Delete(temp);
        }
    });
}
