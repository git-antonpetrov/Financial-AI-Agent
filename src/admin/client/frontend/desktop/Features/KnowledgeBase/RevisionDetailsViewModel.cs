using Avalonia.Media.Imaging;
using System.ComponentModel;
using System.Globalization;

namespace FinancialAdmin.Desktop;

internal sealed record RevisionField(string Name, string Value, bool Expanded = false);

/// <summary>Хранит один спорный фрагмент редакции и редактируемый текст подтверждения.</summary>
internal sealed class ReviewItem : INotifyPropertyChanged, IDisposable
{
    private string editedText;

    /// <summary>Подготавливает поля ручной проверки и миниатюру оригинала.</summary>
    public ReviewItem(
        string itemId,
        string blockId,
        int? pageNumber,
        string reason,
        string recognizedText,
        string suggestedText,
        int spanStart,
        int spanEnd,
        string pageLabel,
        string reasonLabel,
        string recognizedLabel,
        string correctionLabel,
        string encodedPreview,
        string missingLabel)
    {
        ItemId = itemId;
        BlockId = blockId;
        PageNumber = pageNumber;
        Reason = reason;
        RecognizedText = recognizedText;
        SuggestedText = suggestedText;
        SpanStart = spanStart;
        SpanEnd = spanEnd;
        PageLabel = pageLabel;
        ReasonLabel = reasonLabel;
        RecognizedLabel = recognizedLabel;
        CorrectionLabel = correctionLabel;
        editedText = IsGap ? "" : suggestedText;
        Preview = DecodePreview(encodedPreview);
        MissingLabel = missingLabel;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public string ItemId { get; }
    public string BlockId { get; }
    public int? PageNumber { get; }
    public string Reason { get; }
    public string RecognizedText { get; }
    public string SuggestedText { get; }
    public int SpanStart { get; }
    public int SpanEnd { get; }
    public string PageLabel { get; }
    public bool HasPage => PageLabel.Length > 0;
    public string ReasonLabel { get; }
    public string RecognizedLabel { get; }
    public string CorrectionLabel { get; }

    public bool IsGap => Reason == "ocr_gap";
    public Bitmap? Preview { get; }
    public bool HasPreview => Preview != null;
    public string MissingLabel { get; }

    /// <summary>Проверяет размер миниатюры до декодирования и допускает отсутствие изображения.</summary>
    private static Bitmap? DecodePreview(string encoded)
    {
        if (encoded.Length is 0 or > 2_000_000) return null;
        try
        {
            var bytes = Convert.FromBase64String(encoded);
            if (bytes.Length < 24 || !bytes.AsSpan(0, 8).SequenceEqual(new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 }))
                return null;
            var width = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(16));
            var height = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(20));
            if (width is 0 or > 4096 || height is 0 or > 4096 || width * height > 4_000_000) return null;
            using var stream = new MemoryStream(bytes);
            return new Bitmap(stream);
        }
        catch (Exception error) when (error is FormatException or ArgumentException or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Освобождает миниатюру при замене карточки.</summary>
    public void Dispose() => Preview?.Dispose();

    public string EditedText
    {
        get => editedText;
        set
        {
            if (editedText == value) return;
            editedText = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(EditedText)));
        }
    }
}

/// <summary>Сохраняет фильтры каталога при просмотре редакции и её оснований.</summary>
internal sealed partial class CatalogViewModel
{
    private Guid revision;
    private Guid reviewResultId;
    private int originOffset;
    private int originTotal;
    public Action? OpenRequests { get; set; }
    public Action<Guid>? OpenRevision { get; set; }
    public string Filename { get; private set; } = "";
    public string Heading { get; private set; } = "";
    public KeyValueRow[] StatusRows { get; private set; } = [];
    public bool IsTruncated { get; private set; }
    public RevisionField[] Fields { get; private set; } = [];
    public ReviewItem[] ReviewItems { get; private set; } = [];
    public bool HasReviewItems => ReviewItems.Length > 0;
    public bool HasReviewGaps => ReviewItems.Any(item => item.IsGap);
    private const int MaxReviewItems = 5000;
    public bool ShowingDetails => revision != Guid.Empty;
    public bool HasOriginPagination => originTotal > Limit;
    public bool Earlier => originOffset > 0;
    public bool Later => originOffset + Limit < originTotal;

    private KeyValueRow[] BuildStatusRows(JsonElement item)
    {
        string Raw(string key) => item.TryGetProperty(key, out var value)
            && value.ValueKind == JsonValueKind.String ? value.GetString()?.Trim() ?? "" : "";
        KeyValueRow Row(string label, string key)
        {
            string raw = Raw(key);
            string text = raw.Length > 0 ? Text.StageName(raw) : Text.Empty;
            bool good = raw is "completed" or "done" or "published" or "applicable";
            bool warning = raw is "failed" or "error" or "repealed" or "not_applicable";
            return new(label, text, good, warning);
        }
        return
        [
            Row(Text.Publication, "publication"),
            Row(Text.Legal, "legal_status")
        ];
    }

    internal Task OriginsAsync(int direction) => ShowRevisionAsync(revision, originOffset + direction * Limit);

    internal Task ShowRevisionAsync(Guid id, int start = 0) => RunAsync(() => LoadRevisionAsync(id, start));

    /// <summary>Загружает сведения редакции, покрытие страниц и спорные фрагменты.</summary>
    private async Task LoadRevisionAsync(Guid id, int start)
    {
        var data = await Api.GetAsync($"{Route}/registry/{id:D}?origins_limit={Limit}&origins_offset={start}");
        Token.ThrowIfCancellationRequested();
        if (data.GetProperty("revision_id").GetGuid() != id) throw new JsonException();
        var fields = new List<RevisionField>();
        var origins = data.TryGetProperty("origins", out var list) && list.ValueKind == JsonValueKind.Array
            ? list.EnumerateArray().Select(Origin).ToArray() : [];
        int count = data.TryGetProperty("origins_total", out var total) ? total.GetInt32() : origins.Length;
        fields.Add(new(Text.Origins, origins.Length == 0 ? Text.Empty : string.Join("\n\n", origins), true));
        if (data.TryGetProperty("page_quality", out var pages) && pages.ValueKind == JsonValueKind.Array)
        {
            var coverage = new List<string>();
            var culture = CultureInfo.GetCultureInfo(English ? "en-US" : "ru-RU");
            foreach (var page in pages.EnumerateArray())
            {
                var number = page.GetProperty("page").GetInt32();
                var ratio = page.GetProperty("coverage").GetDouble();
                coverage.Add($"{Text.PageNumber(number)}   ·   {ratio.ToString("P2", culture)}");
            }
            if (coverage.Count > 0) fields.Add(new(Text.Coverage, string.Join("\n", coverage), true));
        }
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
        var reviewCount = data.TryGetProperty("review_items", out var reviewList) && reviewList.ValueKind == JsonValueKind.Array
            ? reviewList.GetArrayLength() : 0;
        if (reviewCount > MaxReviewItems)
            fields.Insert(0, new(Text.NeedsReview, Text.ReviewLimit(reviewCount, MaxReviewItems), true));
        // API принимает только полный набор. Частичное подтверждение оставило бы пропуски без проверки.
        var reviewItems = reviewCount is > 0 and <= MaxReviewItems
            ? reviewList.EnumerateArray().Select(ParseReviewItem).ToArray() : [];
        string filename = data.GetProperty("filename").GetString() ?? throw new JsonException();
        var statusRows = BuildStatusRows(data);
        bool truncated = data.TryGetProperty("truncated", out var partial) && partial.ValueKind == JsonValueKind.True;
        reviewResultId = reviewItems.Length == 0 ? Guid.Empty : data.GetProperty("review_result_id").GetGuid();
        foreach (var old in ReviewItems) old.Dispose();
        (revision, originOffset, originTotal, Fields, ReviewItems, Filename, Heading, StatusRows, IsTruncated) =
            (id, start, count, fields.ToArray(), reviewItems, filename, filename, statusRows, truncated);
        foreach (var property in new[] { nameof(Filename), nameof(Heading), nameof(StatusRows), nameof(IsTruncated),
            nameof(ShowingDetails), nameof(HasOriginPagination), nameof(Earlier), nameof(Later), nameof(Fields),
            nameof(ReviewItems), nameof(HasReviewItems), nameof(HasReviewGaps) }) Changed(property);
    }

    /// <summary>Связывает фрагмент с исходной страницей и границами правки.</summary>
    private ReviewItem ParseReviewItem(JsonElement item)
    {
        string Str(string key) => item.TryGetProperty(key, out var value)
            && value.ValueKind == JsonValueKind.String ? value.GetString() ?? "" : "";
        int? NullableInt(string key) => item.TryGetProperty(key, out var value)
            && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int parsed) ? parsed : null;
        int? pageNumber = NullableInt("page_number");
        string reason = Str("reason");
        return new ReviewItem(
            Str("item_id"),
            Str("block_id"),
            pageNumber,
            reason,
            Str("recognized_text"),
            Str("suggested_text"),
            NullableInt("span_start") ?? 0,
            NullableInt("span_end") ?? 0,
            Text.PageNumber(pageNumber),
            Text.ReviewReason(reason),
            Text.Recognized,
            reason == "ocr_gap" ? Text.GapHint : Text.Correction,
            Str("preview_png"),
            Text.NoPreview);
    }

    /// <summary>Отправляет подтверждённые исправления спорных фрагментов и перезагружает карточку редакции.</summary>
    internal Task ConfirmReviewAsync() => RunAsync(async () =>
    {
        if (revision == Guid.Empty || ReviewItems.Length == 0) return;
        var payload = new
        {
            review_result_id = reviewResultId,
            items = ReviewItems.Select(item => new
            {
                block_id = item.BlockId,
                span_start = item.SpanStart,
                span_end = item.SpanEnd,
                text = item.EditedText
            }).ToArray()
        };
        await Api.PostAsync($"{Route}/registry/{revision:D}/confirm-review", payload, Token);
        await LoadRevisionAsync(revision, originOffset);
        if (Mode == CatalogMode.Registry && Rows.Length > 0)
            await ReadAsync(Mode, offset, filters, search);
    });

    private string Origin(JsonElement item)
    {
        string Field(string key) => item.TryGetProperty(key, out var value)
            && value.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? value.ToString() : "";
        string Local(string key)
        {
            string preferred = Field(key + (English ? "_en" : "_ru"));
            return string.IsNullOrWhiteSpace(preferred) ? Field(key + (English ? "_ru" : "_en")) : preferred;
        }
        string FormatDate(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            var culture = English ? CultureInfo.GetCultureInfo("en-US") : CultureInfo.GetCultureInfo("ru-RU");
            return DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed)
                ? parsed.ToLocalTime().ToString("G", culture)
                : raw;
        }
        var lines = new List<string>();
        void AddLine(string label, string value)
        {
            if (!string.IsNullOrWhiteSpace(value)) lines.Add($"{label}: {value.Trim()}");
        }
        var source = Field("source_type") switch { "manual" => Text.Manual, "agent_request" => Text.ByAgent, _ => Text.Unknown };
        AddLine(Text.Source, source);
        AddLine(Text.Date, FormatDate(Field("uploaded_at")));
        AddLine(Text.Author, Field("uploaded_by"));
        if (Field("agent_name") is { Length: > 0 } agent) AddLine(Text.AgentLabel, Text.Group(agent));
        AddLine(Text.Document, Local("document_name"));
        if (Field("request_id") is { Length: > 0 } requestId)
        {
            string requestStatus = Field("request_status");
            string requestValue = requestStatus.Length > 0 ? $"#{requestId} ({Text.DocumentStatus(requestStatus)})" : $"#{requestId}";
            AddLine(Text.Request, requestValue);
        }
        string reason = Field("manual_reason");
        if (string.IsNullOrWhiteSpace(reason)) reason = Local("justification");
        AddLine(Text.OriginReason, reason);
        AddLine(Text.Comment, Field("operator_comment"));
        AddLine(Text.ApprovedBy, Field("approved_by"));
        AddLine(Text.ApprovedAt, FormatDate(Field("approved_at")));
        return string.Join("\n", lines);
    }

    /// <summary>Освобождает изображения при выходе из каталога.</summary>
    public override void Dispose()
    {
        foreach (var item in ReviewItems) item.Dispose();
        ReviewItems = [];
        base.Dispose();
    }

    /// <summary>Закрывает карточку с освобождением миниатюр.</summary>
    internal Task CloseDetailsAsync()
    {
        revision = Guid.Empty;
        Fields = [];
        foreach (var item in ReviewItems) item.Dispose();
        ReviewItems = [];
        reviewResultId = Guid.Empty;
        StatusRows = [];
        IsTruncated = false;
        Changed(nameof(Fields));
        Changed(nameof(ReviewItems));
        Changed(nameof(HasReviewItems));
        Changed(nameof(HasReviewGaps));
        Changed(nameof(StatusRows));
        Changed(nameof(IsTruncated));
        Changed(nameof(ShowingDetails));
        return Rows.Length == 0 ? LoadAsync(CatalogMode.Registry) : Task.CompletedTask;
    }

    internal Task QueueAsync(bool index) => RunAsync(async () =>
    {
        var action = index ? "reindex" : "reprocess";
        var result = await Api.PostAsync($"{Route}/registry/{revision:D}/{action}", token: Token);
        if (result.GetProperty("status").GetString() != "queued") throw new JsonException();
        Inform(Text.Queued);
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
