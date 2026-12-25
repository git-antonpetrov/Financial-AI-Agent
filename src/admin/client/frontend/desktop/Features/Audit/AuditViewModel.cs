namespace FinancialAdmin.Desktop;

internal sealed record AuditRow(string Summary, string Metadata, string Hashes, string Status)
{
    public bool Success => Status.Equals("success", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Показывает журнал и результат проверки цепочки независимо при частичном отказе.</summary>
internal sealed class AuditViewModel(bool english, LocalApi api) : PageViewModel(english, api)
{
    public DocumentText Text { get; } = new(english);
    public string EventCount { get; private set; } = "";
    public bool Verified { get; private set; }
    public string Verification { get; private set; } = "";
    public AuditRow[] Entries { get; private set; } = [];

    public override Task RefreshAsync() => RunAsync(async () =>
    {
        Entries = [];
        Verification = EventCount = "";
        Changed(nameof(EventCount));
        Changed(nameof(Entries));
        Changed(nameof(Verification));
        await Task.WhenAll(VerifyAsync(), EntriesAsync());
    });

    private static bool IsIsolatedError(Exception error, CancellationToken token) =>
        error is not ApiException { Status: 401 }
        && !(error is OperationCanceledException && token.IsCancellationRequested)
        && error is IOException or HttpRequestException or OperationCanceledException
            or ApiException or JsonException or InvalidOperationException or KeyNotFoundException
            or FormatException or UnauthorizedAccessException or ArgumentException or OverflowException
            or NotSupportedException;

    private void ReportError(Exception error)
    {
        if (Token.IsCancellationRequested) return;
        var text = DesktopText.For(English);
        if (error is ApiException { Status: 403 })
            Message = text.PermissionDenied;
        else if (!IsError)
            Message = text.RetryOperation;
    }

    private async Task VerifyAsync()
    {
        try
        {
            var data = await Api.GetAsync("/api/local/audit/verify");
            Token.ThrowIfCancellationRequested();
            bool valid = data.TryGetProperty("is_valid", out var value) && value.ValueKind != JsonValueKind.Null
                ? value.GetBoolean() : data.GetProperty("verified").GetBoolean();
            Verified = valid;
            Changed(nameof(Verified));
            Verification = valid ? Text.Verified : Text.Violation;
            if (data.TryGetProperty("total_records", out var count) || data.TryGetProperty("total_events", out count))
                EventCount = $"{Text.Events}: {count}";
            Changed(nameof(EventCount));
            Changed(nameof(Verification));
        }
        catch (Exception error) when (IsIsolatedError(error, Token))
        {
            ReportError(error);
        }
    }

    private async Task EntriesAsync()
    {
        try
        {
            var data = await Api.GetAsync("/api/local/audit/logs?limit=50");
            Token.ThrowIfCancellationRequested();
            Entries = data.GetProperty("items").EnumerateArray().Select(item =>
            {
                string Field(string key) => item.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String
                    ? value.GetString()! : "";
                string date = Field("timestamp");
                if (DateTimeOffset.TryParse(date, out var instant))
                    date = instant.ToLocalTime().ToString("G", System.Globalization.CultureInfo.GetCultureInfo(English ? "en-US" : "ru-RU"));
                string current = Field("record_hash") is { Length: > 0 } hash ? hash : Field("current_hash");
                string previous = Field("prev_hash");
                if (string.IsNullOrEmpty(previous)) previous = "–";
                return new AuditRow($"{Field("actor")}   ·   {Field("action")}",
                    $"{date}   {Field("resource")}   {Field("actor_ip")}", $"{previous}   →   {current}", Field("status"));
            }).ToArray();
            if (Entries.Length == 0 && !IsError) Inform(Text.Empty);
            Changed(nameof(Entries));
        }
        catch (Exception error) when (IsIsolatedError(error, Token))
        {
            ReportError(error);
        }
    }
}
