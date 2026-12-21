namespace FinancialAdmin.Desktop;

internal sealed record AuditRow(string Summary, string Metadata, string Hashes);

/// <summary>Показывает журнал и результат проверки цепочки независимо при частичном отказе.</summary>
internal sealed class AuditViewModel(bool english, LocalApi api) : PageViewModel(english, api)
{
    public DocumentText Text { get; } = new(english);
    public string Verification { get; private set; } = "";
    public AuditRow[] Entries { get; private set; } = [];

    public override Task RefreshAsync() => RunAsync(async () =>
    {
        Entries = [];
        Verification = "";
        Changed(nameof(Entries));
        Changed(nameof(Verification));
        await Task.WhenAll(VerifyAsync(), EntriesAsync());
    });

    private async Task VerifyAsync()
    {
        var data = await Api.GetAsync("/api/local/audit/verify");
        Token.ThrowIfCancellationRequested();
        bool valid = data.TryGetProperty("is_valid", out var value) && value.ValueKind != JsonValueKind.Null
            ? value.GetBoolean() : data.GetProperty("verified").GetBoolean();
        Verification = valid ? Text.Verified : Text.Violation;
        if (data.TryGetProperty("total_records", out var count) || data.TryGetProperty("total_events", out count))
            Verification += " · " + count;
        Changed(nameof(Verification));
    }

    private async Task EntriesAsync()
    {
        var data = await Api.GetAsync("/api/local/audit/logs?limit=50");
        Token.ThrowIfCancellationRequested();
        Entries = data.GetProperty("items").EnumerateArray().Select(item =>
        {
            string Field(string key) => item.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()! : "";
            string date = Field("timestamp");
            if (DateTimeOffset.TryParse(date, out var instant))
                date = instant.ToLocalTime().ToString("g", System.Globalization.CultureInfo.GetCultureInfo(English ? "en-US" : "ru-RU"));
            string current = Field("record_hash") is { Length: > 0 } hash ? hash : Field("current_hash");
            return new AuditRow($"{Field("actor")} · {Field("action")} · {Field("status")}",
                $"{date}   {Field("resource")}   {Field("actor_ip")}", $"{Field("prev_hash")} → {current}");
        }).ToArray();
        if (Entries.Length == 0) Message = Text.Empty;
        Changed(nameof(Entries));
    }
}
