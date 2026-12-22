namespace FinancialAdmin.Desktop;

/// <summary>Связывает сертификат с показанным запросом и оставляет проверку продления в Python.</summary>
internal sealed class EnrollmentViewModel(bool english, LocalApi api) : PageViewModel(english, api)
{
    private const string Endpoint = "/api/local/security/enrollment";
    private bool signedIn;
    internal bool Submitting { get; private set; }
    internal Action? SubmissionChanged { get; init; }
    internal Action? Installed { get; init; }
    public DesktopText Text => DesktopText.For(English);
    public string Status { get; private set; } = "";
    public bool CanRenew { get; private set; }
    public bool CanRequest { get; private set; }
    public string? Id { get; private set; }
    public string? Fingerprint { get; private set; }
    public string? Pem { get; private set; }
    public bool HasPending => Id != null;
    public bool Replace { get; set; }

    public override void UpdateState(ApplicationState state) => signedIn = state.Authenticated;
    public override Task RefreshAsync() => RunAsync(LoadAsync);

    /// <summary>Отдельно отражает наличие действующего сертификата и ожидающего запроса.</summary>
    private async Task LoadAsync()
    {
        var data = await Api.GetAsync(Endpoint);
        Token.ThrowIfCancellationRequested();
        bool supported = data.GetProperty("supported").GetBoolean();
        bool active = data.GetProperty("active").GetBoolean();
        Status = !supported ? Text.Unavailable : active ? Text.Active : Text.NoCertificate;
        if (data.TryGetProperty("reason", out var reason) && Text.CertificateReason(reason.GetString()) is { Length: > 0 } hint)
            Message = hint;
        if (active && data.TryGetProperty("expires_at", out var expiry)
            && DateTimeOffset.TryParse(expiry.GetString(), out var date))
            Status += $" · {date.ToLocalTime():g}";
        CanRenew = signedIn && supported && active && data.TryGetProperty("renewal_due", out var due) && due.GetBoolean();
        Id = Fingerprint = Pem = null;
        Replace = false;
        bool request = supported && (!active || !signedIn);
        if (request && data.TryGetProperty("pending", out var pending) && pending.ValueKind == JsonValueKind.Object)
            SetPending(pending);
        CanRequest = request && !HasPending;
        Changed(null);
    }

    private void SetPending(JsonElement pending)
    {
        Fingerprint = pending.GetProperty("csr_sha256").GetString();
        Pem = pending.GetProperty("csr_pem").GetString();
        Id = pending.GetProperty("request_id").GetString() ?? throw new JsonException();
        CanRequest = Replace = false;
        Changed(null);
    }

    /// <summary>Блокирует переходы до завершения изменения регистрации или отзыва сеанса.</summary>
    private Task ChangeRegistrationAsync(Func<Task> action) => RunAsync(async () =>
    {
        Submitting = true;
        SubmissionChanged?.Invoke();
        try { await action(); }
        finally
        {
            Submitting = false;
            if (!Token.IsCancellationRequested) SubmissionChanged?.Invoke();
        }
    });

    /// <summary>Создаёт или заменяет ожидающую заявку на выпуск.</summary>
    internal Task RequestAsync() => ChangeRegistrationAsync(async () =>
    {
        if (!CanRequest && !(HasPending && Replace)) return;
        var request = await Api.PostAsync(Endpoint + "/request" + (HasPending ? "?replace_pending=true" : ""), null, Token);
        Token.ThrowIfCancellationRequested();
        SetPending(request);
    });

    /// <summary>Продлевает сертификат и обновляет состояние регистрации.</summary>
    internal Task RenewAsync() => ChangeRegistrationAsync(async () =>
    {
        if (!CanRenew) return;
        var result = await Api.PostAsync(Endpoint + "/renew", null, Token);
        Message = result.GetProperty("status").GetString() == "renewed" ? Text.Saved : Text.Failed;
        await LoadAsync();
    });

    /// <summary>Записывает ожидающий запрос на сертификат в поток в формате PEM.</summary>
    internal Task SaveRequestAsync(Func<Task<Stream?>> open) => RunAsync(async () =>
    {
        if (!HasPending || string.IsNullOrWhiteSpace(Pem)) return;
        await using var stream = await open();
        if (stream == null) return;
        Token.ThrowIfCancellationRequested();
        if (stream.CanSeek) stream.SetLength(0);
        await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(Pem), Token);
        await stream.FlushAsync(Token);
        Message = Text.Saved;
    });

    /// <summary>Уведомляет об успешной установке до повторного чтения состояния сертификата.</summary>
    internal Task InstallAsync(string? id, Func<Task<Stream>> open) => ChangeRegistrationAsync(async () =>
    {
        if (id == null || id != Id) return;
        await using var stream = await open();
        var buffer = new byte[32 * 1024 + 1];
        var count = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, Token);
        if (count == 0 || count == buffer.Length) throw new IOException();
        await Api.PostAsync(Endpoint + "/install", new
        {
            request_id = id, certificate_pem = System.Text.Encoding.UTF8.GetString(buffer, 0, count)
        }, Token);
        Token.ThrowIfCancellationRequested();
        Id = Fingerprint = Pem = null;
        Replace = false;
        Changed(null);
        Installed?.Invoke();
        if (!Token.IsCancellationRequested && (signedIn || Installed == null)) await LoadAsync();
    });
}
