namespace FinancialAdmin.Desktop;

/// <summary>Сохраняет правила ввода из локального API вместе с редактируемым значением.</summary>
internal sealed class FileCount
{
    public int Min { get; init; }
    public int Max { get; init; }
    public decimal? Value { get; set; }
    public bool Editable { get; init; }
    public string? Unit { get; init; }

    internal int Read() => Value is decimal count && count >= Min && count <= Max && decimal.IsInteger(count)
        ? (int)count : throw new FormatException();

    internal static FileCount Parse(JsonElement data, string key) =>
        data.GetProperty("limits").GetProperty(key).Deserialize<FileCount>(new JsonSerializerOptions(JsonSerializerDefaults.Web))
            is { Unit: "files" } result ? result : throw new JsonException();
}

/// <summary>Ведёт черновик настроек отдельно от подтверждённого состояния пакетов.</summary>
internal sealed class ProcessingSettingsViewModel(bool english, LocalApi api, Action saved) : PageViewModel(english, api)
{
    private const string Endpoint = "/api/local/workstation";
    private const string ServerEndpoint = "/api/local/documents/processing-limit";
    private JsonElement[] models = [];
    private int index = -1;
    private bool local;
    private bool confirm;
    private string? installation;
    private TaskCompletionSource<bool>? cancellation;
    public DesktopText Text => DesktopText.For(English);
    public bool SignedIn { get; private set; }
    public bool Initial { get; private set; }
    public FileCount Files { get; private set; } = new();
    public FileCount Transfers { get; private set; } = new();
    public FileCount Server { get; private set; } = new();
    public string Summary { get; private set; } = "";
    public string[] Names { get; private set; } = [];
    public string Location => Local ? Text.Local : Text.Remote;

    public bool Local
    {
        get => local;
        set { if (local != value) { local = value; ResetSelection(); } }
    }

    public bool Confirm
    {
        get => confirm;
        set { confirm = value; Changed(); }
    }

    public int Index
    {
        get => index;
        set { if (value >= 0 && value < models.Length && index != value) { index = value; ResetSelection(); } }
    }

    private void ResetSelection()
    {
        confirm = false;
        Changed(null);
    }

    private string? Model => Index < 0 ? null : models[Index].GetProperty("id").GetString();
    private bool Allowed(string action) => Index >= 0 && models[Index]
        .GetProperty(Local ? "actions_local" : "actions_server").EnumerateArray().Any(item => item.GetString() == action);

    public bool CanInstall => Allowed("install");
    public bool CanRepair => Allowed("repair");
    public bool CanVerify => Allowed("verify");
    public bool CanBenchmark => Allowed("benchmark");
    public bool CanRollback => Allowed("rollback");
    public bool CanRemove => Allowed("remove");
    public bool CanCancel => installation != null || Index >= 0 && models[Index].GetProperty("cancellable").GetBoolean();

    public string Description
    {
        get
        {
            if (Index < 0) return Text.Unknown;
            var item = models[Index];
            string status = !item.GetProperty("compatible").GetBoolean() ? Text.Unavailable
                : item.GetProperty("installed").GetBoolean() ? Text.Installed : "";
            return $"{item.GetProperty("size_bytes").GetInt64() / 1073741824d:N2} GiB · {status}";
        }
    }

    public override void UpdateState(ApplicationState state) => SignedIn = state.Authenticated;

    public override Task RefreshAsync() => RunAsync(async () =>
    {
        Load(await Api.GetAsync(Endpoint), false);
        if (SignedIn)
        {
            Server = FileCount.Parse(await Api.GetAsync(ServerEndpoint), "server");
            Changed(nameof(Server));
        }
    });

    private void Load(JsonElement data, bool preserve)
    {
        Token.ThrowIfCancellationRequested();
        var selected = preserve ? Model : data.GetProperty("effective_model").GetString();
        Initial = !data.GetProperty("configured").GetBoolean();
        if (!preserve)
        {
            local = data.GetProperty("effective_location").GetString() == "local";
            Files = FileCount.Parse(data, "local");
            Transfers = FileCount.Parse(data, "transfer");
        }
        string recommended = data.GetProperty("recommended_location").GetString() == "local"
            ? Text.Local + " · " + data.GetProperty("recommended_model_name").GetString() : Text.Remote;
        Summary = $"{Text.Recommended} · {recommended}\n{data.GetProperty("summary")}\n{data.GetProperty("benchmark")}";
        Message = data.GetProperty("message").GetString() ?? "";
        models = data.GetProperty("models").EnumerateArray().ToArray();
        Names = models.Select(item => item.GetProperty("name").GetString() ?? "").ToArray();
        index = Array.FindIndex(models, item => item.GetProperty("id").GetString() == selected);
        if (models.Length > 0 && index == -1) index = 0;
        ResetSelection();
    }

    internal Task SaveServerAsync() => RunAsync(async () =>
    {
        if (!SignedIn || !Server.Editable) return;
        Server = FileCount.Parse(await Api.PostAsync(ServerEndpoint, new { limit = Server.Read() }, Token), "server");
        Changed(nameof(Server));
        Message = Text.Saved;
    });

    internal Task SubmitAsync(string action) => RunAsync(async () =>
    {
        if (Model is not { } model || action == "remove" && !Confirm
            || action is not ("save" or "diagnose") && !Allowed(action)) return;
        var settings = new { action, model, location = Local ? "local" : "server", limit = Files.Read(), transfer_limit = Transfers.Read() };
        bool first = Initial;
        JsonElement result;
        if (action is "install" or "repair")
        {
            try { result = await InstallAsync(model, settings); }
            catch (ApiException error) when (error.Status == 409 && cancellation != null)
            {
                if (!await cancellation.Task) throw;
                Message = Text.Cancelled;
                return;
            }
            finally { cancellation = null; }
        }
        else result = await Api.PostAsync(Endpoint, settings, Token);
        Load(result, action != "save");
        if (action == "save" && !Initial)
        {
            Message = Text.Saved;
            if (first) saved();
        }
    });

    private async Task<JsonElement> InstallAsync(string model, object settings)
    {
        installation = model;
        Changed(nameof(CanCancel));
        try
        {
            var operation = Api.InstallAsync(settings);
            while (!Token.IsCancellationRequested && !operation.IsCompleted)
            {
                if (await Task.WhenAny(operation, Task.Delay(600, Token)) == operation || Token.IsCancellationRequested) break;
                try
                {
                    var report = await Api.TransferAsync(model);
                    if (report.TryGetProperty("file", out var file) && report.TryGetProperty("received", out var bytes))
                        Message = $"{file} · {bytes} B";
                }
                catch (Exception error) when (error is HttpRequestException or ApiException or OperationCanceledException
                    or JsonException or IOException or InvalidOperationException)
                {
                    break;
                }
            }
            return await operation;
        }
        finally
        {
            installation = null;
            Changed(nameof(CanCancel));
        }
    }

    internal async Task CancelAsync()
    {
        if (Token.IsCancellationRequested || !CanCancel || cancellation != null) return;
        var pending = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        cancellation = pending;
        bool confirmed = false;
        try
        {
            var response = await Api.PostAsync(Endpoint + "/cancel", new { model = installation ?? Model }, Token);
            confirmed = response.GetProperty("cancelled").GetBoolean();
            if (response.TryGetProperty("state", out var updated)) Load(updated, true);
            else if (confirmed) Load(await Api.GetAsync(Endpoint), true);
            Message = confirmed ? Text.Cancelled : Text.Failed;
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
            or JsonException or ApiException or InvalidOperationException or KeyNotFoundException)
        {
            Message = confirmed ? Text.Cancelled : Text.Failed;
        }
        finally
        {
            pending.TrySetResult(confirmed);
            if (installation == null || !confirmed) cancellation = null;
        }
    }
}
