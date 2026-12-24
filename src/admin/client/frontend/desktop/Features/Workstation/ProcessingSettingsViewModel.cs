using System.Text.RegularExpressions;

namespace FinancialAdmin.Desktop;

/// <summary>Сохраняет правила ввода из локального API вместе с редактируемым значением.</summary>
internal sealed class FileCount
{
    public int Min { get; init; }
    public int Max { get; init; }
    public decimal? Value { get; set; }
    public bool Editable { get; init; }
    public string? Unit { get; init; }

    internal int? Read() => Value is decimal count && count >= Min && count <= Max && decimal.IsInteger(count)
        ? (int)count : null;

    internal static FileCount Parse(JsonElement data, string key) =>
        data.GetProperty("limits").GetProperty(key).Deserialize<FileCount>(new JsonSerializerOptions(JsonSerializerDefaults.Web))
            is { Unit: "files" } result ? result : throw new JsonException();
}

/// <summary>Ведёт черновик настроек отдельно от подтверждённого состояния пакетов.</summary>
internal sealed class ProcessingSettingsViewModel(
    bool english,
    LocalApi api,
    Action saved,
    Action<ModelInstallRequest>? installRequired = null,
    Action? deferred = null,
    bool deferBlocked = false,
    Action? cancelled = null) : PageViewModel(english, api)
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
    public bool CanDefer => !SignedIn && Initial && !deferBlocked;
    public bool CanDismiss => SignedIn && !deferBlocked;
    public FileCount Files { get; private set; } = new();
    public FileCount Transfers { get; private set; } = new();
    public FileCount Server { get; private set; } = new();
    public string Title => English ? "Device diagnostics" : "Диагностика устройства";
    public string Hint => English
        ? "Check device resources and choose where to process documents."
        : "Проверь ресурсы устройства и выбери, где обрабатывать документы.";
    public string Later => English ? "Set up later" : "Настроить позже";
    public string SaveChoice => English ? "Save selection" : "Сохранить выбор";
    public string LocalLabel => English ? "On this computer" : "На этом компьютере";
    public string SwitchModeLabel => Local
        ? (English ? "Switch to server" : "Переключить на сервер")
        : (English ? "Switch to local" : "Переключить на локальный режим");
    public string StationNote => English
        ? "If you choose local recognition, a recognition model will be installed on this workstation."
        : "При выборе локального распознавания на эту станцию будет установлена модель для распознавания.";
    public string LocalLimit => Range(English ? "Concurrent files on this computer" : "Одновременно на этом компьютере", Files);
    public string TransferLimit => Range(Text.Transfer, Transfers);
    public string ServerLimit => Range(Text.Remote, Server);

    private static string Range(string label, FileCount count) => count.Max > 0 ? $"{label} ({count.Min}–{count.Max})" : label;
    public string Retry => English ? "Repeat" : "Повторить";
    public string Station => English ? "Processing station" : "Станция обработки";
    public string Hardware => English ? "Resources" : "Ресурсы";
    public string Platform { get; private set; } = "";
    public string Processor { get; private set; } = "";
    public string Graphics { get; private set; } = "";
    public string Performance { get; private set; } = "";
    public ResourceGauge[] Gauges { get; private set; } = [];
    public bool Measured { get; private set; }
    public bool Passed { get; private set; }
    public string Status => Passed
        ? (English ? "Diagnostics passed" : "Диагностика пройдена")
        : (English ? "Diagnostics failed" : "Диагностика не пройдена");
    public int LastIndex => Math.Max(0, Names.Length - 1);
    public string ModelName => Index >= 0 ? Names[Index] : Text.Unknown;
    public string ShortModelName => Index >= 0
        ? FormatShortModelName(models[Index].GetProperty("id").GetString(), Names[Index])
        : Text.Unknown;
    public string ModelLabel => $"{Text.Model} ({ShortModelName})";
    public bool MultipleModels => Names.Length > 1;
    public bool SelectedInstalled => Index >= 0
        && models[Index].TryGetProperty("installed", out var value)
        && value.ValueKind == JsonValueKind.True;
    public string Summary { get; private set; } = "";
    public string[] Names { get; private set; } = [];
    public string Location => Local ? Text.Local : Text.Remote;

    public bool Local
    {
        get => local;
        set { if (local != value) { local = value; ResetSelection(); } }
    }

    /// <summary>Переключает режим обработки между локальным устройством и сервером.</summary>
    internal void ToggleMode()
    {
        if (!Busy) Local = !Local;
    }

    internal void Defer()
    {
        if (CanDefer && !Busy) (deferred ?? saved)();
    }

    /// <summary>Закрывает экран настроек без сохранения и возвращает пользователя на предыдущий экран.</summary>
    internal void Dismiss()
    {
        if (CanDismiss && !Busy) (cancelled ?? saved)();
    }

    public bool Remote
    {
        get => !Local;
        set { if (value) Local = false; }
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
            if (!Local || Index < 0) return "";
            var item = models[Index];
            string status = !item.GetProperty("compatible").GetBoolean() ? Text.Unavailable
                : item.GetProperty("installed").GetBoolean() ? Text.Installed : "";
            double gib = item.GetProperty("size_bytes").GetInt64() / 1073741824d;
            string size = English ? $"Estimated download — {gib:N2} GiB." : $"Примерный объём загрузки — {gib:N2} ГиБ.";
            if (status.Length > 0) size += $" · {status}";
            if (item.TryGetProperty("provider", out var provider) && provider.GetString() == "huggingface")
                size += $" · {Text.HubDownload}";
            return size;
        }
    }

    public override void UpdateState(ApplicationState state)
    {
        SignedIn = state.Authenticated;
        Changed(nameof(SignedIn));
        Changed(nameof(CanDefer));
        Changed(nameof(CanDismiss));
    }

    /// <summary>Принимает снимок запуска без повторной диагностики оборудования.</summary>
    internal Task LoadInitialAsync(JsonElement station) => RunAsync(() =>
    {
        Load(station, false);
        return Task.CompletedTask;
    });

    public override Task RefreshAsync() => RunAsync(async () =>
    {
        Load(await Api.GetAsync(Endpoint), false);
        if (SignedIn)
        {
            Server = FileCount.Parse(await Api.GetAsync(ServerEndpoint), "server");
            Changed(nameof(Server));
            Changed(nameof(ServerLimit));
        }
    });

    /// <summary>Возвращает короткое имя модели без суффикса квантизации и с пробелом после Qwen.</summary>
    internal static string FormatShortModelName(string? id, string? name)
    {
        string? normalizedId = id?.Trim().ToLowerInvariant();
        if (normalizedId != null)
        {
            string? known = normalizedId switch
            {
                "qwen3-vl-2b" => "Qwen 3 VL 2B",
                "qwen3-vl-4b" => "Qwen 3 VL 4B",
                "qwen3-vl-8b-instruct" => "Qwen 3 VL 8B Instruct",
                "qwen3-vl-8b-thinking" => "Qwen 3 VL 8B Thinking",
                _ => null
            };
            if (known != null) return known;
        }

        string raw = !string.IsNullOrWhiteSpace(name) ? name.Trim() : (id?.Trim() ?? "");
        if (raw.Length == 0) return "";
        string cleaned = Regex.Replace(raw, @"(?i)(?:[\s\-_]+)I?Q\d+(?:_[A-Z0-9]+)*\b", "");
        if (!cleaned.Contains(' ') && cleaned.Contains('-'))
        {
            cleaned = cleaned.Replace('-', ' ');
            cleaned = Regex.Replace(cleaned, @"(?i)(\d(?:\.\d+)?)b\b", "$1B");
        }
        cleaned = Regex.Replace(cleaned, @"(?i)\bqwen(\d)", "Qwen $1");
        return Regex.Replace(cleaned, @"\s{2,}", " ").Trim();
    }

    /// <summary>Проверяет, что идентификатор входит в каталог выбираемых моделей Qwen.</summary>
    private static bool AllowedModel(string? id) => ModelRank(id) < int.MaxValue;

    /// <summary>Упорядочивает каталог по числу параметров независимо от размера квантизованного пакета.</summary>
    private static int ModelRank(string? id) => id switch
    {
        "qwen3-vl-2b" => 0,
        "qwen3-vl-4b" => 1,
        "qwen3-vl-8b-instruct" => 2,
        "qwen3-vl-8b-thinking" => 3,
        _ => int.MaxValue
    };

    /// <summary>Показывает измеренные ёмкости, не подменяя их текущей нагрузкой.</summary>
    private void ReadDiagnostics(JsonElement data)
    {
        // Читает число при наличии замера в ответе.
        double Number(string key) => data.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetDouble() : 0;

        // Читает доступную часть описания оборудования.
        string Label(string key) => data.TryGetProperty(key, out var value) ? value.ToString() : "";

        const double gib = 1L << 30;
        Measured = true;
        Passed = Number("sample_seconds") > 0 && Number("cores") > 0 && Number("threads") > 0 &&
            Number("ram_total") > 0 && Label("cpu").Length > 0;
        Platform = $"{Label("system")} {Label("architecture")}".Trim();
        Processor = Label("cpu");
        Graphics = Label("gpu") is { Length: > 0 } gpu ? $"GPU  ·  {gpu}" : "";
        var details = new List<string>();
        if (Number("sample_seconds") > 0)
            details.Add($"{(English ? "Test" : "Тест")}  {Number("sample_seconds") * 1000:N0} {(English ? "ms" : "мс")}");
        if (data.TryGetProperty("flags", out var flags) && flags.ValueKind == JsonValueKind.Array)
            details.AddRange(flags.EnumerateArray().Select(item => item.ToString().ToUpperInvariant())
                .Where(flag => flag is "SSE2" or "AVX" or "AVX2" or "NEON" or "ASIMD"));
        Performance = string.Join("  ·  ", details);
        Summary = Passed ? Label("benchmark") : English ? "Incomplete hardware data" : "Характеристики определены частично";
        var gauges = new List<ResourceGauge>();
        if (Number("cores") > 0)
            gauges.Add(ResourceGauge.Count(English ? "CPU cores" : "Ядра процессора", (int)Number("cores")));
        if (Number("threads") > 0)
            gauges.Add(ResourceGauge.Count(English ? "Logical threads" : "Логические потоки", (int)Number("threads")));
        if (Number("ram_total") > 0)
            gauges.Add(ResourceGauge.Capacity(English ? "Available RAM" : "Доступно ОЗУ",
                Number("ram_available") / gib, Number("ram_total") / gib, English));
        if (data.TryGetProperty("disk_free", out _))
            gauges.Add(ResourceGauge.Capacity(English ? "Free disk space" : "Свободно на диске",
                Number("disk_free") / gib, Number("disk_total") / gib, English));
        Gauges = gauges.ToArray();
    }

    /// <summary>Восстанавливает сохранённый выбор либо применяет результат первой диагностики.</summary>
    private void Load(JsonElement data, bool preserve, bool resetStation = false)
    {
        Token.ThrowIfCancellationRequested();
        var selected = preserve && !resetStation ? Model : data.GetProperty("effective_model").GetString();
        Initial = !data.GetProperty("configured").GetBoolean();
        if (!preserve || resetStation)
            local = data.GetProperty("effective_location").GetString() == "local";
        if (!preserve)
        {
            Files = FileCount.Parse(data, "local");
            Transfers = FileCount.Parse(data, "transfer");
        }
        ReadDiagnostics(data);
        Inform(data.GetProperty("message").GetString() ?? "");
        models = data.GetProperty("models").EnumerateArray()
            .Where(item => AllowedModel(item.GetProperty("id").GetString()))
            .OrderBy(item => ModelRank(item.GetProperty("id").GetString())).ToArray();
        Names = models.Select(item => item.GetProperty("name").GetString() ?? "").ToArray();
        index = Array.FindIndex(models, item => item.GetProperty("id").GetString() == selected);
        if (models.Length > 0 && index == -1) index = 0;
        ResetSelection();
    }

    internal Task SaveServerAsync() => RunAsync(async () =>
    {
        if (!SignedIn || !Server.Editable) return;
        if (Server.Read() is not int limit) { Message = Text.FileRange(Server.Min, Server.Max); return; }
        Server = FileCount.Parse(await Api.PostAsync(ServerEndpoint, new { limit }, Token), "server");
        Changed(nameof(Server));
        Changed(nameof(ServerLimit));
        Message = Text.Saved;
    });

    /// <summary>Повторяет первичное чтение при отсутствии каталога и сбрасывает устаревший статус при ошибке связи.</summary>
    internal async Task DiagnoseAsync()
    {
        if (Busy) return;
        Passed = false;
        Measured = false;
        Changed(nameof(Measured));
        if (Model == null) await RefreshAsync();
        else await SubmitAsync("diagnose");
        Measured = true;
        Changed(nameof(Passed));
        Changed(nameof(Status));
        Changed(nameof(Measured));
    }

    /// <summary>Применяет действие к модели, сохраняя черновик лимитов при повторной диагностике.</summary>
    internal Task SubmitAsync(string action) => RunAsync(async () =>
    {
        if (Model is not { } model || action == "remove" && !Confirm
            || action is not ("save" or "diagnose") && !Allowed(action)) return;
        if (Files.Read() is not int limit) { Message = Text.FileRange(Files.Min, Files.Max); return; }
        if (Transfers.Read() is not int transfers) { Message = Text.FileRange(Transfers.Min, Transfers.Max); return; }
        var settings = new { action, model, location = Local ? "local" : "server", limit, transfer_limit = transfers };
        bool first = Initial;
        JsonElement result;
        if (action is "install" or "repair")
        {
            try { result = await InstallAsync(model, settings); }
            catch (ApiException error) when (error.Status == 409 && cancellation != null)
            {
                if (!await cancellation.Task) throw;
                Inform(Text.Cancelled);
                return;
            }
            finally { cancellation = null; }
        }
        else result = await Api.PostAsync(Endpoint, settings, Token);
        Load(result, action != "save", first && action == "diagnose");
        if (action == "save" && !Initial)
        {
            if (Local && !SelectedInstalled && Model is { } selectedModel && installRequired != null)
            {
                installRequired(new ModelInstallRequest(selectedModel, ShortModelName, limit, transfers));
                return;
            }
            Message = Text.Saved;
            saved();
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
                    if (operation.IsCompleted || Token.IsCancellationRequested || !report.TryGetProperty("file", out var file)) continue;
                    if (string.IsNullOrEmpty(file.GetString()))
                    {
                        Inform(Text.TestingPackage);
                        continue;
                    }
                    if (!report.TryGetProperty("received", out var bytes) || !bytes.TryGetInt64(out long received)) continue;
                    string amount = $"{received / 1048576d:N1}";
                    if (report.TryGetProperty("total", out var size) && size.TryGetInt64(out long total) && total > 0)
                        amount += $" / {total / 1048576d:N1}";
                    Inform($"{model} · {file.GetString()} · {amount} {(English ? "MiB" : "МиБ")}");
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
            if (confirmed) Inform(Text.Cancelled);
            else Message = Text.Failed;
        }
        catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
            or JsonException or ApiException or InvalidOperationException or KeyNotFoundException)
        {
            if (confirmed) Inform(Text.Cancelled);
            else Message = Text.Failed;
        }
        finally
        {
            pending.TrySetResult(confirmed);
            if (installation == null || !confirmed) cancellation = null;
        }
    }
}
