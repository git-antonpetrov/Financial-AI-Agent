using System.Windows.Automation;

namespace FinancialAdmin;

/// <summary>Показывает локальную диагностику и управляет установленными пакетами через sidecar.</summary>
public sealed partial class MainWindow
{
    private const string WorkstationRoute = "/api/local/workstation";
    private JsonElement? firstDiagnosis;

    /// <summary>При первом запуске предлагает выбор до входа, при сбое оставляет вход доступным.</summary>
    private async Task CheckWorkstationAsync()
    {
        int session = SessionId;
        try
        {
            var state = await Api.GetAsync(WorkstationRoute);
            if (session != SessionId || closed) return;
            if (state.GetProperty("configured").GetBoolean())
            {
                if (!Authenticated) Render();
                return;
            }
            firstDiagnosis = state;
            if (Authenticated) await NavigateAsync(Section.Workstation);
            else Content = Centered(Stack(
                LabelText(T("Обработка документов", "Document processing"), 22, "Text", true),
                WorkstationPage(),
                Btn(T("Настроить позже", "Set up later"), () =>
                {
                    firstDiagnosis = null;
                    Render();
                    return Task.CompletedTask;
                })));
        }
        catch (Exception)
        {
            if (session == SessionId && !closed)
            {
                if (!Authenticated) Render();
                SetWarning(T("Не удалось проверить параметры обработки. Открой настройки.",
                    "Could not check document processing. Open Settings."));
            }
        }
    }

    /// <summary>Читает состояние станции и обновляет его только после подтверждения локального API.</summary>
    private FrameworkElement WorkstationPage()
    {
        var panel = new StackPanel();
        int session = SessionId;
        var status = LabelText(T("Диагностика…", "Running diagnostics…"), 14, "Muted");
        var cancelHost = new Border { VerticalAlignment = VerticalAlignment.Center };
        var form = new StackPanel();
        panel.Children.Add(Stack(DashboardRow(status, cancelHost), form));
        if (Authenticated) panel.Children.Add(ServerLimitCard());
        panel.Loaded += async (_, _) =>
        {
            var initial = firstDiagnosis;
            firstDiagnosis = null;
            await Run(initial: initial);
        };

        bool Current() => panel.IsLoaded && session == SessionId && !closed;

        async Task CancelTransferAsync(string model, Button? trigger = null, Action? onRequested = null)
        {
            if (trigger is not null) trigger.IsEnabled = false;
            onRequested?.Invoke();
            status.Foreground = Ink("Muted");
            status.Text = T("Отмена установки…", "Cancelling installation…");
            try
            {
                await Api.PostAsync(WorkstationRoute + "/cancel", new { model });
            }
            catch (Exception ex) when (ex is ApiException or HttpRequestException or OperationCanceledException or JsonException)
            {
                // Отказ запроса отмены не прерывает ожидание завершения текущей операции.
            }
        }

        async Task<JsonElement> Install(string model, object settings, Action onCancelRequested)
        {
            const int maxPollFailures = 5;
            Button cancelButton = null!;
            cancelButton = Btn(T("Отменить", "Cancel"), () => CancelTransferAsync(model, cancelButton, onCancelRequested));
            cancelHost.Child = cancelButton;
            var operation = Api.InstallAsync(settings);
            int pollFailures = 0;
            try
            {
                while (Current() && !operation.IsCompleted)
                {
                    if (await Task.WhenAny(operation, Task.Delay(750)) == operation) break;
                    if (!Current()) break;
                    try
                    {
                        var transfer = await Api.TransferAsync(model);
                        pollFailures = 0;
                        if (!Current() || operation.IsCompleted || transfer.ValueKind != JsonValueKind.Object
                            || !transfer.TryGetProperty("file", out var file) || file.ValueKind != JsonValueKind.String) continue;
                        if (string.IsNullOrEmpty(file.GetString()))
                        {
                            status.Text = T("Контрольный прогон и проверка пакета…", "Testing and verifying the package…");
                            continue;
                        }
                        if (!transfer.TryGetProperty("received", out var received) || received.ValueKind != JsonValueKind.Number
                            || !received.TryGetInt64(out long done) || !transfer.TryGetProperty("total", out var size)
                            || size.ValueKind != JsonValueKind.Number || !size.TryGetInt64(out long total)) continue;
                        string amount = $"{done / 1048576d:N1}" + (total > 0 ? $" / {total / 1048576d:N1}" : "");
                        status.Text = $"{model} · {file.GetString()} · {amount} " + T("МиБ", "MiB");
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    catch (Exception ex) when (ex is HttpRequestException or ApiException or OperationCanceledException
                        or JsonException)
                    {
                        // Отказ опроса не прерывает выполняемую установку; цикл прекращается после серии сбоев подряд.
                        if (++pollFailures >= maxPollFailures) break;
                    }
                }
                return await operation;
            }
            finally
            {
                cancelHost.Child = null;
            }
        }

        async Task Run(string? action = null, string location = "server", string model = "", int limit = 0, int transfer = 0,
            JsonElement? initial = null)
        {
            form.IsEnabled = false;
            status.Foreground = Ink("Muted");
            status.Text = T("Выполняется…", "Working…");
            bool cancelRequested = false;
            try
            {
                var settings = new { action, location, model, limit, transfer_limit = transfer };
                var state = action switch
                {
                    null => initial ?? await Api.GetAsync(WorkstationRoute),
                    "install" or "repair" => await Install(model, settings, () => cancelRequested = true),
                    _ => await Api.PostAsync(WorkstationRoute, settings)
                };
                if (!Current()) return;
                if (!Authenticated && action == "save" && state.GetProperty("configured").GetBoolean()) Render();
                else Show(state, action is null or "save" ? null : (location, model, limit, transfer));
            }
            catch (ApiException ex) when (ex.Status == 409 && action is "install" or "repair" && cancelRequested)
            {
                if (!Current()) return;
                string cancelledText = T("Установка модели отменена.", "Model installation cancelled.");
                try
                {
                    var refreshed = await Api.GetAsync(WorkstationRoute);
                    if (!Current()) return;
                    Show(refreshed, (location, model, limit, transfer));
                }
                catch (Exception)
                {
                    // Показывает сообщение об отмене даже если повторное чтение состояния не удалось.
                }
                status.Foreground = Ink("Muted");
                status.Text = cancelledText;
            }
            catch (Exception ex)
            {
                if (!Current()) return;
                status.Foreground = Ink("Error");
                status.Text = ex is ApiException { Status: 400 or 409 or 422 or 503 } ? ex.Message
                    : T("Не удалось выполнить действие. Проверь локальный сервис и повтори попытку.",
                        "Operation failed. Check the local service and try again.");
                if (form.Children.Count == 0)
                    form.Children.Add(Btn(T("Повторить", "Retry"), () => Run()));
            }
            finally
            {
                cancelHost.Child = null;
                form.IsEnabled = true;
            }
        }

        void Show(JsonElement state, (string Location, string Model, int Limit, int Transfer)? draft = null)
        {
            var configured = state.GetProperty("configured").GetBoolean();
            var recommendation = state.GetProperty("recommended_location").GetString();
            var recommendedModel = state.GetProperty("recommended_model").GetString();
            var effectiveLocation = state.TryGetProperty("effective_location", out var effLoc) && effLoc.ValueKind == JsonValueKind.String
                ? effLoc.GetString()
                : configured ? state.GetProperty("location").GetString() : recommendation;
            var effectiveModel = state.TryGetProperty("effective_model", out var effMod) && effMod.ValueKind == JsonValueKind.String
                ? effMod.GetString()
                : configured ? state.GetProperty("model").GetString() : recommendedModel;
            var location = draft?.Location ?? effectiveLocation;
            var selected = draft?.Model ?? effectiveModel;
            var models = state.GetProperty("models").EnumerateArray().ToList();
            if (models.Count == 0) throw new JsonException();
            string Name(JsonElement item) => item.GetProperty("name").GetString()!;
            string Id(JsonElement item) => item.GetProperty("id").GetString()!;
            bool Flag(JsonElement item, string key, bool fallback = false) =>
                item.TryGetProperty(key, out var prop) && prop.ValueKind is JsonValueKind.True or JsonValueKind.False
                    ? prop.GetBoolean() : fallback;
            string[] ReadActions(JsonElement item, string key) =>
                item.TryGetProperty(key, out var prop) && prop.ValueKind == JsonValueKind.Array
                    ? prop.EnumerateArray().Select(x => x.GetString()).OfType<string>().ToArray()
                    : [];
            var modelPicker = new ComboBox { MinWidth = 260, Padding = new Thickness(10, 6, 10, 6) };
            AutomationProperties.SetName(modelPicker, T("Модель коррекции", "Correction model"));
            foreach (var item in models)
                modelPicker.Items.Add(Name(item) + (item.GetProperty("installed").GetBoolean()
                    ? T("   ·   установлена", "   ·   installed") : ""));
            modelPicker.SelectedIndex = Math.Max(0, models.FindIndex(i => Id(i) == selected));
            var server = T("На сервере", "On the server");
            var local = T("На этом компьютере", "On this computer");
            var localOption = new RadioButton { Content = local, Foreground = Ink("Text"), IsChecked = location == "local" };
            var serverOption = new RadioButton { Content = server, Foreground = Ink("Text"), IsChecked = location != "local" };
            var localRule = FileLimit.Read(state, "local");
            var transferRule = FileLimit.Read(state, "transfer");
            var count = localRule.Field(draft?.Limit);
            var transfers = transferRule.Field(draft?.Transfer);
            var transferLabel = T("Одновременные передачи на сервер", "Concurrent transfers to server");
            AutomationProperties.SetName(transfers, transferLabel);
            var limitLabel = T("Одновременно на этом компьютере",
                "Concurrent files on this computer");
            AutomationProperties.SetName(count, limitLabel);
            var size = LabelText("", 14, "Muted");
            var package = new StackPanel();

            Task Submit(string action)
            {
                if (!ValidateLimit(count, localRule, status, out int limit)
                    || !ValidateLimit(transfers, transferRule, status, out int transfer))
                    return Task.CompletedTask;
                var item = models[modelPicker.SelectedIndex];
                if (action == "remove" && MessageBox.Show(this, Name(item),
                    T("Удалить пакет?", "Remove package?"), MessageBoxButton.YesNo, MessageBoxImage.Warning,
                    MessageBoxResult.No) != MessageBoxResult.Yes) return Task.CompletedTask;
                return Run(action, localOption.IsChecked == true ? "local" : "server", Id(item), limit, transfer);
            }

            void Refresh()
            {
                var item = models[modelPicker.SelectedIndex];
                bool compatible = Flag(item, "compatible", Flag(item, "available", true));
                bool readyForLocal = Flag(item, "ready_for_local", Flag(item, "installed") && compatible);
                bool inProgress = Flag(item, "in_progress");
                bool cancellable = Flag(item, "cancellable");
                long bytes = item.TryGetProperty("size_bytes", out var sizeBytes) && sizeBytes.TryGetInt64(out long parsedBytes)
                    ? parsedBytes
                    : item.GetProperty("size").GetInt64();
                string download = bytes > 0 ? $"{bytes / 1073741824d:N2} " + T("ГиБ", "GiB") : T("неизвестно", "unknown");
                size.Text = T($"Примерный объём загрузки — {download}.", $"Estimated download — {download}.");
                if (localOption.IsChecked == true && item.TryGetProperty("provider", out var provider)
                    && provider.GetString() == "huggingface")
                    size.Text += T(" Загрузка с Hugging Face с проверкой SHA-256 каждого файла.",
                        " Downloads from Hugging Face with SHA-256 verification for each file.");
                if (!compatible) size.Text += T(" Пакет для этой системы недоступен.", " Package unavailable for this system.");
                if (serverOption.IsChecked == true)
                    size.Text += T(" В серверном режиме ничего скачивать не нужно.", " Server mode requires no download.");
                else if (!readyForLocal)
                    size.Text += T(" Для локальной обработки установи пакет или переключись на серверный режим.",
                        " Install this package for local processing or switch to server mode.");
                package.Children.Clear();
                var actions = Row();
                var allowed = ReadActions(item, localOption.IsChecked == true ? "actions_local" : "actions_server");
                foreach (var actionName in allowed)
                {
                    string? label = actionName switch
                    {
                        "install" => T("Установить", "Install"),
                        "repair" => T("Восстановить", "Repair"),
                        "verify" => T("Проверить пакет", "Verify package"),
                        "benchmark" => T("Тест обработки", "Benchmark"),
                        "rollback" => T("Откатить", "Roll back"),
                        "remove" => T("Удалить", "Remove"),
                        _ => null
                    };
                    if (label is not null) actions.Children.Add(Btn(label, () => Submit(actionName)));
                }
                if (inProgress && cancellable)
                {
                    Button cancelActive = null!;
                    cancelActive = Btn(T("Отменить", "Cancel"), async () =>
                    {
                        await CancelTransferAsync(Id(item), cancelActive);
                        if (Current()) await Run();
                    });
                    actions.Children.Add(cancelActive);
                }
                package.Children.Add(actions);
            }

            modelPicker.SelectionChanged += (_, _) => Refresh();
            localOption.Checked += (_, _) => Refresh();
            serverOption.Checked += (_, _) => Refresh();
            Refresh();
            var recommendedName = state.TryGetProperty("recommended_model_name", out var recName)
                && recName.ValueKind == JsonValueKind.String
                ? recName.GetString()
                : models.FirstOrDefault(i => Id(i) == recommendedModel) is { ValueKind: JsonValueKind.Object } match
                    ? Name(match) : recommendedModel;
            string suggestion = recommendation == "local" && !string.IsNullOrEmpty(recommendedName)
                ? local + " · " + recommendedName : server;
            var details = state.GetProperty("summary").GetString() ?? "";
            var benchmark = state.GetProperty("benchmark").GetString();
            if (!string.IsNullOrWhiteSpace(benchmark)) details += "\n" + benchmark;
            status.Text = state.GetProperty("message").GetString() ?? "";
            form.Children.Clear();
            form.Children.Add(Stack(
                Card(Stack(LabelText(T("Рекомендуется — ", "Recommended — ") + suggestion, 17, "Text", true),
                    LabelText(details, 14, "Muted"), Row(localOption, serverOption),
                    Row(Btn(T("Повторить диагностику", "Run diagnostics again"), () => Submit("diagnose"))))),
                Card(Stack(LabelText(T("Модель коррекции", "Correction model"), 17, "Text", true),
                    Row(modelPicker), size, package, Row(count, LabelText(limitLabel + RangeLabel(localRule))),
                    Row(transfers, LabelText(transferLabel + RangeLabel(transferRule))))),
                Row(Btn(T("Сохранить выбор", "Save preferences"), () => Submit("save"), true))));
        }
        return panel;
    }

    /// <summary>Меняет общий допуск независимо от локального профиля.</summary>
    private Border ServerLimitCard()
    {
        const string route = "/api/local/documents/processing-limit";
        int session = SessionId;
        var caption = T("Одновременно на сервере", "Concurrent files on the server");
        var count = new TextBox { Width = 75, IsEnabled = false };
        AutomationProperties.SetName(count, caption);
        var status = LabelText(T("Загрузка…", "Loading…"), 14, "Muted");
        FileLimit? rule = null;
        var hint = LabelText("", 14, "Muted");
        StackPanel content = null!;
        Button save = null!;
        save = Btn(T("Сохранить на сервере", "Save on server"), () => Update(true));
        save.IsEnabled = false;
        content = Stack(LabelText(caption, 17, "Text", true),
            hint,
            Row(count, save, Btn(T("Перечитать", "Reload"), () => Update(false))), status);
        content.Loaded += async (_, _) => await Update(false);
        return Card(content);

        async Task Update(bool write)
        {
            if (!content.IsEnabled || !Authenticated || session != SessionId) return;
            int limit = 0;
            if (write && (rule is not { Editable: true } || !ValidateLimit(count, rule, status, out limit))) return;
            content.IsEnabled = false;
            try
            {
                var response = write ? await Api.PostAsync(route, new { limit }) : await Api.GetAsync(route);
                if (!content.IsLoaded || session != SessionId) return;
                rule = FileLimit.Read(response, "server");
                count.Text = rule.Value.ToString();
                hint.Text = T("Для всех администраторов", "For all administrators") + RangeLabel(rule);
                save.IsEnabled = count.IsEnabled = rule.Editable;
                status.Text = write ? T("Сохранено", "Saved") : "";
            }
            catch (ApiException ex) when (ex.Status == 401 && session == SessionId) { SessionEnded(); }
            catch (Exception ex)
            {
                if (ex is ApiException { Status: 403 }) save.IsEnabled = count.IsEnabled = false;
                status.Text = ex is ApiException { Status: 403 }
                    ? T("Недостаточно прав", "Permission denied")
                    : T("Не удалось подтвердить значение. Перечитай настройку.", "Value not confirmed. Reload settings.");
            }
            finally { content.IsEnabled = true; }
        }
    }

    /// <summary>Получает правила ввода и значение одного параметра из ответа локального сервиса.</summary>
    private sealed record FileLimit(int Value, int Min, int Max, string Unit, bool Editable)
    {
        /// <summary>Отклоняет неизвестные единицы измерения вместо подстановки локальных правил.</summary>
        public static FileLimit Read(JsonElement state, string key) =>
            state.GetProperty("limits").GetProperty(key).Deserialize<FileLimit>(DashboardJson) is { Unit: "files" } rule
                ? rule : throw new JsonException();

        /// <summary>Восстанавливает редактируемое значение или показывает текущее при запрете изменения.</summary>
        public TextBox Field(int? draft) => new()
        {
            Text = (Editable ? draft ?? Value : Value).ToString(), Width = 75, IsEnabled = Editable
        };
    }

    /// <summary>Отображает диапазон, полученный от владельца настройки.</summary>
    private string RangeLabel(FileLimit rule) => $" · {rule.Min}–{rule.Max}" + T(" файлов", " files");

    /// <summary>Проверяет поле по диапазону из последнего ответа сервиса.</summary>
    private bool ValidateLimit(TextBox field, FileLimit rule, TextBlock status, out int limit)
    {
        if (int.TryParse(field.Text, out limit) && limit >= rule.Min && limit <= rule.Max) return true;
        status.Foreground = Ink("Error");
        status.Text = T($"Укажи число файлов от {rule.Min} до {rule.Max}.",
            $"Enter a file count from {rule.Min} to {rule.Max}.");
        field.Focus();
        return false;
    }
}
