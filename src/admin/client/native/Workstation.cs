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
            ApplyUploadLimit(state);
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
        var form = new StackPanel();
        panel.Children.Add(Stack(status, form));
        if (Authenticated) panel.Children.Add(ServerLimitCard());
        panel.Loaded += async (_, _) =>
        {
            var initial = firstDiagnosis;
            firstDiagnosis = null;
            await Run(initial: initial);
        };

        bool Current() => panel.IsLoaded && session == SessionId && !closed;

        async Task<JsonElement> Install(string model, object settings)
        {
            const int maxPollFailures = 5;
            var operation = Api.InstallAsync(settings);
            int pollFailures = 0;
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

        async Task Run(string? action = null, string location = "server", string model = "", int limit = 1,
            JsonElement? initial = null)
        {
            form.IsEnabled = false;
            status.Foreground = Ink("Muted");
            status.Text = T("Выполняется…", "Working…");
            try
            {
                var settings = new { action, location, model, limit };
                var state = action switch
                {
                    null => initial ?? await Api.GetAsync(WorkstationRoute),
                    "install" or "repair" => await Install(model, settings),
                    _ => await Api.PostAsync(WorkstationRoute, settings)
                };
                if (!closed && session == SessionId && action == "save") ApplyUploadLimit(state);
                if (!Current()) return;
                if (action is null) ApplyUploadLimit(state);
                if (!Authenticated && action == "save" && state.GetProperty("configured").GetBoolean()) Render();
                else Show(state, action is null or "save" ? null : (location, model, limit));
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
            finally { form.IsEnabled = true; }
        }

        void Show(JsonElement state, (string Location, string Model, int Limit)? draft = null)
        {
            var configured = state.GetProperty("configured").GetBoolean();
            var recommendation = state.GetProperty("recommended_location").GetString();
            var recommendedModel = state.GetProperty("recommended_model").GetString();
            var location = draft?.Location ?? (configured ? state.GetProperty("location").GetString() : recommendation);
            var selected = draft?.Model ?? (configured ? state.GetProperty("model").GetString() : recommendedModel);
            var models = state.GetProperty("models").EnumerateArray().ToList();
            if (models.Count == 0) throw new JsonException();
            string Name(JsonElement item) => item.GetProperty("name").GetString()!;
            string Id(JsonElement item) => item.GetProperty("id").GetString()!;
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
            var count = new TextBox { Text = (draft?.Limit ?? state.GetProperty("limit").GetInt32()).ToString(), Width = 75 };
            var limitLabel = T("Одновременно на этом компьютере",
                "Concurrent files on this computer");
            AutomationProperties.SetName(count, limitLabel);
            var size = LabelText("", 14, "Muted");
            var package = new StackPanel();

            Task Submit(string action)
            {
                if (!int.TryParse(count.Text, out var limit) || limit is < 1 or > 32)
                {
                    status.Foreground = Ink("Error");
                    status.Text = T("Укажи число файлов от 1 до 32.", "Enter a file count from 1 to 32.");
                    count.Focus();
                    return Task.CompletedTask;
                }
                var item = models[modelPicker.SelectedIndex];
                if (action == "remove" && MessageBox.Show(this, Name(item),
                    T("Удалить пакет?", "Remove package?"), MessageBoxButton.YesNo, MessageBoxImage.Warning,
                    MessageBoxResult.No) != MessageBoxResult.Yes) return Task.CompletedTask;
                return Run(action, localOption.IsChecked == true ? "local" : "server", Id(item), limit);
            }

            void Refresh()
            {
                var item = models[modelPicker.SelectedIndex];
                bool installed = item.GetProperty("installed").GetBoolean();
                bool available = item.GetProperty("available").GetBoolean();
                long bytes = item.GetProperty("size").GetInt64();
                string download = bytes > 0 ? $"{bytes / 1073741824d:N2} " + T("ГиБ", "GiB") : T("неизвестно", "unknown");
                size.Text = T($"Примерный объём загрузки — {download}.", $"Estimated download — {download}.");
                if (localOption.IsChecked == true && item.TryGetProperty("provider", out var provider)
                    && provider.GetString() == "huggingface")
                    size.Text += T(" Загрузка с Hugging Face с проверкой SHA-256 каждого файла.",
                        " Downloads from Hugging Face with SHA-256 verification for each file.");
                if (!available) size.Text += T(" Пакет для этой системы недоступен.", " Package unavailable for this system.");
                if (serverOption.IsChecked == true)
                    size.Text += T(" В серверном режиме ничего скачивать не нужно.", " Server mode requires no download.");
                else if (!installed)
                    size.Text += T(" До установки пакета файлы обрабатываются на сервере.",
                        " Files are processed on the server until this package is installed.");
                package.Children.Clear();
                var actions = Row();
                void Add(string label, string action) => actions.Children.Add(Btn(label, () => Submit(action)));
                if (available && localOption.IsChecked == true)
                    Add(installed ? T("Восстановить", "Repair") : T("Установить", "Install"), installed ? "repair" : "install");
                if (installed)
                {
                    Add(T("Проверить пакет", "Verify package"), "verify");
                    Add(T("Тест обработки", "Benchmark"), "benchmark");
                    Add(T("Откатить", "Roll back"), "rollback");
                    Add(T("Удалить", "Remove"), "remove");
                }
                package.Children.Add(actions);
            }

            modelPicker.SelectionChanged += (_, _) => Refresh();
            localOption.Checked += (_, _) => Refresh();
            serverOption.Checked += (_, _) => Refresh();
            Refresh();
            var recommended = models.FindIndex(i => Id(i) == recommendedModel);
            string suggestion = recommendation == "local" && recommended >= 0 ? local + " · " + Name(models[recommended]) : server;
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
                    Row(modelPicker), size, package, Row(count, LabelText(limitLabel)))),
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
        StackPanel content = null!;
        Button save = null!;
        save = Btn(T("Сохранить на сервере", "Save on server"), () => Update(true));
        save.IsEnabled = false;
        content = Stack(LabelText(caption, 17, "Text", true),
            LabelText(T("От 1 до 32 файлов. Настройка действует для всех администраторов.",
                "1–32 files. Applies to all administrators."), 14, "Muted"),
            Row(count, save, Btn(T("Перечитать", "Reload"), () => Update(false))), status);
        content.Loaded += async (_, _) => await Update(false);
        return Card(content);

        async Task Update(bool write)
        {
            if (!content.IsEnabled || !Authenticated || session != SessionId) return;
            int limit = 0;
            if (write && (!int.TryParse(count.Text, out limit) || limit is < 1 or > 32))
            {
                status.Text = T("Укажи число файлов от 1 до 32.", "Enter a file count from 1 to 32.");
                count.Focus();
                return;
            }
            content.IsEnabled = false;
            try
            {
                var response = write ? await Api.PostAsync(route, new { limit }) : await Api.GetAsync(route);
                if (!content.IsLoaded || session != SessionId) return;
                count.Text = response.GetProperty("limit").GetInt32().ToString();
                save.IsEnabled = count.IsEnabled = true;
                status.Text = write ? T("Сохранено", "Saved") : "";
            }
            catch (ApiException ex) when (ex.Status == 401 && session == SessionId) { SessionEnded(); }
            catch (Exception ex)
            {
                status.Text = ex is ApiException { Status: 403 }
                    ? T("Недостаточно прав", "Permission denied")
                    : T("Не удалось подтвердить значение. Перечитай настройку.", "Value not confirmed. Reload settings.");
            }
            finally { content.IsEnabled = true; }
        }
    }
}
