using System.Diagnostics;
using System.IO;
using System.Windows.Threading;
using Microsoft.Win32;

namespace FinancialAdmin;

/// <summary>Сохраняет очередь документов при переключении вкладок до завершения сессии.</summary>
public sealed partial class MainWindow
{
    private readonly List<Upload> uploads = [];
    private CancellationTokenSource queueLifetime = new();
    private string selectedAgent = "main";

    /// <summary>Хранит назначение документа, фактическое время работы и последнее событие pipeline.</summary>
    private sealed class Upload(string path, string agent, string reason)
    {
        public string Path { get; set; } = path;
        public string Agent { get; } = agent;
        public string Reason { get; } = reason;
        public CancellationTokenSource? Stop { get; set; }
        public string? JobId { get; set; }
        public Guid? RevisionId { get; set; }
        public bool Terminal => Status is "completed" or "done" or "cancelled" or "error" or "skipped" or "unknown";
        public string Status { get; set; } = "pending";
        public string Message { get; set; } = "В очереди...";
        public List<string> Stages { get; } = [];
        public string State { get; set; } = "";
        public Stopwatch Elapsed { get; } = new();
        public Action? Refresh { get; set; }
    }

    /// <summary>Показывает название коллекции в очереди и заявках.</summary>
    private string AgentName(string name) => name.ToLowerInvariant() switch
    {
        "main" => T("Основная", "General"),
        "bank" => T("Банк", "Banking"),
        "invest" => T("Инвестиции", "Investments"),
        "digital" => T("Цифровой рубль", "Digital ruble"),
        _ => name
    };

    /// <summary>Выбирает коллекцию и показывает список документов с независимыми статусами.</summary>
    private FrameworkElement DocumentsPage()
    {
        var tabs = new WrapPanel();
        foreach (string key in new[] { "main", "bank", "invest", "digital" })
        {
            bool active = key == selectedAgent;
            var tab = Btn(AgentName(key), () =>
            {
                selectedAgent = key;
                return NavigateAsync(Section.Documents);
            });
            tab.Background = Brushes.Transparent;
            tab.Padding = new Thickness(2, 10, 2, 10);
            tab.Foreground = active ? Ink("Text") : Ink("Muted");
            tab.FontWeight = FontWeights.Normal;
            tabs.Children.Add(new Border
            {
                Child = tab, Margin = new Thickness(0, 0, 18, 0), BorderThickness = new Thickness(0, 0, 0, 2),
                BorderBrush = active ? Ink("Accent") : Brushes.Transparent
            });
        }

        var reasonLabel = T("Основание для локальной очереди (необязательно, без секретов)", "Local queue reason (optional, no secrets)");
        var reason = new TextBox { MaxLength = 500 };
        System.Windows.Automation.AutomationProperties.SetName(reason, reasonLabel);
        var choose = Btn(T("Выбрать файлы", "Select files"), () =>
        {
            var picker = new OpenFileDialog { Multiselect = true, Title = T("Документы для RAG", "Documents for RAG") };
            if (picker.ShowDialog(this) == true && Authenticated)
                QueueFiles(picker.FileNames.Select(path => (path, selectedAgent)), reason.Text.Trim());
            return Task.CompletedTask;
        }, true);
        choose.VerticalAlignment = VerticalAlignment.Center;
        var description = Stack(LabelText(AgentName(selectedAgent), 20, "Text", true),
            LabelText(T("Можно выбрать несколько документов одновременно.", "Select one or more documents."), 14, "Muted"));
        var fields = Stack(LabelText(reasonLabel, 13, "Muted"), reason);
        fields.Visibility = Visibility.Collapsed;
        string add = T("Добавить основание для загрузки", "Add upload reason");
        var toggle = new Button { Content = add, HorizontalAlignment = HorizontalAlignment.Left };
        toggle.Click += (_, _) =>
        {
            bool open = fields.Visibility == Visibility.Collapsed;
            fields.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
            toggle.Content = open ? T("Убрать основание", "Remove reason") : add;
            if (open) reason.Focus();
            else reason.Clear();
        };
        var upload = Card(Stack(DashboardRow(description, choose), toggle, fields));

        var queue = Stack(uploads.Select(UploadRow).ToArray());
        if (uploads.Count == 0)
        {
            var empty = LabelText(T("Нет файлов в обработке", "No files in progress"), 15, "Muted");
            empty.HorizontalAlignment = HorizontalAlignment.Center;
            empty.Margin = new Thickness(0, 42, 0, 42);
            queue.Children.Add(Card(empty));
        }
        var heading = LabelText(T("Файлы этого сеанса", "Files in this session") + $"   ·   {uploads.Count}", 18);
        heading.Margin = new Thickness(0, 18, 0, 2);
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        timer.Tick += (_, _) =>
        {
            foreach (var entry in uploads.Where(entry => entry.Elapsed.IsRunning))
                entry.Refresh?.Invoke();
        };
        queue.Loaded += (_, _) => timer.Start();
        queue.Unloaded += (_, _) => timer.Stop();
        return Stack(LabelText(T("Группа действует только в локальной очереди и не влияет на выбор коллекции RAG. Основание не передаётся в серверный журнал.",
            "The group only labels the local queue and does not affect the RAG collection. The reason is not sent to the server log."), 14, "Muted"), tabs, upload, heading, queue);
    }

    /// <summary>Отображает данные одного документа без пересоздания списка при каждом событии.</summary>
    private Border UploadRow(Upload item)
    {
        var statusBadge = Badge("", "Accent");
        var completedBackground = statusBadge.Background;
        var elapsedBadge = Badge("");
        var status = (TextBlock)statusBadge.Child;
        var elapsed = (TextBlock)elapsedBadge.Child;
        var agent = LabelText(AgentName(item.Agent), 13, "Muted");
        agent.Margin = new Thickness(0, 3, 0, 0);
        var message = LabelText("", 13, "Muted");
        message.Margin = new Thickness(0, 17, 0, 0);
        var title = LabelText(Path.GetFileName(item.Path), 15, "Text", true);
        var stages = LabelText("", 13, "Muted");
        var details = new StackPanel { Children = { title, agent } };
        var header = DashboardRow(details, Row(statusBadge, elapsedBadge));
        var cancel = Btn(T("Отменить", "Cancel"), () => CancelUploadAsync(item));
        var retry = Btn(T("Повторить", "Retry"), () => RepeatUploadAsync(item, false));
        var again = Btn(T("Загрузить заново", "Upload as new"), () => RepeatUploadAsync(item, true));
        var revision = new Border();
        var check = Btn(T("Проверить редакцию", "Check revision"), async () =>
        {
            if (item.RevisionId is not { } id) { await NavigateAsync(Section.Catalog); return; }
            await RunDashboardAsync(message, T("Редакция недоступна", "Revision unavailable"), async () =>
            {
                var data = await ReadDashboardAsync<Revision>($"{RegistryRoute}/{id:D}");
                if (revision.IsLoaded && uploads.Contains(item)) revision.Child = RevisionCard(data);
            });
            message.Visibility = Visibility.Visible;
        });
        var actions = Row(cancel, retry, again, check);
        var row = Card(new StackPanel { Children = { header, message, stages, actions, revision } });
        row.Padding = new Thickness(20, 16, 20, 16);
        item.Refresh = () =>
        {
            cancel.Visibility = !item.Terminal && item.Status != "server_processing" ? Visibility.Visible : Visibility.Collapsed;
            retry.Visibility = item.Status is "error" or "cancelled" && item.RevisionId is null ? Visibility.Visible : Visibility.Collapsed;
            again.Visibility = item.Terminal && item.Status != "unknown" ? Visibility.Visible : Visibility.Collapsed;
            check.Visibility = item.Status == "unknown" || item.RevisionId.HasValue ? Visibility.Visible : Visibility.Collapsed;
            statusBadge.Background = item.Status is "done" or "completed" ? completedBackground : elapsedBadge.Background;
            (status.Text, status.Foreground) = item.Status switch
            {
                "receiving" => (T("Приём файла", "Receiving file"), Ink("Text")),
                "transferring" => (T("Передача", "Transferring"), Ink("Text")),
                "receipt" => (T("Ожидание квитанции", "Awaiting receipt"), Ink("Text")),
                "server_processing" => (T("Обработка на сервере", "Server processing"), Ink("Text")),
                "cancelled" => (T("Отменено", "Cancelled"), Ink("Muted")),
                "unknown" => (T("Статус неизвестен", "Status unknown"), Ink("Muted")),
                "processing" => (T("В процессе", "Processing"), Ink("Text")),
                "completed" => (T("Завершено", "Completed"), Ink("Accent")),
                "done" => (T("Отправлено", "Sent"), Ink("Accent")),
                "skipped" => (T("Пропущено", "Skipped"), Ink("Muted")),
                "error" => (T("Ошибка", "Error"), Ink("Error")),
                _ => (T("В ожидании", "Pending"), Ink("Muted"))
            };
            elapsed.Text = $"{(int)item.Elapsed.Elapsed.TotalSeconds} " + T("с", "s");
            message.Text = TranslateProgress(item.Message);
            stages.Text = string.Join(" → ", item.Stages.Select(StageName)) + item.State;
        };
        item.Refresh();
        return row;
    }

    /// <summary>Передаёт выбранные файлы приёмнику. Очерёдность обработки и выдачу ресурсов определяет Python.</summary>
    internal void QueueFiles(IEnumerable<(string Path, string Agent)> files, string reason = "")
    {
        if (!Authenticated) return;
        var batch = files.Select(file => new Upload(file.Path, file.Agent, reason)).ToList();
        uploads.AddRange(batch);
        _ = NavigateAsync(Section.Documents);
        foreach (var file in batch) _ = ProcessAsync(file);
    }

    /// <summary>Отменяет локальные запросы и подписки перед сменой сеанса.</summary>
    private void ResetQueue()
    {
        queueLifetime.Cancel();
        queueLifetime.Dispose();
        if (!closed) queueLifetime = new();
        uploads.Clear();
        selectedAgent = "main";
    }

    /// <summary>До получения номера прерывает передачу, после него ждёт фактического исхода по SSE.</summary>
    private async Task CancelUploadAsync(Upload item)
    {
        if (!uploads.Contains(item) || item.Stop is null) return;
        if (item.JobId is not { } id)
        {
            item.Stop.Cancel();
            return;
        }
        await CancelJobAsync(item, id);
    }

    /// <summary>Отправляет запрос отмены зарегистрированного задания и сохраняет состояние при отказе.</summary>
    private async Task CancelJobAsync(Upload item, string id)
    {
        var token = queueLifetime.Token;
        try
        {
            await Api.PostAsync($"/api/local/jobs/{Uri.EscapeDataString(id)}/cancel", token: token);
        }
        catch (ApiException ex) when (ex.Status == 401 && !token.IsCancellationRequested) { SessionEnded(); }
        catch (Exception)
        {
            if (token.IsCancellationRequested || item.JobId != id || item.Stop is null) return;
            item.Message = T("Отмена не подтверждена", "Cancellation not confirmed");
            item.Refresh?.Invoke();
        }
    }

    /// <summary>Повторяет прежнюю операцию или создаёт отдельную загрузку по явной команде пользователя.</summary>
    private Task RepeatUploadAsync(Upload item, bool newUpload)
    {
        if (item.Stop is not null || !uploads.Contains(item)) return Task.CompletedTask;
        string selectedPath = item.Path;
        if (!File.Exists(selectedPath))
        {
            var picker = new OpenFileDialog { Title = T("Укажи исходный документ", "Select the original document") };
            if (picker.ShowDialog(this) != true || !uploads.Contains(item)) return Task.CompletedTask;
            selectedPath = picker.FileName;
        }
        if (!newUpload) return ProcessAsync(item, path: selectedPath);
        var copy = new Upload(selectedPath, item.Agent, item.Reason);
        uploads.Add(copy);
        Render();
        return ProcessAsync(copy, true);
    }

    /// <summary>Передаёт поток без буферизации всего документа и подписывается до завершения задания.</summary>
    private async Task ProcessAsync(Upload item, bool newUpload = false, string? path = null)
    {
        var session = queueLifetime.Token;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(session);
        item.Stop = stop;
        item.Status = "receiving";
        item.Stages.Clear();
        item.State = "";
        item.Message = "Отправка файла...";
        item.Elapsed.Restart();
        item.Refresh?.Invoke();
        UpdateHealth();
        var selectedPath = path ?? item.Path;
        var retry = item.JobId;
        item.JobId = null;
        try
        {
            item.JobId = await UploadAsync(item, selectedPath, retry, newUpload, stop.Token);
            item.Path = selectedPath;
            session.ThrowIfCancellationRequested();
            item.Status = "waiting";
            item.Message = "В очереди...";
            item.Refresh?.Invoke();
            if (stop.IsCancellationRequested)
                await CancelJobAsync(item, item.JobId);
            session.ThrowIfCancellationRequested();
            await foreach (var update in Api.ProgressAsync(item.JobId, session))
            {
                session.ThrowIfCancellationRequested();
                ApplyProgress(item, update);
                item.Refresh?.Invoke();
                if (item.Terminal) return;
            }
            throw new EndOfStreamException();
        }
        catch (ApiException ex) when (ex.Status == 401 && !session.IsCancellationRequested)
        {
            SessionEnded();
        }
        catch (Exception ex)
        {
            if (session.IsCancellationRequested) return;
            item.Status = "error";
            item.Message = ex switch
            {
                ApiException { Status: 422 } => T("Проверь файл и параметры станции", "Check the file and workstation settings"),
                ApiException { Status: 413 } => T("Превышен размер файла", "File too large"),
                ApiException { Status: 507 } => T("Недостаточно места", "Not enough space"),
                ApiException { Status: 429 } => T("Очередь заполнена", "Queue full"),
                ApiException { Status: 409 } => T("Проверь исходный файл и статус операции", "Check the file and operation status"),
                ApiException { Status: 403 } => T("Недостаточно прав", "Permission denied"),
                _ when stop.IsCancellationRequested && item.JobId is null => T("Передача прервана. Проверь приём файла.", "Transfer interrupted. Check acceptance."),
                _ => item.JobId is null ? "Ошибка загрузки" : "Соединение прервано"
            };
            item.JobId ??= retry;
        }
        finally
        {
            item.Stop = null;
            item.Elapsed.Stop();
            if (!session.IsCancellationRequested)
            {
                UpdateHealth();
                item.Refresh?.Invoke();
            }
        }
    }

    /// <summary>Разделяет передачу результата и состояние публикации редакции в сообщении Python.</summary>
    private void ApplyProgress(Upload item, JsonElement update)
    {
        item.Status = update.GetProperty("status").GetString() ?? throw new JsonException();
        item.Message = update.TryGetProperty("message", out var message) ? message.GetString() ?? "" : "";
        if (item.Status == "processing" && item.Message.Length > 0 && !item.Stages.Contains(item.Message))
            item.Stages.Add(item.Message);
        if (item.Status == "unknown")
            item.Message = T("Проверь статус в разделе «Редакции».", "Check the status under Revisions.");
        if (!update.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Object) return;
        string Field(string name) => result.TryGetProperty(name, out var value) ? value.GetString() ?? "" : "";
        if (item.Status is "done" or "server_processing" or "completed")
            item.Message = Field("processing_state") switch
            {
                "RAW" when result.TryGetProperty("fallback", out var fallback) && fallback.ValueKind == JsonValueKind.True
                    => "Документ передан на сервер для завершения обработки",
                "RAW" => "Оригинал отправлен на сервер",
                "PROCESSED" => "Результат локальной обработки отправлен",
                _ => item.Message
            };
        if (Field("stage") is { Length: > 0 } stage && item.Stages.LastOrDefault() != stage) item.Stages.Add(stage);
        var reason = Field("fallback_reason") switch
        {
            "resources" => T("Недостаточно ресурсов", "Insufficient resources"),
            "timeout" => T("Истекло время обработки", "Processing timed out"),
            "mismatch" => T("Результат не соответствует документу", "Result mismatch"),
            "incomplete" => T("Неполный результат", "Incomplete result"),
            "obsolete_pipeline" => T("Устаревшая версия обработки", "Outdated processing version"),
            _ => ""
        };
        item.State = reason.Length == 0 ? "" : "\n" + reason;
        if (Field("server_status") is { Length: > 0 } state)
            item.State += "\n" + T("Сервер · ", "Server · ") + DocumentStatus(state);
        if (Field("publication_status") is { Length: > 0 } publication)
            item.State += "\n" + T("Публикация · ", "Publication · ") + DocumentStatus(publication);
        if (Guid.TryParse(Field("revision_id"), out var id)) item.RevisionId = id;
    }

    /// <summary>Передаёт файл, коллекцию и основание без секретов сеанса.</summary>
    private async Task<string> UploadAsync(Upload item, string path, string? retry, bool newUpload, CancellationToken token)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var body = new MultipartFormDataContent { HeaderEncodingSelector = (_, _) => System.Text.Encoding.UTF8 };
        // python-multipart ожидает UTF-8 в filename, а .NET по умолчанию кодирует имя как MIME encoded-word.
        var name = Path.GetFileName(path);
        if (name.IndexOfAny(['\r', '\n', '"']) >= 0) throw new InvalidDataException();
        var part = new StreamContent(file);
        part.Headers.TryAddWithoutValidation("Content-Disposition", $"form-data; name=\"file\"; filename=\"{name}\"");
        body.Add(part);
        body.Add(new StringContent(item.Agent), "agent_name");
        if (item.Reason.Length > 0) body.Add(new StringContent(item.Reason), "reason");
        if (retry is not null) body.Add(new StringContent(retry), "retry_id");
        if (newUpload) body.Add(new StringContent("true"), "new_upload");
        var result = await Api.PostAsync("/api/local/process", body, token);
        return result.GetProperty("job_id").GetString() ?? throw new JsonException();
    }

    private string StageName(string code) => code switch
    {
        "validation" => T("Проверка файла", "Checking file"),
        "pdf_validation" => T("Проверка PDF", "Checking PDF"),
        "extraction" => T("Извлечение", "Extraction"),
        "structure" => T("Структура", "Structure"),
        "ocr" => "OCR",
        "tables" => T("Таблицы", "Tables"),
        "correction" => T("Коррекция", "Correction"),
        "quality" => T("Проверка качества", "Quality check"),
        "revision" => T("Редакция", "Revision"),
        "indexing" => T("Индексация", "Indexing"),
        "publication" => T("Публикация", "Publication"),
        "Передача результата" => T(code, "Sending the result…"),
        "Передача оригинала на сервер" => T(code, "Sending the original to the server…"),
        _ => DocumentStatus(code)
    };

    private string TranslateProgress(string message) => message switch
    {
        "Приём файла" => T(message, "Receiving file"),
        "Ожидание обработки" => T(message, "Waiting for processing"),
        "Ожидание передачи" => T(message, "Waiting for transfer"),
        "Ожидание квитанции" => T(message, "Awaiting receipt"),
        "Передача на сервер" => T(message, "Sending to server"),
        "Принято сервером" => T(message, "Accepted by server"),
        "Обработка на сервере" => T(message, "Server processing"),
        "Передача завершена" => T(message, "Transfer completed"),
        "Обработка завершена" => T(message, "Processing completed"),
        "Обработчик занят" => T(message, "Processor busy"),
        "Отменено" => T(message, "Cancelled"),
        "Ошибка обработки" => T(message, "Processing failed"),
        "Не удалось передать документ. Повторно выбери тот же файл." => T(message, "Transfer failed. Select the same file again."),
        "В очереди..." => T(message, "In queue…"),
        "Отправка файла..." => T(message, "Sending file…"),
        "Оригинал отправлен на сервер" => T(message, "Original sent to the server"),
        "Документ передан на сервер для завершения обработки" => T(message, "Document sent to the server to finish processing"),
        "Результат локальной обработки отправлен" => T(message, "Local processing result sent"),
        "Соединение прервано" => T(message, "Connection lost"),
        "Ошибка загрузки" => T(message, "Upload failed"),
        _ => StageName(message)
    };
}
