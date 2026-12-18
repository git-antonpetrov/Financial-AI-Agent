using System.Diagnostics;
using System.IO;
using System.Windows.Threading;
using Microsoft.Win32;

namespace FinancialAdmin;

/// <summary>Сохраняет очередь документов при переключении вкладок до завершения сессии.</summary>
public sealed partial class MainWindow
{
    private const int ServerUploads = 3;
    private readonly List<Upload> uploads = [];
    private readonly Queue<Upload> waiting = new();
    private int activeUploads;
    private int uploadLimit = 1;
    private CancellationTokenSource queueLifetime = new();
    private string selectedAgent = "main";

    /// <summary>Хранит назначение документа, фактическое время работы и последнее событие pipeline.</summary>
    private sealed class Upload(string path, string agent, string reason)
    {
        public string Path { get; } = path;
        public string Agent { get; } = agent;
        public string Reason { get; } = reason;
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
        var row = Card(new StackPanel { Children = { header, message, stages } });
        row.Padding = new Thickness(20, 16, 20, 16);
        item.Refresh = () =>
        {
            statusBadge.Background = item.Status is "done" or "completed" ? completedBackground : elapsedBadge.Background;
            (status.Text, status.Foreground) = item.Status switch
            {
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

    /// <summary>Добавляет файлы, выбранные вручную или приложенные к одобренным заявкам.</summary>
    internal void QueueFiles(IEnumerable<(string Path, string Agent)> files, string reason = "")
    {
        if (!Authenticated) return;
        var batch = files.Select(file => new Upload(file.Path, file.Agent, reason)).ToList();
        uploads.AddRange(batch);
        _ = NavigateAsync(Section.Documents);
        foreach (var file in batch) waiting.Enqueue(file);
        StartWaitingUploads();
    }

    /// <summary>Применяет подтверждённый лимит к новым задачам без прерывания запущенных файлов.</summary>
    private void ApplyUploadLimit(JsonElement state)
    {
        uploadLimit = state.GetProperty("location").GetString() == "server"
            ? ServerUploads : Math.Clamp(state.GetProperty("limit").GetInt32(), 1, 32);
        StartWaitingUploads();
    }

    /// <summary>Запускает задачи из очереди на потоке окна, не отправляя лишние файлы на сервер.</summary>
    private void StartWaitingUploads()
    {
        while (Authenticated && !closed && activeUploads < uploadLimit && waiting.TryDequeue(out var file))
        {
            activeUploads++;
            _ = ProcessAsync(file, queueLifetime.Token);
        }
    }

    /// <summary>Отменяет ожидание событий и запуск оставшихся задач при смене пользователя.</summary>
    private void ResetQueue()
    {
        queueLifetime.Cancel();
        queueLifetime.Dispose();
        if (!closed) queueLifetime = new();
        uploads.Clear();
        waiting.Clear();
        selectedAgent = "main";
    }

    /// <summary>Загружает файл и удерживает место в очереди до получения терминального статуса SSE.</summary>
    private async Task ProcessAsync(Upload item, CancellationToken token)
    {
        bool listening = false;
        try
        {
            token.ThrowIfCancellationRequested();
            item.Elapsed.Start();
            UpdateHealth();
            item.Status = "processing";
            item.Message = "Отправка файла...";
            item.Refresh?.Invoke();
            var jobId = await UploadAsync(item, token);
            listening = true;
            await foreach (var update in Api.ProgressAsync(jobId, token))
            {
                item.Status = update.GetProperty("status").GetString() ?? throw new JsonException();
                item.Message = update.GetProperty("message").GetString() ?? "";
                if (item.Status == "processing" && !item.Stages.Contains(item.Message))
                    item.Stages.Add(item.Message);
                if (item.Status == "done" && update.TryGetProperty("result", out var result)
                    && result.ValueKind == JsonValueKind.Object && result.TryGetProperty("processing_state", out var state))
                {
                    item.Message = state.GetString() switch
                    {
                        "RAW" when result.TryGetProperty("fallback", out var fallback)
                            && fallback.ValueKind == JsonValueKind.True => "Документ передан на сервер для завершения обработки",
                        "RAW" => "Оригинал отправлен на сервер",
                        "PROCESSED" => "Результат локальной обработки отправлен",
                        _ => item.Message
                    };
                    if (result.TryGetProperty("revision_id", out var id) && id.TryGetGuid(out Guid revision))
                        _ = WatchRevisionAsync(item, revision, token);
                }
                item.Refresh?.Invoke();
                if (item.Status is "done" or "completed" or "skipped" or "error") return;
            }
            throw new EndOfStreamException();
        }
        catch (ApiException ex) when (ex.Status == 401 && !token.IsCancellationRequested)
        {
            SessionEnded();
        }
        catch (Exception)
        {
            item.Status = "error";
            item.Message = listening ? "Соединение прервано" : "Ошибка загрузки";
        }
        finally
        {
            activeUploads--;
            if (!closed && waiting.Count > 0) _ = Dispatcher.InvokeAsync(StartWaitingUploads);
            item.Elapsed.Stop();
            if (Authenticated && !closed) UpdateHealth();
            if (!token.IsCancellationRequested) item.Refresh?.Invoke();
        }
    }

    /// <summary>Передаёт файл, коллекцию и основание без секретов сеанса.</summary>
    private async Task<string> UploadAsync(Upload item, CancellationToken token)
    {
        using var file = File.OpenRead(item.Path);
        using var body = new MultipartFormDataContent { HeaderEncodingSelector = (_, _) => System.Text.Encoding.UTF8 };
        // python-multipart ожидает UTF-8 в filename, а .NET по умолчанию кодирует имя как MIME encoded-word.
        var name = Path.GetFileName(item.Path);
        if (name.IndexOfAny(['\r', '\n', '"']) >= 0) throw new InvalidDataException();
        var part = new StreamContent(file);
        part.Headers.TryAddWithoutValidation("Content-Disposition", $"form-data; name=\"file\"; filename=\"{name}\"");
        body.Add(part);
        body.Add(new StringContent(item.Agent), "agent_name");
        if (item.Reason.Length > 0) body.Add(new StringContent(item.Reason), "reason");
        var result = await Api.PostAsync("/api/local/process", body, token);
        return result.GetProperty("job_id").GetString() ?? throw new JsonException();
    }

    /// <summary>Следит за серверной частью после передачи, не удерживая локальный слот.</summary>
    private async Task WatchRevisionAsync(Upload item, Guid revision, CancellationToken token)
    {
        try
        {
            for (int attempt = 0; attempt < 720; attempt++)
            {
                token.ThrowIfCancellationRequested();
                var data = await Api.GetAsync($"{RegistryRoute}/{revision:D}/status");
                token.ThrowIfCancellationRequested();
                var state = data.Deserialize<Revision>(DashboardJson) ?? throw new JsonException();
                string status = data.GetProperty("status").GetString() ?? throw new JsonException();
                if (item.Stages.LastOrDefault() != state.Stage) item.Stages.Add(state.Stage);
                item.State = "\n" + RevisionState(state);
                item.Status = status switch { "failed" => "error", "completed" => "completed", _ => "processing" };
                item.Refresh?.Invoke();
                if (status is "completed" or "failed") return;
                await Task.Delay(attempt < 10 ? 2000 : 10000, token);
            }
        }
        catch (ApiException ex) when (ex.Status == 401 && !token.IsCancellationRequested)
        {
            SessionEnded();
            return;
        }
        catch (Exception) { /* Статус можно запросить повторно через реестр. */ }
        if (token.IsCancellationRequested) return;
        item.Status = "done";
        item.State = "\n" + T("Проверь статус в разделе «Редакции».", "Check the status under Revisions.");
        item.Refresh?.Invoke();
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
