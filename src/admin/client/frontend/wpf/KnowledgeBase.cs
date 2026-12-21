using System.Globalization;
using System.Windows.Automation;
using System.Windows.Input;

namespace FinancialAdmin;

/// <summary>Показывает метаданные версий и журнал принятых заданий RAG с данными исходных документов.</summary>
public sealed partial class MainWindow
{
    /// <summary>Хранит страницу одного типа записей.</summary>
    private sealed record CatalogResults<T>(long Total, T[] Items);
    /// <summary>Описывает метаданные версии из реестра.</summary>
    private sealed record DocumentVersion(long Id, string Filename, string FileHash, string? SystemName,
        string? ShortName, string AgentName, string Status, string? CreatedAt);
    /// <summary>Хранит отображаемые поля задания из журнала аудита.</summary>
    private sealed record DocumentEvent(long Id, string CreatedAt, string Actor, string Action, string? AgentName,
        string? Collection, string[] Targets, int TargetCount, string? Reason, string? ReceiptId);

    /// <summary>Разделяет поиск по каталогу и чтение журнала с независимой проверкой прав на сервере.</summary>
    private FrameworkElement CatalogPage()
    {
        const int limit = 20;
        int offset = 0;
        bool events = false, registry = false;
        string status = "", query = "";
        string regSourceType = "", regAgentName = "", regRequestId = "", regHasJustification = "",
            regUploadedBy = "", regUploadedFrom = "", regUploadedTo = "";
        int session = SessionId;
        var notice = LabelText("");
        var rows = new Border();
        var pages = new Border();
        var filters = new Border();
        var tabs = new Border();
        var criteria = T("Имя, коллекция или хеш", "Name, collection or hash");
        var search = new TextBox { MaxLength = 100, ToolTip = criteria };
        AutomationProperties.SetName(search, criteria);
        var find = new Border { Margin = new Thickness(12, 0, 0, 0) };
        var explanation = LabelText(T(
            "Здесь показан приём в очередь. Итоговый статус смотри в каталоге. Отмена исключает документ из поиска.",
            "These events confirm queue acceptance. Check the catalog for final status. Repealed documents are excluded from search."), 13, "Muted");
        var states = new Border();
        var form = Stack(LabelText(criteria, 13, "Muted"), DashboardRow(search, find), states);

        var sourceBox = new ComboBox { Width = 180 };
        sourceBox.Items.Add(new ComboBoxItem { Content = T("Все источники", "All sources"), Tag = "" });
        sourceBox.Items.Add(new ComboBoxItem { Content = T("Ручная загрузка", "Manual upload"), Tag = "manual" });
        sourceBox.Items.Add(new ComboBoxItem { Content = T("Заявка агента", "Agent request"), Tag = "agent_request" });
        sourceBox.Items.Add(new ComboBoxItem { Content = T("Неизвестно", "Unknown"), Tag = "unknown" });
        sourceBox.SelectedIndex = 0;
        AutomationProperties.SetName(sourceBox, T("Источник загрузки", "Upload source"));

        var agentBox = new ComboBox { Width = 170 };
        agentBox.Items.Add(new ComboBoxItem { Content = T("Все агенты", "All agents"), Tag = "" });
        foreach (string key in new[] { "main", "bank", "invest", "digital" })
            agentBox.Items.Add(new ComboBoxItem { Content = AgentName(key), Tag = key });
        agentBox.SelectedIndex = 0;
        AutomationProperties.SetName(agentBox, T("Инициировавший агент", "Initiating agent"));

        var requestIdBox = new TextBox { Width = 140, MaxLength = 20 };
        AutomationProperties.SetName(requestIdBox, T("Идентификатор заявки", "Request ID"));

        var justificationBox = new ComboBox { Width = 160 };
        justificationBox.Items.Add(new ComboBoxItem { Content = T("Любое", "Any"), Tag = "" });
        justificationBox.Items.Add(new ComboBoxItem { Content = T("Есть", "Present"), Tag = "true" });
        justificationBox.Items.Add(new ComboBoxItem { Content = T("Нет", "Missing"), Tag = "false" });
        justificationBox.SelectedIndex = 0;
        AutomationProperties.SetName(justificationBox, T("Наличие основания", "Has reason"));

        var uploadedByBox = new TextBox { Width = 180, MaxLength = 100 };
        AutomationProperties.SetName(uploadedByBox, T("Загрузивший администратор", "Uploaded by"));

        var uploadedFromBox = new TextBox { Width = 190, MaxLength = 40, ToolTip = "2026-12-01T00:00:00Z" };
        AutomationProperties.SetName(uploadedFromBox, T("Загружено с (UTC)", "Uploaded from (UTC)"));

        var uploadedToBox = new TextBox { Width = 190, MaxLength = 40, ToolTip = "2026-12-31T23:59:59Z" };
        AutomationProperties.SetName(uploadedToBox, T("Загружено до (UTC)", "Uploaded to (UTC)"));

        static StackPanel FilterField(string caption, UIElement control)
        {
            var group = new StackPanel();
            var label = LabelText(caption, 12, "Muted");
            label.Margin = new Thickness(0, 0, 0, 4);
            group.Children.Add(label);
            group.Children.Add(control);
            return group;
        }

        var registryActions = new Border();
        var registryForm = Card(Stack(
            Row(
                FilterField(T("Источник загрузки", "Upload source"), sourceBox),
                FilterField(T("Инициировавший агент", "Initiating agent"), agentBox),
                FilterField(T("Идентификатор заявки", "Request ID"), requestIdBox),
                FilterField(T("Наличие основания", "Has reason"), justificationBox)),
            Row(
                FilterField(T("Загрузивший администратор", "Uploaded by"), uploadedByBox),
                FilterField(T("Загружено с (UTC)", "Uploaded from (UTC)"), uploadedFromBox),
                FilterField(T("Загружено до (UTC)", "Uploaded to (UTC)"), uploadedToBox)),
            registryActions));
        registryForm.Padding = new Thickness(18, 14, 18, 14);

        var panel = Stack(tabs, filters, pages, notice, rows);
        registryActions.Child = Row(
            Btn(T("Применить", "Apply"), ApplyRegistryFilters, true),
            Btn(T("Сбросить", "Reset"), ResetRegistryFilters));
        find.Child = Btn(T("Найти", "Search"), Find);
        search.KeyDown += async (_, e) =>
        {
            if (e.Key != Key.Enter || !search.IsEnabled) return;
            e.Handled = true;
            await Find();
        };
        panel.Loaded += async (_, _) => await Load();
        return panel;

        // Читает выбранное строковое значение из ComboBox фильтров.
        static string SelectedTag(ComboBox box) => box.SelectedItem is ComboBoxItem { Tag: string tag } ? tag : "";

        // Проверяет и применяет 6 фильтров реестра редакций со сбросом смещения на первую страницу.
        Task ApplyRegistryFilters()
        {
            string rawRequestId = requestIdBox.Text.Trim();
            if (rawRequestId.Length > 0 && (!long.TryParse(rawRequestId, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedId) || parsedId <= 0))
            {
                notice.Text = T("Идентификатор заявки должен быть целым положительным числом.", "Request ID must be a positive integer.");
                notice.Foreground = Ink("Error");
                notice.Visibility = Visibility.Visible;
                return Task.CompletedTask;
            }
            if (!TryParseUtcFilter(uploadedFromBox.Text.Trim(), out var fromUtc, out var fromNormalized)
                || !TryParseUtcFilter(uploadedToBox.Text.Trim(), out var toUtc, out var toNormalized))
            {
                notice.Text = T("Укажи дату и время в формате ISO 8601 UTC, например 2026-12-01T00:00:00Z.",
                    "Enter date and time in ISO 8601 UTC format, for example 2026-12-01T00:00:00Z.");
                notice.Foreground = Ink("Error");
                notice.Visibility = Visibility.Visible;
                return Task.CompletedTask;
            }
            if (fromUtc.HasValue && toUtc.HasValue && fromUtc.Value >= toUtc.Value)
            {
                notice.Text = T("Начало периода должно быть раньше конца периода.", "Period start must be earlier than period end.");
                notice.Foreground = Ink("Error");
                notice.Visibility = Visibility.Visible;
                return Task.CompletedTask;
            }
            regSourceType = SelectedTag(sourceBox);
            regAgentName = SelectedTag(agentBox);
            regRequestId = rawRequestId;
            regHasJustification = SelectedTag(justificationBox);
            regUploadedBy = uploadedByBox.Text.Trim();
            regUploadedFrom = fromNormalized;
            regUploadedTo = toNormalized;
            offset = 0;
            return Load();
        }

        // Очищает все 6 фильтров реестра редакций и перезагружает первую страницу.
        Task ResetRegistryFilters()
        {
            sourceBox.SelectedIndex = 0;
            agentBox.SelectedIndex = 0;
            requestIdBox.Clear();
            justificationBox.SelectedIndex = 0;
            uploadedByBox.Clear();
            uploadedFromBox.Clear();
            uploadedToBox.Clear();
            regSourceType = regAgentName = regRequestId = regHasJustification = regUploadedBy = regUploadedFrom = regUploadedTo = "";
            offset = 0;
            return Load();
        }

        // Формирует маршрут реестра редакций с активными фильтрами.
        string BuildRegistryRoute()
        {
            var queryParts = new List<string> { $"limit={limit}", $"offset={offset}" };
            void AddParam(string key, string value)
            {
                if (value.Length > 0) queryParts.Add($"{key}={Uri.EscapeDataString(value)}");
            }
            AddParam("source_type", regSourceType);
            AddParam("agent_name", regAgentName);
            AddParam("request_id", regRequestId);
            AddParam("has_justification", regHasJustification);
            AddParam("uploaded_by", regUploadedBy);
            AddParam("uploaded_from", regUploadedFrom);
            AddParam("uploaded_to", regUploadedTo);
            return $"{RegistryRoute}?{string.Join("&", queryParts)}";
        }

        // Фиксирует запрос только при явном поиске, чтобы ввод не менял текущую страницу.
        Task Find()
        {
            query = search.Text.Trim();
            offset = 0;
            return Load();
        }

        // Сбрасывает смещение при изменении вида.
        Task ShowEvents(bool enabled, bool revisions = false)
        {
            events = enabled;
            registry = revisions;
            offset = 0;
            return Load();
        }

        // Загружает одну страницу и исключает одновременную смену фильтров.
        async Task Load()
        {
            if (!panel.IsEnabled || !Authenticated || session != SessionId) return;
            panel.IsEnabled = false;
            rows.Child = pages.Child = null;
            try
            {
                tabs.Child = DashboardRow(Row(Btn(T("Каталог", "Catalog"), () => ShowEvents(false), !events && !registry),
                    Btn(T("Редакции", "Revisions"), () => ShowEvents(false, true), registry),
                    Btn(T("История RAG", "RAG history"), () => ShowEvents(true), events)),
                    Btn(T("Обновить", "Refresh"), Load));
                filters.Child = registry ? registryForm : events ? explanation : form;
                states.Child = Row(new[] { "", "checking", "processing", "completed", "error", "repealed", "old_version" }
                    .Select(value => Btn(DocumentStatus(value), () => { status = value; return Find(); }, status == value))
                    .ToArray());
                await RunDashboardAsync(notice, T("Не удалось получить записи", "Could not load records"), async () =>
                {
                    string suffix = events ? "/history" : query.Length > 0 ? "/search" : "";
                    string route = $"/api/local/documents{suffix}?limit={limit}&offset={offset}";
                    if (registry)
                    {
                        var data = await ReadDashboardAsync<CatalogResults<Revision>>(BuildRegistryRoute());
                        Display(data, item => RevisionCard(item));
                    }
                    else if (events)
                    {
                        var data = await ReadDashboardAsync<CatalogResults<DocumentEvent>>(route);
                        Display(data, EventCard);
                    }
                    else
                    {
                        if (status.Length > 0) route += "&status=" + status;
                        var response = query.Length == 0 ? await Api.GetAsync(route)
                            : await Api.PostAsync(route, new { q = query });
                        var data = response.Deserialize<CatalogResults<DocumentVersion>>(DashboardJson) ?? throw new JsonException();
                        Display(data, DocumentCard);
                    }
                });
            }
            finally { panel.IsEnabled = true; }
        }

        // Показывает диапазон и блокирует переход за последнюю страницу.
        void Display<TItem>(CatalogResults<TItem> result, Func<TItem, Border> card)
        {
            if (session != SessionId || !panel.IsLoaded) return;
            if (result.Items.Any(i => i == null)) throw new JsonException();
            rows.Child = ReportRows(result.Items.Select(card));
            var prev = Btn(T("Предыдущая", "Previous"), () => { offset -= limit; return Load(); });
            var next = Btn(T("Следующая", "Next"), () => { offset += limit; return Load(); });
            prev.IsEnabled = offset > 0;
            next.IsEnabled = offset + limit < result.Total;
            var count = result.Items.Length;
            string range = count == 0 ? "0" : $"{offset + 1}–{offset + count}";
            pages.Child = DashboardRow(LabelText($"{range} / {result.Total}", 14, "Muted"), Row(prev, next));
        }
    }

    /// <summary>Разбирает дату/время фильтра реестра в UTC ISO 8601, допуская пустое значение.</summary>
    private static bool TryParseUtcFilter(string value, out DateTimeOffset? parsed, out string normalized)
    {
        if (value.Length == 0)
        {
            parsed = null;
            normalized = "";
            return true;
        }
        if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt))
        {
            parsed = null;
            normalized = "";
            return false;
        }
        parsed = dt.ToUniversalTime();
        normalized = parsed.Value.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        return true;
    }

    /// <summary>Переводит состояния индексации без замены неизвестных кодов.</summary>
    private string DocumentStatus(string value) => value switch
    {
        "" => T("Все", "All"),
        "published" => T("Опубликовано", "Published"),
        "unpublished" => T("Не опубликовано", "Unpublished"),
        "applicable" => T("Применяется", "Applicable"),
        "not_applicable" => T("Не применяется", "Not applicable"),
        "informational" => T("Справочный материал", "For reference"),
        "unknown" => T("Не определено", "Unknown"),
        "registered" => T("Зарегистрировано", "Registered"),
        "queued" => T("В очереди", "Queued"),
        "verification" => T("Проверка файла", "Checking file"),
        "failed" => T("Ошибка", "Failed"),
        "checking" => T("Проверка", "Checking"),
        "processing" => T("Обработка", "Processing"),
        "completed" => T("Готово", "Completed"),
        "error" => T("Ошибка", "Error"),
        "repealed" => T("Отменён", "Repealed"),
        "old_version" => T("Архив", "Archived"),
        _ => value
    };

    /// <summary>Связывает заголовок с версией исходного файла, агентом и состоянием индексации.</summary>
    private Border DocumentCard(DocumentVersion doc) => Card(Stack(
        DashboardRow(LabelText(doc.SystemName ?? doc.ShortName ?? doc.Filename, 16, bold: true),
            Badge(DocumentStatus(doc.Status), doc.Status switch { "completed" => "Accent", "error" => "Error", _ => "Muted" })),
        LabelText(string.Join("   ·   ", new[] { $"#{doc.Id}", AgentName(doc.AgentName),
            DashboardDate(doc.CreatedAt), doc.ShortName }.Where(field => !string.IsNullOrWhiteSpace(field))), 13, "Muted"),
        LabelText(doc.Filename, 14), LabelText(doc.FileHash, 12, "Muted")));

    /// <summary>Показывает причину и квитанцию при наличии данных в журнале.</summary>
    private Border EventCard(DocumentEvent item)
    {
        var action = item.Action switch
        {
            "upload" => T("Загрузка", "Upload"),
            "delete" => T("Заявка на удаление", "Deletion request"),
            _ => throw new JsonException()
        };
        string targets = string.Join("   ·   ", item.Targets.DefaultIfEmpty("—"));
        if (item.TargetCount > item.Targets.Length) targets += $"   +{item.TargetCount - item.Targets.Length}";
        var fields = new[] { $"#{item.Id}", item.Actor, item.AgentName, item.Collection }.OfType<string>();
        return Card(Stack(DashboardRow(LabelText(action, 16, bold: true), Badge(DashboardDate(item.CreatedAt))),
            LabelText(string.Join("   ·   ", fields), 13, "Muted"), LabelText(targets),
            LabelText(T("Основание   ", "Reason   ") + (item.Reason ?? T("Не указано", "Not provided"))),
            LabelText(T("Квитанция   ", "Receipt   ") + (item.ReceiptId ?? "—"), 13, "Muted")));
    }
}
