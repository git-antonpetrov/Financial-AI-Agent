using System.IO;
using System.Security;
using System.Windows.Automation;
using Microsoft.Win32;

namespace FinancialAdmin;

/// <summary>Показывает редакцию из реестра, её основания загрузки и управляет повторной обработкой.</summary>
public sealed partial class MainWindow
{
    private const string RegistryRoute = "/api/local/documents/registry";
    private const int RevisionOriginsPageSize = 20;

    /// <summary>Хранит базовые поля редакции документа из реестра.</summary>
    private sealed record Revision(Guid RevisionId, string Filename, string Stage, string Publication, string LegalStatus);

    /// <summary>Описывает одну запись основания загрузки, связанную с редакцией.</summary>
    private sealed record RevisionOrigin(
        string? OriginId = null,
        string? UploadId = null,
        string? SourceType = null,
        long? RequestId = null,
        string? RequestStatus = null,
        int? RequestVersion = null,
        string? AgentName = null,
        string? JustificationRu = null,
        string? JustificationEn = null,
        string? ManualReason = null,
        string? ManualLanguage = null,
        string? OperatorComment = null,
        string? DocumentNameRu = null,
        string? DocumentNameEn = null,
        bool? HasJustification = null,
        string? UploadedBy = null,
        string? UploadedAt = null,
        string? ApprovedBy = null,
        string? ApprovedAt = null);

    /// <summary>Форматирует текущие статусы обработки, публикации и юридического действия редакции.</summary>
    private string RevisionState(Revision item) => string.Join("\n",
        T("Обработка   ", "Processing   ") + StageName(item.Stage),
        T("Публикация   ", "Publication   ") + DocumentStatus(item.Publication),
        T("Юридическое действие   ", "Legal effect   ") + DocumentStatus(item.LegalStatus));

    /// <summary>Переводит тип источника загрузки на язык интерфейса.</summary>
    private string OriginSourceLabel(string? sourceType) => sourceType switch
    {
        "manual" => T("Ручная загрузка", "Manual upload"),
        "agent_request" => T("Заявка агента", "Agent request"),
        "unknown" => T("Неизвестно", "Unknown"),
        _ => T("Источник не указан", "Unknown source")
    };

    /// <summary>Переводит статус заявки агента на язык интерфейса.</summary>
    private string AgentRequestStatusLabel(string? status) => status switch
    {
        "pending" => T("Ожидает", "Pending"),
        "approved" => T("Одобрена", "Approved"),
        "rejected" => T("Отклонена", "Rejected"),
        _ => status ?? ""
    };

    /// <summary>Отображает карточку редакции документа с разделами реквизитов и оснований загрузки.</summary>
    private Border RevisionCard(Revision item, Action? closeOwner = null)
    {
        int session = SessionId;
        string path = $"{RegistryRoute}/{item.RevisionId:D}";
        int originsOffset = 0;
        var status = LabelText(RevisionState(item), 14, "Muted");
        var notice = LabelText("");
        notice.Visibility = Visibility.Collapsed;
        var details = new Border();
        var queued = LabelText("", 14, "Accent");
        queued.Visibility = Visibility.Collapsed;
        var controls = Row();
        controls.Children.Add(Btn(T("Карточка", "Details"), () => Execute(() => Read(0))));
        controls.Children.Add(Btn(T("Сохранить оригинал", "Save original"), () => Execute(Download)));
        controls.Children.Add(Btn(T("Повторить обработку", "Reprocess"), () => Execute(() => Queue("reprocess"))));
        controls.Children.Add(Btn(T("Переиндексировать", "Reindex"), () => Execute(() => Queue("reindex"))));
        return Card(Stack(LabelText(item.Filename, 16, bold: true), status, controls, notice, queued, details));

        async Task Execute(Func<Task> action)
        {
            if (!controls.IsEnabled || !Authenticated || SessionId != session) return;
            controls.IsEnabled = false;
            queued.Visibility = Visibility.Collapsed;
            try
            {
                await RunDashboardAsync(notice, T("Операция недоступна", "Operation unavailable"), action);
            }
            finally { controls.IsEnabled = true; }
        }

        async Task Read(int requestedOffset)
        {
            details.Child = null;
            originsOffset = Math.Max(0, requestedOffset);
            var data = await Api.GetAsync($"{path}?origins_limit={RevisionOriginsPageSize}&origins_offset={originsOffset}");
            if (!controls.IsLoaded || session != SessionId) return;
            status.Text = RevisionState(data.Deserialize<Revision>(DashboardJson) ?? throw new JsonException());
            var fields = new StackPanel();
            if (data.TryGetProperty("truncated", out var truncated) && truncated.ValueKind == JsonValueKind.True)
                fields.Children.Add(LabelText(T(
                    "Показана только часть документа. Чтобы получить полный файл, нажми «Сохранить оригинал».",
                    "Only part of the document is shown. To get the full file, select “Save original”."),
                    14, "Text", true));
            fields.Children.Add(BuildOriginsSection(data));
            void Field(string key, string label)
            {
                if (!data.TryGetProperty(key, out var value)) return;
                var text = DisplayValue(value);
                fields.Children.Add(new Expander
                {
                    Header = label, Margin = new Thickness(0, 6, 0, 0),
                    Content = new TextBox
                    {
                        Text = string.IsNullOrWhiteSpace(text) ? "—" : text, IsReadOnly = true,
                        TextWrapping = TextWrapping.Wrap, MaxHeight = 320, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
                    }
                });
            }
            Field("text", T("Текст", "Text"));
            Field("structure", T("Структура", "Structure"));
            Field("categories", T("Категории", "Categories"));
            Field("requisites", T("Реквизиты", "References"));
            Field("revisions", T("Редакции документа", "Document revisions"));
            Field("relations", T("Связи", "Relations"));
            Field("quality", T("Качество", "Quality"));
            Field("issues", T("Замечания", "Issues"));
            details.Child = fields;
        }

        // Формирует раздел оснований загрузки с поддержкой пагинации и перехода к заявкам.
        UIElement BuildOriginsSection(JsonElement data)
        {
            int originsTotal = data.TryGetProperty("origins_total", out var totalEl) && totalEl.ValueKind == JsonValueKind.Number
                ? totalEl.GetInt32()
                : 0;
            RevisionOrigin[] origins = [];
            if (data.TryGetProperty("origins", out var originsEl) && originsEl.ValueKind == JsonValueKind.Array)
            {
                origins = originsEl.Deserialize<RevisionOrigin[]>(DashboardJson) ?? [];
                if (originsTotal < origins.Length) originsTotal = origins.Length;
            }
            var content = new StackPanel();
            if (originsTotal == 0 || origins.Length == 0)
            {
                content.Children.Add(LabelText(T("Основание не указано", "Reason not provided"), 13, "Muted"));
            }
            else
            {
                foreach (var origin in origins)
                    content.Children.Add(BuildOriginCard(origin));
                if (originsTotal > RevisionOriginsPageSize || originsOffset > 0)
                {
                    var prev = Btn(T("Предыдущая", "Previous"), () => Execute(() => Read(originsOffset - RevisionOriginsPageSize)));
                    var next = Btn(T("Следующая", "Next"), () => Execute(() => Read(originsOffset + RevisionOriginsPageSize)));
                    AutomationProperties.SetName(prev, T("Предыдущая страница оснований", "Previous origins page"));
                    AutomationProperties.SetName(next, T("Следующая страница оснований", "Next origins page"));
                    prev.IsEnabled = originsOffset > 0;
                    next.IsEnabled = originsOffset + RevisionOriginsPageSize < originsTotal;
                    string range = $"{originsOffset + 1}–{originsOffset + origins.Length}";
                    var pager = DashboardRow(LabelText($"{range} / {originsTotal}", 13, "Muted"), Row(prev, next));
                    pager.Margin = new Thickness(0, 8, 0, 0);
                    content.Children.Add(pager);
                }
            }
            var section = new Expander
            {
                Header = T("Основания загрузки", "Upload origins") + (originsTotal > 0 ? $" ({originsTotal})" : ""),
                IsExpanded = true,
                Margin = new Thickness(0, 10, 0, 6),
                Content = new Border { Padding = new Thickness(0, 8, 0, 4), Child = content }
            };
            return section;
        }

        // Отображает одно основание загрузки с метаданными, текстами обоснования и ссылкой на заявки.
        Border BuildOriginCard(RevisionOrigin origin)
        {
            var lines = new List<UIElement>();
            var badges = new List<UIElement> { Badge(OriginSourceLabel(origin.SourceType), "Accent") };
            if (!string.IsNullOrWhiteSpace(origin.AgentName))
                badges.Add(Badge(AgentName(origin.AgentName)));
            if (origin.RequestId is { } reqId)
            {
                string reqBadge = $"#{reqId}";
                if (!string.IsNullOrWhiteSpace(origin.RequestStatus))
                    reqBadge += " · " + AgentRequestStatusLabel(origin.RequestStatus);
                badges.Add(Badge(reqBadge));
            }
            lines.Add(Row(badges.ToArray()));

            var meta = new List<string>();
            if (!string.IsNullOrWhiteSpace(origin.UploadedAt))
                meta.Add(T("Загружено: ", "Uploaded: ") + DashboardDate(origin.UploadedAt));
            if (!string.IsNullOrWhiteSpace(origin.UploadedBy))
                meta.Add(T("Администратор: ", "Uploaded by: ") + origin.UploadedBy);
            if (!string.IsNullOrWhiteSpace(origin.ApprovedBy))
                meta.Add(T("Одобрил: ", "Approved by: ") + origin.ApprovedBy);
            if (!string.IsNullOrWhiteSpace(origin.ApprovedAt))
                meta.Add(T("Одобрено: ", "Approved: ") + DashboardDate(origin.ApprovedAt));
            if (meta.Count > 0)
                lines.Add(LabelText(string.Join("   ·   ", meta), 12, "Muted"));

            if (origin.SourceType == "agent_request")
            {
                if (!string.IsNullOrWhiteSpace(origin.DocumentNameRu) || !string.IsNullOrWhiteSpace(origin.DocumentNameEn))
                {
                    string docName = T(origin.DocumentNameRu ?? origin.DocumentNameEn ?? "",
                        origin.DocumentNameEn ?? origin.DocumentNameRu ?? "");
                    if (docName.Length > 0) lines.Add(LabelText(docName, 14, "Text", true));
                }
                if (!string.IsNullOrWhiteSpace(origin.JustificationRu))
                    lines.Add(LabelText($"RU: {origin.JustificationRu}", 13));
                if (!string.IsNullOrWhiteSpace(origin.JustificationEn))
                    lines.Add(LabelText($"EN: {origin.JustificationEn}", 13));
                if (string.IsNullOrWhiteSpace(origin.JustificationRu) && string.IsNullOrWhiteSpace(origin.JustificationEn))
                    lines.Add(LabelText(T("Основание не указано", "Reason not provided"), 13, "Muted"));
            }
            else if (!string.IsNullOrWhiteSpace(origin.ManualReason))
            {
                string langSuffix = string.IsNullOrWhiteSpace(origin.ManualLanguage)
                    ? ""
                    : $" [{origin.ManualLanguage.ToUpperInvariant()}]";
                lines.Add(LabelText($"{origin.ManualReason}{langSuffix}", 13));
            }
            else
            {
                string emptyReason = !string.IsNullOrWhiteSpace(origin.OperatorComment)
                    ? T("Без текста обоснования", "No justification text")
                    : T("Основание не указано", "Reason not provided");
                lines.Add(LabelText(emptyReason, 13, "Muted"));
            }

            if (!string.IsNullOrWhiteSpace(origin.OperatorComment))
                lines.Add(LabelText(T("Комментарий оператора: ", "Operator comment: ") + origin.OperatorComment, 13, "Muted"));

            if (origin.RequestId.HasValue)
            {
                var openRequests = Btn(T("Перейти к заявкам", "Open requests"), () =>
                {
                    closeOwner?.Invoke();
                    return NavigateAsync(Section.Requests);
                });
                openRequests.HorizontalAlignment = HorizontalAlignment.Left;
                lines.Add(openRequests);
            }

            return new Border
            {
                Background = Ink("Surface"),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12),
                Margin = new Thickness(0, 0, 0, 8),
                Child = Stack(lines.ToArray())
            };
        }

        async Task Queue(string action)
        {
            var result = await Api.PostAsync(path + "/" + action);
            if (!controls.IsLoaded || session != SessionId) return;
            if (result.GetProperty("status").GetString() != "queued") throw new JsonException();
            details.Child = null;
            queued.Text = T("Принято в очередь. Обнови карточку для проверки.", "Queued. Reopen details to check progress.");
            queued.Visibility = Visibility.Visible;
        }

        async Task Download()
        {
            var picker = new SaveFileDialog { FileName = Path.GetFileName(item.Filename), OverwritePrompt = true };
            if (picker.ShowDialog(this) != true || SessionId != session) return;
            var temp = Path.Combine(Path.GetDirectoryName(picker.FileName)!, Path.GetRandomFileName());
            try
            {
                var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                try
                {
                    await using (stream)
                        await Api.DownloadAsync(path + "/original", stream, queueLifetime.Token);
                    if (session == SessionId && Authenticated) File.Move(temp, picker.FileName, true);
                }
                finally { File.Delete(temp); }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
            {
                throw new IOException("Access denied", ex);
            }
        }
    }

    /// <summary>Открывает модальное окно с карточкой редакции по её идентификатору.</summary>
    private async Task OpenRevisionDialogAsync(Guid revisionId, TextBlock notice)
    {
        Revision? data = null;
        bool ok = await RunDashboardAsync(notice, T("Редакция недоступна", "Revision unavailable"), async () =>
        {
            data = await ReadDashboardAsync<Revision>($"{RegistryRoute}/{revisionId:D}?origins_limit={RevisionOriginsPageSize}&origins_offset=0");
        });
        if (!ok || data is null) return;
        var host = new Border();
        var dialog = Dialog(data.Filename, host, 760);
        host.Child = RevisionCard(data, () => { if (dialog.IsVisible) dialog.Close(); });
        dialog.ShowDialog();
    }

    private static string DisplayValue(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Array => string.Join("\n", value.EnumerateArray().Select(DisplayValue)),
        JsonValueKind.Object => string.Join("\n", value.EnumerateObject().Select(x => x.Name + "   " + DisplayValue(x.Value))),
        _ => value.ToString()
    };
}
