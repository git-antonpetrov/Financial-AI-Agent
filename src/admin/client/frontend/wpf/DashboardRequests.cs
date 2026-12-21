using System.IO;
using System.Windows.Automation;
using Microsoft.Win32;

namespace FinancialAdmin;

/// <summary>Обрабатывает одиночные и групповые решения по заявкам на документы.</summary>
public sealed partial class MainWindow
{
    /// <summary>Хранит ссылку на редакцию документа, связанную с заявкой агента.</summary>
    private sealed record LinkedRevision(
        string? DocumentId = null,
        string? RevisionId = null,
        string? OriginId = null,
        string? UploadedAt = null);

    /// <summary>Хранит исходные локализованные поля заявки, статус решения и связанные редакции.</summary>
    private sealed record AgentRequest(
        long Id,
        string AgentName,
        string DocumentNameRu,
        string DocumentNameEn,
        string JustificationRu,
        string JustificationEn,
        string Status,
        int? Version = null,
        string? ApprovedBy = null,
        string? ApprovedAt = null,
        string? RejectedBy = null,
        string? RejectedAt = null,
        LinkedRevision[]? LinkedRevisions = null);

    /// <summary>Описывает результат одобрения или отклонения одной заявки.</summary>
    private sealed record RequestDecisionItem(
        long RequestId,
        string Status,
        bool? Changed = null,
        int? Version = null,
        string? Error = null);

    /// <summary>Описывает общий и поэлементный ответ сервера на пакетное решение по заявкам.</summary>
    private sealed record RequestDecisionResponse(string Status, RequestDecisionItem[]? Results = null);

    /// <summary>Хранит разобранный итог пакетного решения по заявкам.</summary>
    private sealed record DecisionOutcome(string Status, HashSet<long> SucceededIds, RequestDecisionItem[] Results);

    private readonly HashSet<long> selectedRequests = [];
    private Task pendingRejection = Task.CompletedTask;
    private string requestDecisionSummary = "";
    private bool requestDecisionIsError;
    private Action<string, bool>? showRequestDecision;

    /// <summary>Сбрасывает выделение, сводку решений и ожидание операций предыдущего сеанса при выходе.</summary>
    private void ClearRequestSelection()
    {
        selectedRequests.Clear();
        pendingRejection = Task.CompletedTask;
        requestDecisionSummary = "";
        requestDecisionIsError = false;
        showRequestDecision = null;
    }

    /// <summary>Загружает ожидающие и обработанные заявки при открытии страницы и повторно после решений.</summary>
    private FrameworkElement RequestsPage()
    {
        int session = SessionId;
        var content = new Border();
        var notice = LabelText("");
        notice.Visibility = Visibility.Collapsed;
        var decisionNotice = LabelText("");
        decisionNotice.Visibility = Visibility.Collapsed;
        void ApplyDecisionBanner()
        {
            if (string.IsNullOrWhiteSpace(requestDecisionSummary))
            {
                decisionNotice.Visibility = Visibility.Collapsed;
                decisionNotice.Text = "";
                return;
            }
            decisionNotice.Text = requestDecisionSummary;
            decisionNotice.Foreground = Ink(requestDecisionIsError ? "Error" : "Text");
            decisionNotice.Visibility = Visibility.Visible;
        }
        ApplyDecisionBanner();
        showRequestDecision = (summary, isError) =>
        {
            requestDecisionSummary = summary;
            requestDecisionIsError = isError;
            ApplyDecisionBanner();
        };

        var count = LabelText("", 14, "Muted");
        count.Margin = new Thickness(5, 0, 0, 0);
        AgentRequest[] pending = [];
        var page = new Border();
        var actions = new StackPanel { Orientation = Orientation.Horizontal };
        var approve = Btn(T("Одобрить", "Approve"), () => ApproveAsync(Selected(), RefreshAsync), true);
        approve.Margin = new Thickness(0, 0, 8, 0);
        actions.Children.Add(approve);
        actions.Children.Add(Btn(T("Отклонить", "Reject"), () => RejectAsync(Selected())));
        var refresh = Btn(T("Обновить", "Refresh"), RefreshAsync);
        refresh.VerticalAlignment = VerticalAlignment.Top;
        page.Child = Stack(DashboardRow(Row(actions, count), refresh),
            LabelText(T("На рассмотрении среди последних 50 заявок.", "Pending among the 50 latest requests."), 13, "Muted"),
            notice, decisionNotice, content);
        UpdateActions();
        page.Loaded += async (_, _) => await RefreshAsync();
        return page;

        // Сохраняет порядок строк для привязки документов при групповом одобрении.
        AgentRequest[] Selected() => pending.Where(item => selectedRequests.Contains(item.Id)).ToArray();

        // Исключает отправку скрытых заявок при ошибке загрузки.
        void UpdateActions()
        {
            int total = pending.Length == 0 ? 0 : selectedRequests.Count;
            actions.IsEnabled = total > 0;
            count.Text = T($"Выбрано {total}", $"Selected {total}");
        }

        // Ждёт решения с предыдущего экземпляра страницы после переключения вкладки.
        async Task RefreshAsync()
        {
            page.IsEnabled = false;
            content.Child = null;
            pending = [];
            UpdateActions();
            await pendingRejection;
            if (!page.IsLoaded || session != SessionId) return;
            await RunDashboardAsync(notice, T("Не удалось получить заявки", "Could not load requests"), async () =>
            {
                var all = await ReadDashboardAsync<AgentRequest[]>("/api/local/agent-requests");
                if (!page.IsLoaded || session != SessionId) return;
                if (all.Any(item => item is null) || all.DistinctBy(item => item.Id).Count() != all.Length)
                    throw new JsonException();
                pending = all.Where(item => item.Status == "pending").ToArray();
                var processed = all.Where(item => item.Status != "pending").ToArray();
                selectedRequests.IntersectWith(pending.Select(request => request.Id));
                UpdateActions();
                var sections = new List<UIElement>();
                sections.Add(pending.Length == 0
                    ? Card(LabelText(T("В этой выборке нет ожидающих заявок", "No pending requests in this selection"), 14, "Muted"))
                    : RequestList(pending, RejectAsync, RefreshAsync, UpdateActions, notice));
                if (processed.Length > 0)
                {
                    var heading = LabelText(T("Обработанные заявки", "Processed requests"), 18);
                    heading.Margin = new Thickness(0, 18, 0, 2);
                    sections.Add(heading);
                    sections.Add(ProcessedRequestList(processed, notice));
                }
                content.Child = Stack(sections.ToArray());
            });
            page.IsEnabled = true;
        }

        // Блокирует все решения до получения ответа для текущего набора идентификаторов.
        async Task RejectAsync(AgentRequest[] requests)
        {
            page.IsEnabled = false;
            DecisionOutcome? outcome = null;
            var result = RunDashboardAsync(notice, T("Не удалось отклонить заявки", "Could not reject requests"), async () =>
            {
                outcome = await SubmitDecisionAsync(requests, false);
            });
            pendingRejection = result;
            bool ok = await result;
            if (ok && outcome is not null && page.IsLoaded && session == SessionId)
            {
                string summary = FormatDecisionSummary(outcome, approve: false);
                bool hasFailures = outcome.Status != "ok" || outcome.SucceededIds.Count < requests.Length;
                showRequestDecision?.Invoke(hasFailures ? summary : "", outcome.Status == "error");
                if (outcome.SucceededIds.Count > 0 || outcome.Status == "ok")
                    await RefreshAsync();
            }
            page.IsEnabled = true;
        }
    }

    /// <summary>Отправляет одно пакетное решение и разбирает результат по каждой заявке.</summary>
    private async Task<DecisionOutcome> SubmitDecisionAsync(AgentRequest[] requests, bool approve)
    {
        int session = SessionId;
        var route = approve ? "/api/local/agent-requests/approve" : "/api/local/agent-requests/reject";
        var raw = await Api.PostAsync(route, new { request_ids = requests.Select(item => item.Id).ToArray() });
        var parsed = raw.Deserialize<RequestDecisionResponse>(DashboardJson) ?? throw new JsonException();
        if (parsed.Status is not ("ok" or "partial" or "error"))
            throw new JsonException();
        var requestedIds = requests.Select(item => item.Id).ToHashSet();
        var results = parsed.Results ?? [];
        string expectedStatus = approve ? "approved" : "rejected";
        HashSet<long> succeeded;
        if (results.Length == 0)
        {
            succeeded = parsed.Status == "ok" ? [.. requestedIds] : [];
        }
        else
        {
            succeeded = results
                .Where(item => requestedIds.Contains(item.RequestId)
                    && string.IsNullOrEmpty(item.Error)
                    && item.Status == expectedStatus)
                .Select(item => item.RequestId)
                .ToHashSet();
        }
        if (session == SessionId) selectedRequests.ExceptWith(succeeded);
        return new DecisionOutcome(parsed.Status, succeeded, results);
    }

    /// <summary>Форматирует поэлементный итог одобрения или отклонения заявок.</summary>
    private string FormatDecisionSummary(DecisionOutcome outcome, bool approve)
    {
        if (outcome.Results.Length == 0)
        {
            return outcome.Status == "ok"
                ? ""
                : T(approve ? "Не удалось одобрить заявки" : "Не удалось отклонить заявки",
                    approve ? "Could not approve requests" : "Could not reject requests");
        }
        string expectedStatus = approve ? "approved" : "rejected";
        var lines = outcome.Results.Select(item =>
        {
            if (string.IsNullOrEmpty(item.Error) && item.Status == expectedStatus)
                return T($"Заявка #{item.RequestId}: {(approve ? "одобрена" : "отклонена")}",
                    $"Request #{item.RequestId}: {(approve ? "approved" : "rejected")}");
            string detail = !string.IsNullOrWhiteSpace(item.Error) ? item.Error : AgentRequestStatusLabel(item.Status);
            return T($"Заявка #{item.RequestId}: ошибка ({detail})",
                $"Request #{item.RequestId}: error ({detail})");
        });
        return string.Join("\n", lines);
    }

    /// <summary>Выполняет одобрение заявок и отправляет в очередь только фактически одобренные файлы.</summary>
    internal async Task<string> SubmitApprovedUploadsAsync(
        (long Id, string AgentName, string FilePath)[] items,
        string operatorComment = "",
        bool navigateOnFullSuccess = true)
    {
        var requests = items.Select(item => new AgentRequest(item.Id, item.AgentName, "", "", "", "", "pending")).ToArray();
        var outcome = await SubmitDecisionAsync(requests, approve: true);
        string comment = NormalizeOriginText(operatorComment);
        var approvedUploads = items
            .Where(item => outcome.SucceededIds.Contains(item.Id))
            .Select(item => (
                item.FilePath,
                item.AgentName,
                new UploadOrigin(
                    SourceType: "agent_request",
                    RequestIds: [item.Id],
                    OperatorComment: comment)))
            .ToArray();
        string summary = FormatDecisionSummary(outcome, approve: true);
        bool fullSuccess = outcome.Status == "ok" && approvedUploads.Length == items.Length;
        if (approvedUploads.Length > 0)
            QueueFiles(approvedUploads, navigate: fullSuccess && navigateOnFullSuccess);
        if (!fullSuccess)
            showRequestDecision?.Invoke(summary, approvedUploads.Length == 0);
        else
            showRequestDecision?.Invoke("", false);
        return summary;
    }

    /// <summary>Синхронизирует групповой выбор с доступностью действий отдельных карточек.</summary>
    private StackPanel RequestList(AgentRequest[] requests, Func<AgentRequest[], Task> reject,
        Func<Task> refresh, Action updateToolbar, TextBlock notice)
    {
        var singles = new List<UIElement>();
        var cards = new List<UIElement>();
        foreach (var item in requests)
        {
            var title = RequestTitle(item);
            var checkbox = new CheckBox
            {
                IsChecked = selectedRequests.Contains(item.Id),
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 4, 4, 0)
            };
            AutomationProperties.SetLabeledBy(checkbox, title);
            checkbox.Click += (_, _) =>
            {
                if (checkbox.IsChecked == true) selectedRequests.Add(item.Id);
                else selectedRequests.Remove(item.Id);
                updateToolbar();
                foreach (var panel in singles) panel.IsEnabled = selectedRequests.Count == 0;
            };
            var accept = Btn(T("Принять", "Accept"), () => ApproveAsync([item], refresh));
            var decline = Btn(T("Отклонить", "Reject"), () => reject([item]));
            accept.Padding = decline.Padding = new Thickness(14, 5, 14, 5);
            decline.Margin = new Thickness(0, 6, 0, 0);
            var actions = new StackPanel
            {
                Children = { accept, decline }, VerticalAlignment = VerticalAlignment.Center,
                IsEnabled = selectedRequests.Count == 0, Margin = new Thickness(20, 0, 0, 0)
            };
            singles.Add(actions);
            var header = Row(title, Badge(T("Ожидает", "Pending"), "Accent"), Badge(AgentName(item.AgentName)));
            var reason = RequestReason(item);
            reason.Margin = new Thickness(0, 7, 0, 0);
            var bodyStack = new StackPanel { Children = { header, reason } };
            if (LinkedRevisionsPanel(item.LinkedRevisions, notice) is { } linked)
            {
                linked.Margin = new Thickness(0, 8, 0, 0);
                bodyStack.Children.Add(linked);
            }
            var details = new DockPanel
            {
                VerticalAlignment = VerticalAlignment.Center,
                Children = { checkbox, bodyStack }
            };
            var card = Card(DashboardRow(details, actions));
            card.Padding = new Thickness(18, 14, 18, 14);
            cards.Add(card);
        }
        return Stack(cards.ToArray());
    }

    /// <summary>Отображает ранее одобренные и отклонённые заявки со ссылками на связанные редакции.</summary>
    private StackPanel ProcessedRequestList(AgentRequest[] requests, TextBlock notice)
    {
        var cards = new List<UIElement>();
        foreach (var item in requests)
        {
            string badgeColor = item.Status == "approved" ? "Accent" : "Muted";
            var header = Row(RequestTitle(item), Badge($"#{item.Id}"),
                Badge(AgentRequestStatusLabel(item.Status), badgeColor), Badge(AgentName(item.AgentName)));
            var lines = new List<UIElement> { header, RequestReason(item) };
            var meta = new List<string>();
            if (item.Status == "rejected")
            {
                if (!string.IsNullOrWhiteSpace(item.RejectedBy))
                    meta.Add(T("Отклонил: ", "Rejected by: ") + item.RejectedBy);
                if (!string.IsNullOrWhiteSpace(item.RejectedAt))
                    meta.Add(DashboardDate(item.RejectedAt));
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(item.ApprovedBy))
                    meta.Add(T("Одобрил: ", "Approved by: ") + item.ApprovedBy);
                if (!string.IsNullOrWhiteSpace(item.ApprovedAt))
                    meta.Add(DashboardDate(item.ApprovedAt));
            }
            if (item.Version is { } version)
                meta.Add($"v{version}");
            if (meta.Count > 0)
                lines.Add(LabelText(string.Join("   ·   ", meta), 12, "Muted"));
            if (LinkedRevisionsPanel(item.LinkedRevisions, notice) is { } linked)
                lines.Add(linked);
            var card = Card(Stack(lines.ToArray()));
            card.Padding = new Thickness(18, 14, 18, 14);
            cards.Add(card);
        }
        return Stack(cards.ToArray());
    }

    /// <summary>Формирует блок обратных ссылок из заявки на связанные редакции документов.</summary>
    private FrameworkElement? LinkedRevisionsPanel(LinkedRevision[]? revisions, TextBlock notice)
    {
        if (revisions is null || revisions.Length == 0) return null;
        var items = new List<UIElement> { LabelText(T("Связанные редакции:", "Linked revisions:"), 13, "Muted") };
        foreach (var rev in revisions)
        {
            if (string.IsNullOrWhiteSpace(rev.RevisionId)) continue;
            if (Guid.TryParse(rev.RevisionId, out var revisionId))
            {
                string shortId = revisionId.ToString("D")[..8];
                var open = Btn(T("Редакция ", "Revision ") + shortId, () => OpenRevisionDialogAsync(revisionId, notice));
                open.Padding = new Thickness(10, 4, 10, 4);
                open.ToolTip = rev.RevisionId;
                AutomationProperties.SetName(open, T("Открыть редакцию ", "Open revision ") + rev.RevisionId);
                items.Add(open);
            }
            else
            {
                items.Add(Badge(rev.RevisionId));
            }
        }
        return items.Count > 1 ? Row(items.ToArray()) : null;
    }

    /// <summary>Показывает локализованное название запрошенного документа.</summary>
    private TextBlock RequestTitle(AgentRequest item) => LabelText(T(item.DocumentNameRu, item.DocumentNameEn), 16, "Text", true);

    /// <summary>Показывает обоснование заявки на языке интерфейса.</summary>
    private TextBlock RequestReason(AgentRequest item) => LabelText(T(item.JustificationRu, item.JustificationEn), 14, "Muted");

    /// <summary>Привязывает файл к каждой заявке и передаёт в RAG только фактически одобренные заявки.</summary>
    private async Task ApproveAsync(AgentRequest[] requests, Func<Task> refresh)
    {
        var files = new Dictionary<long, string>();
        var notice = LabelText("", 14, "Error");
        notice.Visibility = Visibility.Collapsed;
        var commentLabel = T("Комментарий оператора (необязательно, до 500 символов, без секретов)",
            "Operator comment (optional, up to 500 characters, no secrets)");
        var operatorComment = new TextBox { MaxLength = MaxOriginTextLength };
        AutomationProperties.SetName(operatorComment, commentLabel);
        var body = new Border();
        var dialog = Dialog(T("Прикрепить документы", "Attach documents"), body, 660);
        DecisionOutcome? outcome = null;
        var confirm = Btn(T("Подтвердить и загрузить в RAG", "Confirm and upload to RAG"), ConfirmAsync, true);
        confirm.IsEnabled = false;
        var cards = new List<UIElement>();
        foreach (var item in requests)
        {
            var filename = LabelText(T("Файл не выбран", "No file selected"), 13, "Muted");
            var choose = Btn(T("Выбрать файл", "Select file"), () =>
            {
                var picker = new OpenFileDialog { Title = T(item.DocumentNameRu, item.DocumentNameEn) };
                if (picker.ShowDialog(Window.GetWindow(filename)) == true)
                {
                    files[item.Id] = picker.FileName;
                    filename.Text = Path.GetFileName(picker.FileName);
                    filename.ToolTip = picker.FileName;
                    filename.Foreground = Ink("Accent");
                    confirm.IsEnabled = files.Count == requests.Length;
                }
                return Task.CompletedTask;
            });
            cards.Add(Card(Stack(LabelText(AgentName(item.AgentName), 13, "Muted"), RequestTitle(item),
                RequestReason(item), DashboardRow(filename, choose))));
        }
        body.Child = Stack(Stack(cards.ToArray()), LabelText(commentLabel, 13, "Muted"), operatorComment, notice, confirm);
        dialog.Closing += (_, e) => e.Cancel = !body.IsEnabled && Authenticated;
        if (dialog.ShowDialog() == true && outcome is not null)
        {
            string comment = NormalizeOriginText(operatorComment.Text);
            var approvedUploads = requests
                .Where(item => outcome.SucceededIds.Contains(item.Id))
                .Select(item => (
                    files[item.Id],
                    item.AgentName,
                    new UploadOrigin(
                        SourceType: "agent_request",
                        RequestIds: [item.Id],
                        OperatorComment: comment)))
                .ToArray();
            bool fullSuccess = outcome.Status == "ok" && approvedUploads.Length == requests.Length;
            if (approvedUploads.Length > 0)
                QueueFiles(approvedUploads, navigate: fullSuccess);
            if (!fullSuccess)
            {
                showRequestDecision?.Invoke(FormatDecisionSummary(outcome, approve: true), approvedUploads.Length == 0);
                await refresh();
            }
            else
            {
                showRequestDecision?.Invoke("", false);
            }
        }

        // Не допускает повторного POST или смены файла, пока сервер принимает решение.
        async Task ConfirmAsync()
        {
            if (files.Values.Any(path => !File.Exists(path)))
            {
                notice.Text = T("Проверь доступность выбранных файлов", "Check that the selected files are available");
                notice.Visibility = Visibility.Visible;
                return;
            }
            body.IsEnabled = false;
            bool accepted = await RunDashboardAsync(notice, T("Не удалось одобрить заявки", "Could not approve requests"), async () =>
            {
                outcome = await SubmitDecisionAsync(requests, true);
            });
            body.IsEnabled = true;
            if (!accepted || outcome is null) return;
            if (outcome.SucceededIds.Count == 0)
            {
                notice.Text = FormatDecisionSummary(outcome, approve: true);
                notice.Foreground = Ink("Error");
                notice.Visibility = Visibility.Visible;
                return;
            }
            if (dialog.IsVisible) dialog.DialogResult = true;
        }
    }
}
